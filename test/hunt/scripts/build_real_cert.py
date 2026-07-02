#!/usr/bin/env python3
"""Fetch a mainnet EigenDA blob cert and ABI-encode EigenDACertV3 for fork PoCs."""

from __future__ import annotations

import json
import sys
import urllib.request
from typing import Any

from eth_abi import encode
from eth_hash.auto import keccak
from eth_utils import to_checksum_address

DATA_API = "https://dataapi.eigenda.xyz/api/v2/blobs"
RPC = "https://eth-mainnet.g.alchemy.com/v2/uRHZx6BMHe1tc35r49YV3"

REGISTRY_COORDINATOR = "0x0BAAc79acD45A023E19345c352d8a7a83C4e5656"
OPERATOR_STATE_RETRIEVER = "0xEC35aa6521d23479318104E10B4aA216DBBE63Ce"

# Default fixture blob from mainnet feed (Complete status, quorum 0 at 98%)
DEFAULT_BLOB_KEY = "8d9ca9c83a75cf48cddc2de6709c240828963e51caadeb60c017b0415fb64abd"


def fetch_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return json.load(resp)


def hash_g1_point(x: int, y: int) -> bytes:
    return keccak(x.to_bytes(32, "big") + y.to_bytes(32, "big"))


def g1(x: str | int, y: str | int) -> tuple[int, int]:
    return int(x), int(y)


def g2(obj: dict[str, Any]) -> tuple[tuple[int, int], tuple[int, int]]:
    # Solidity BN254.G2Point uses Ethereum ordering: X[0]=A1, X[1]=A0.
    return (
        (int(obj["X"]["A1"]), int(obj["X"]["A0"])),
        (int(obj["Y"]["A1"]), int(obj["Y"]["A0"])),
    )


def eth_call(to: str, data: str) -> bytes:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{"to": to_checksum_address(to), "data": data}, "latest"],
    }
    req = urllib.request.Request(
        RPC,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.load(resp)
    if "error" in body:
        raise RuntimeError(body["error"])
    result = body["result"]
    return bytes.fromhex(result[2:] if result.startswith("0x") else result)


def encode_get_check_signatures_indices(
    registry_coordinator: str,
    reference_block: int,
    quorum_numbers: bytes,
    operator_ids: list[bytes],
) -> str:
    from eth_abi import encode as abi_encode

    selector = keccak(
        b"getCheckSignaturesIndices(address,uint32,bytes,bytes32[])"
    )[:4]
    calldata = selector + abi_encode(
        ["address", "uint32", "bytes", "bytes32[]"],
        [
            to_checksum_address(registry_coordinator),
            reference_block,
            quorum_numbers,
            [op_id for op_id in operator_ids],
        ],
    )
    return "0x" + calldata.hex()


def decode_check_signatures_indices(raw: bytes) -> dict[str, Any]:
    from eth_abi import decode as abi_decode

    (
        non_signer_quorum_bitmap_indices,
        quorum_apk_indices,
        total_stake_indices,
        non_signer_stake_indices,
    ) = abi_decode(
        ["uint32[]", "uint32[]", "uint32[]", "uint32[][]"],
        raw,
    )
    return {
        "nonSignerQuorumBitmapIndices": list(non_signer_quorum_bitmap_indices),
        "quorumApkIndices": list(quorum_apk_indices),
        "totalStakeIndices": list(total_stake_indices),
        "nonSignerStakeIndices": [list(row) for row in non_signer_stake_indices],
    }


def payment_header_hash(metadata: dict[str, Any]) -> bytes:
    from eth_abi import encode as abi_encode

    # Must match Go PaymentMetadata.Hash(): abi.encode((AccountID.Hex(), timestamp, cumulativePayment))
    account = to_checksum_address(metadata["account_id"])
    packed = abi_encode(
        ["(string,int64,uint256)"],
        [(account, int(metadata["timestamp"]), int(metadata["cumulative_payment"]))],
    )
    return keccak(packed)


def build_blob_header_v2_from_api(header: dict[str, Any]) -> tuple:
    commitments = header["BlobCommitments"]
    quorum_raw = header["QuorumNumbers"]
    if quorum_raw.startswith("0x"):
        quorum_numbers = bytes.fromhex(quorum_raw[2:])
    else:
        import base64

        quorum_numbers = base64.b64decode(quorum_raw)

    payment_hash = payment_header_hash(header["PaymentMetadata"])

    return (
        int(header["BlobVersion"]),
        quorum_numbers,
        (
            g1(commitments["commitment"]["X"], commitments["commitment"]["Y"]),
            g2(commitments["length_commitment"]),
            g2(commitments["length_proof"]),
            int(commitments["length"]),
        ),
        payment_hash,
    )


def build_cert_v3(blob_key: str) -> tuple[bytes, dict[str, Any]]:
    attestation_resp = fetch_json(f"{DATA_API}/{blob_key}/attestation-info")
    cert_resp = fetch_json(f"{DATA_API}/{blob_key}/certificate")

    inclusion = attestation_resp["blob_inclusion_info"]
    att = attestation_resp["attestation_info"]["attestation"]

    reference_block = int(inclusion["batch_header"]["reference_block_number"])
    batch_root = bytes.fromhex(inclusion["batch_header"]["batch_root"])

    if att["QuorumNumbers"].startswith("0x"):
        quorum_numbers = bytes.fromhex(att["QuorumNumbers"][2:])
    else:
        import base64

        quorum_numbers = base64.b64decode(att["QuorumNumbers"])

    non_signer_pubkeys = [(int(p["X"]), int(p["Y"])) for p in att["NonSignerPubKeys"]]
    operator_ids = [hash_g1_point(x, y) for x, y in non_signer_pubkeys]

    calldata = encode_get_check_signatures_indices(
        REGISTRY_COORDINATOR,
        reference_block,
        quorum_numbers,
        operator_ids,
    )
    indices_raw = eth_call(OPERATOR_STATE_RETRIEVER, calldata)
    indices = decode_check_signatures_indices(indices_raw)

    blob_cert_api = cert_resp["blob_certificate"]
    import base64

    signature = base64.b64decode(blob_cert_api["Signature"])
    relay_keys = [int(k) for k in blob_cert_api["RelayKeys"]]

    blob_header = build_blob_header_v2_from_api(blob_cert_api["BlobHeader"])
    inclusion_proof = bytes.fromhex(inclusion["inclusion_proof"])

    cert_tuple = (
        (batch_root, reference_block),
        (
            (blob_header, signature, relay_keys),
            int(inclusion["blob_index"]),
            inclusion_proof,
        ),
        (
            indices["nonSignerQuorumBitmapIndices"],
            non_signer_pubkeys,
            [g1(att["QuorumAPKs"][str(q)]["X"], att["QuorumAPKs"][str(q)]["Y"]) for q in quorum_numbers],
            g2(att["APKG2"]),
            g1(att["Sigma"]["X"], att["Sigma"]["Y"]),
            indices["quorumApkIndices"],
            indices["totalStakeIndices"],
            indices["nonSignerStakeIndices"],
        ),
        quorum_numbers,
    )

    encoded = encode(
        [
            "(bytes32,uint32,(uint16,bytes,(uint256,uint256),((uint256,uint256),(uint256,uint256)),((uint256,uint256),(uint256,uint256)),uint32),bytes32),bytes,uint32,bytes),(uint32[],(uint256,uint256)[],(uint256,uint256)[],((uint256,uint256),(uint256,uint256)),(uint256,uint256),uint32[],uint32[],uint32[][]),bytes)"
        ],
        [cert_tuple],
    )

    meta = {
        "blob_key": blob_key,
        "reference_block_number": reference_block,
        "batch_root": inclusion["batch_header"]["batch_root"],
        "quorum_numbers": quorum_numbers.hex(),
        "quorum_results": att.get("QuorumResults", {}),
    }
    return encoded, meta


def main() -> None:
    blob_key = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BLOB_KEY
    out_path = sys.argv[2] if len(sys.argv) > 2 else "test/hunt/fixtures/real_cert_v3.hex"
    meta_path = sys.argv[3] if len(sys.argv) > 3 else "test/hunt/fixtures/real_cert_v3.meta.json"

    encoded, meta = build_cert_v3(blob_key)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(encoded.hex())
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"Wrote {out_path} ({len(encoded)} bytes)")
    print(f"Wrote {meta_path}")


if __name__ == "__main__":
    main()