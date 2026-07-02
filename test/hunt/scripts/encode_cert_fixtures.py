#!/usr/bin/env python3
"""Encode mainnet EigenDA attestation+certificate pairs into Solidity fixture constants."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
OUT_SOL = ROOT / "generated" / "GeneratedMultiBatchFixtures.sol"

REGISTRY_COORDINATOR = "0x0BAAc79acD45A023E19345c352d8a7a83C4e5656"
OPERATOR_STATE_RETRIEVER = "0xEC35aa6521d23479318104E10B4aA216DBBE63Ce"

TARGETS = [
    {"name": "baseline", "att": FIXTURES / "blob_attestation.json", "cert": FIXTURES / "blob_certificate.json", "quorum0_pct": 98},
    {"name": "low_margin_q0_73", "att": FIXTURES / "attestation_58b0e70ab2b4d429.json", "cert": FIXTURES / "certificate_58b0e70ab2b4d429.json", "quorum0_pct": 73},
    {"name": "high_margin_q0_99_a", "att": FIXTURES / "attestation_a9cd1516ae840a2a.json", "cert": FIXTURES / "certificate_a9cd1516ae840a2a.json", "quorum0_pct": 99},
    {"name": "high_margin_q0_99_b", "att": FIXTURES / "attestation_20a9d404654be859.json", "cert": FIXTURES / "certificate_20a9d404654be859.json", "quorum0_pct": 99},
    {"name": "alt_batch_root", "att": FIXTURES / "attestation_1c49277c7ac97fb7.json", "cert": FIXTURES / "certificate_1c49277c7ac97fb7.json", "quorum0_pct": 99},
]


def run(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, text=True).strip()


def rpc_call(rpc: str, method: str, params: list) -> str:
    import urllib.request

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def keccak_hex(data: bytes) -> str:
    return run(["cast", "keccak", "--", "0x" + data.hex()])


def hash_g1(x: int, y: int) -> str:
    payload = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    h = keccak_hex(payload)
    return h if h.startswith("0x") else "0x" + h


def to_checksum(addr: str) -> str:
    return run(["cast", "to-check-sum-address", addr])


def payment_header_hash_from_cert(cert_path: Path) -> str:
    env = os.environ.copy()
    env["CERT_JSON"] = str(cert_path.resolve())
    out = subprocess.check_output(
        ["go", "run", "main.go"],
        cwd="/home/tejanadh/eigenda/tools/hash_fixture_cert",
        text=True,
        env=env,
    )
    for line in out.splitlines():
        if line.startswith("paymentHeaderHash "):
            return "0x" + line.split()[1]
    raise RuntimeError(f"payment hash not found in go output: {out}")


def b64_quorum_numbers(s: str) -> bytes:
    return base64.b64decode(s)


def b64_sig(s: str) -> str:
    return 'hex"' + base64.b64decode(s).hex() + '"'


def decode_check_sig_indices(hex_result: str) -> dict:
    decoded = run(
        [
            "cast",
            "abi-decode",
            "getCheckSignaturesIndices(address,uint32,bytes,bytes32[])((uint32[],uint32[],uint32[],uint32[][]))",
            hex_result,
        ]
    )
    import ast

    bitmap, apk, total, nonsigner = ast.literal_eval(decoded)
    return {
        "nonSignerQuorumBitmapIndices": list(bitmap),
        "quorumApkIndices": list(apk),
        "totalStakeIndices": list(total),
        "nonSignerStakeIndices": [list(row) for row in nonsigner],
    }


def get_indices(rpc: str, rbn: int, quorum_numbers: bytes, operator_ids: list[str], block: int) -> dict:
    op_ids_tuple = "[" + ",".join(operator_ids) + "]"
    calldata = run(
        [
            "cast",
            "calldata",
            "getCheckSignaturesIndices(address,uint32,bytes,bytes32[])",
            REGISTRY_COORDINATOR,
            str(rbn),
            "0x" + quorum_numbers.hex(),
            op_ids_tuple,
        ]
    )
    result = rpc_call(
        rpc,
        "eth_call",
        [{"to": OPERATOR_STATE_RETRIEVER, "data": calldata}, hex(block)],
    )
    return decode_check_sig_indices(result)


def parse_g1(obj: dict) -> tuple[int, int]:
    return int(obj["X"]), int(obj["Y"])


def parse_g2(obj: dict) -> dict:
    return {
        "X": [int(obj["X"]["A1"]), int(obj["X"]["A0"])],
        "Y": [int(obj["Y"]["A1"]), int(obj["Y"]["A0"])],
    }


def encode_fixture(target: dict, rpc: str) -> dict:
    with target["att"].open(encoding="utf-8") as f:
        att = json.load(f)
    with target["cert"].open(encoding="utf-8") as f:
        cert = json.load(f)

    inclusion = att["blob_inclusion_info"]
    attestation = att["attestation_info"]["attestation"]
    blob_cert = cert["blob_certificate"]
    header = blob_cert["BlobHeader"]
    commitments = header["BlobCommitments"]
    payment = header["PaymentMetadata"]

    rbn = int(inclusion["batch_header"]["reference_block_number"])
    fork_block = rbn + 10
    batch_root = inclusion["batch_header"]["batch_root"]
    if not batch_root.startswith("0x"):
        batch_root = "0x" + batch_root
    quorum_numbers = b64_quorum_numbers(attestation["QuorumNumbers"])

    nonsigner_pubkeys = attestation["NonSignerPubKeys"]
    operator_ids = [hash_g1(int(p["X"]), int(p["Y"])) for p in nonsigner_pubkeys]
    indices = get_indices(rpc, rbn, quorum_numbers, operator_ids, fork_block)

    quorum_apks = attestation["QuorumAPKs"]
    quorum_apk_list = [parse_g1(quorum_apks[str(i)]) for i in range(len(quorum_numbers))]

    pm_hash = payment_header_hash_from_cert(target["cert"])

    return {
        "name": target["name"],
        "quorum0_pct": target["quorum0_pct"],
        "reference_block_number": rbn,
        "fork_block": fork_block,
        "batch_root": batch_root,
        "blob_index": int(inclusion["blob_index"]),
        "inclusion_proof": 'hex"' + inclusion["inclusion_proof"] + '"',
        "payment_header_hash": pm_hash if pm_hash.startswith("0x") else "0x" + pm_hash,
        "blob_quorum_numbers": 'hex"' + b64_quorum_numbers(header["QuorumNumbers"]).hex() + '"',
        "signed_quorum_numbers": 'hex"' + quorum_numbers.hex() + '"',
        "blob_version": int(header.get("BlobVersion", 0)),
        "commitment_g1": parse_g1(commitments["commitment"]),
        "length_commitment_g2": parse_g2(commitments["length_commitment"]),
        "length_proof_g2": parse_g2(commitments["length_proof"]),
        "length": int(commitments["length"]),
        "signature": b64_sig(blob_cert["Signature"]),
        "relay_keys": blob_cert.get("RelayKeys", [0]),
        "non_signer_pubkeys": [parse_g1(p) for p in nonsigner_pubkeys],
        "quorum_apks": quorum_apk_list,
        "apk_g2": parse_g2(attestation["APKG2"]),
        "sigma": parse_g1(attestation["Sigma"]),
        "indices": indices,
    }


def sol_u256(n: int) -> str:
    return f"uint256({n})"


def _g1(x: int, y: int) -> str:
    return f"BN254.G1Point({x}, {y})"


def _g2(g2: dict) -> str:
    x0, x1 = g2["X"]
    y0, y1 = g2["Y"]
    return f"BN254.G2Point([{sol_u256(x0)}, {sol_u256(x1)}], [{sol_u256(y0)}, {sol_u256(y1)}])"


def _u32_lit(vals: list[int]) -> str:
    if not vals:
        return "new uint32[](0)"
    return "_u32(" + ", ".join(str(v) for v in vals) + ")"


def _u32_rows(rows: list[list[int]]) -> str:
    if not rows:
        return "new uint32[][](0)"
    parts = []
    for row in rows:
        if not row:
            parts.append("new uint32[](0)")
        else:
            parts.append(_u32_lit(row))
    return "_u32Rows(" + ", ".join(parts) + ")"


def _pubkeys_call(pubkeys: list[tuple[int, int]]) -> str:
    args = ", ".join(_g1(x, y) for x, y in pubkeys)
    return f"_pubkeys({args})"


def _apk_call(apks: list[tuple[int, int]]) -> str:
    args = ", ".join(_g1(x, y) for x, y in apks)
    return f"_apk({args})"


def _render_cert_expr(fx: dict) -> str:
    idx = fx["indices"]
    relay = fx["relay_keys"]
    relay_expr = _u32_lit(relay)
    cx, cy = fx["commitment_g1"]
    sx, sy = fx["sigma"]

    return f"""CertTypes.EigenDACertV3({{
            batchHeader: CertTypes.BatchHeaderV2({{batchRoot: {fx['batch_root']}, referenceBlockNumber: {fx['reference_block_number']}}}),
            blobInclusionInfo: CertTypes.BlobInclusionInfo({{
                blobCertificate: CertTypes.BlobCertificate({{
                    blobHeader: CertTypes.BlobHeaderV2({{
                        version: {fx['blob_version']},
                        quorumNumbers: {fx['blob_quorum_numbers']},
                        commitment: CertTypes.BlobCommitment({{
                            commitment: {_g1(cx, cy)},
                            lengthCommitment: {_g2(fx['length_commitment_g2'])},
                            lengthProof: {_g2(fx['length_proof_g2'])},
                            length: {fx['length']}
                        }}),
                        paymentHeaderHash: {fx['payment_header_hash']}
                    }}),
                    signature: {fx['signature']},
                    relayKeys: {relay_expr}
                }}),
                blobIndex: {fx['blob_index']},
                inclusionProof: {fx['inclusion_proof']}
            }}),
            nonSignerStakesAndSignature: IBLSSignatureCheckerTypes.NonSignerStakesAndSignature({{
                nonSignerQuorumBitmapIndices: {_u32_lit(idx['nonSignerQuorumBitmapIndices'])},
                nonSignerPubkeys: {_pubkeys_call(fx['non_signer_pubkeys'])},
                quorumApks: {_apk_call(fx['quorum_apks'])},
                apkG2: {_g2(fx['apk_g2'])},
                sigma: {_g1(sx, sy)},
                quorumApkIndices: {_u32_lit(idx['quorumApkIndices'])},
                totalStakeIndices: {_u32_lit(idx['totalStakeIndices'])},
                nonSignerStakeIndices: {_u32_rows(idx['nonSignerStakeIndices'])}
            }}),
            signedQuorumNumbers: {fx['signed_quorum_numbers']}
        }})"""


def _helper_overloads(max_n: int, prefix: str) -> str:
    lines = []
    for n in range(1, max_n + 1):
        params = ", ".join(f"BN254.G1Point memory p{i}" for i in range(n))
        body = ", ".join(f"p{i}" for i in range(n))
        lines.append(
            f"    function {prefix}({params}) private pure returns (BN254.G1Point[] memory arr) {{\n"
            f"        arr = new BN254.G1Point[]({n}); arr[0] = {body.split(', ')[0]};"
        )
        for i in range(1, n):
            lines[-1] += f" arr[{i}] = p{i};"
        lines[-1] += "\n    }"
    return "\n".join(lines)


def _u32_overloads(max_n: int) -> str:
    lines = []
    for n in range(1, max_n + 1):
        params = ", ".join(f"uint32 a{i}" for i in range(n))
        assigns = "; ".join(f"arr[{i}] = a{i}" for i in range(n))
        lines.append(
            f"    function _u32({params}) private pure returns (uint32[] memory arr) {{\n"
            f"        arr = new uint32[]({n}); {assigns};\n    }}"
        )
    return "\n".join(lines)


def _u32rows_overloads(max_rows: int, max_cols: int) -> str:
    lines = []
    for n in range(1, max_rows + 1):
        params = ", ".join(f"uint32[] memory r{i}" for i in range(n))
        assigns = "; ".join(f"rows[{i}] = r{i}" for i in range(n))
        lines.append(
            f"    function _u32Rows({params}) private pure returns (uint32[][] memory rows) {{\n"
            f"        rows = new uint32[][]({n}); {assigns};\n    }}"
        )
    return "\n".join(lines)


def render_sol(fixtures: list[dict]) -> str:
    max_ns = max(len(fx["non_signer_pubkeys"]) for fx in fixtures)
    max_rows = max(len(fx["indices"]["nonSignerStakeIndices"]) for fx in fixtures)

    parts = [
        "// SPDX-License-Identifier: BUSL-1.1",
        "// Auto-generated by encode_cert_fixtures.py — do not edit.",
        "pragma solidity ^0.8.27;",
        "",
        "import {BN254} from \"../../../src/libraries/BN254.sol\";",
        "import {IBLSSignatureCheckerTypes} from \"../../../src/interfaces/IBLSSignatureChecker.sol\";",
        "import {CertTypes} from \"../lib/EigenDACertFixtureLib.sol\";",
        "",
        "library GeneratedMultiBatchFixtures {",
        "    struct BatchFixture {",
        "        string name;",
        "        uint8 quorum0Pct;",
        "        uint32 referenceBlockNumber;",
        "        uint32 forkBlock;",
        "        bytes encodedCert;",
        "    }",
        "",
        f"    uint256 internal constant BATCH_COUNT = {len(fixtures)};",
        "",
        _helper_overloads(max_ns, "_pubkeys"),
        "",
        _helper_overloads(3, "_apk"),
        "",
        _u32_overloads(max(max_ns, 3)),
        "",
        _u32rows_overloads(max_rows, 6),
        "",
        "    function loadAll() internal pure returns (BatchFixture[] memory out) {",
        f"        out = new BatchFixture[]({len(fixtures)});",
    ]

    for i, fx in enumerate(fixtures):
        parts.append(
            f"        out[{i}] = BatchFixture({{name: \"{fx['name']}\", quorum0Pct: {fx['quorum0_pct']}, "
            f"referenceBlockNumber: {fx['reference_block_number']}, forkBlock: {fx['fork_block']}, "
            f"encodedCert: abi.encode({_render_cert_expr(fx)})}});"
        )

    parts.append("    }")
    parts.append("}")
    return "\n".join(parts) + "\n"


def main() -> None:
    rpc = os.environ.get("RPC_MAINNET")
    if not rpc:
        print("RPC_MAINNET not set", file=sys.stderr)
        sys.exit(1)

    OUT_SOL.parent.mkdir(parents=True, exist_ok=True)
    encoded: list[dict] = []

    for target in TARGETS:
        if not target["att"].exists() or not target["cert"].exists():
            print(f"skip {target['name']}: missing files", file=sys.stderr)
            continue
        print(f"encoding {target['name']}...")
        fx = encode_fixture(target, rpc)
        encoded.append(fx)
        print(f"  rbn={fx['reference_block_number']} q0={fx['quorum0_pct']}% nonsigners={len(fx['non_signer_pubkeys'])}")

    OUT_SOL.write_text(render_sol(encoded), encoding="utf-8")
    print(f"Wrote {len(encoded)} fixtures to {OUT_SOL}")


if __name__ == "__main__":
    main()