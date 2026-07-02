#!/usr/bin/env python3
"""Fast mainnet batch state snapshot — avoids slow eth_getLogs scans."""

from __future__ import annotations

import json
import os
import sys
import urllib.request

DATA_API = "https://dataapi.eigenda.xyz/api/v2"
SERVICE_MANAGER = "0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0"
OUT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "batch_state.json")


def rpc_call(url: str, method: str, params: list) -> str:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "eigenlayer-hunt-batch-state/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main() -> None:
    rpc = os.environ.get("RPC_MAINNET")
    if not rpc:
        print("RPC_MAINNET not set", file=sys.stderr)
        sys.exit(1)

    batch_id_hex = rpc_call(rpc, "eth_call", [{"to": SERVICE_MANAGER, "data": "0x4972134a"}, "latest"])
    batch_id = int(batch_id_hex, 16)
    block_hex = rpc_call(rpc, "eth_blockNumber", [])
    block_number = int(block_hex, 16)
    stale_hex = rpc_call(rpc, "eth_call", [{"to": SERVICE_MANAGER, "data": "0x5e8b3f2d"}, "latest"])
    stale_measure = int(stale_hex, 16)

    feed = fetch_json(f"{DATA_API}/blobs/feed?direction=backward&limit=8")
    recent: list[dict] = []
    seen_batches: set[str] = set()

    for entry in feed.get("blobs", []):
        blob_key = entry.get("blob_key")
        if not blob_key:
            continue
        try:
            att = fetch_json(f"{DATA_API}/blobs/{blob_key}/attestation-info")
        except Exception as exc:  # noqa: BLE001
            print(f"skip {blob_key}: {exc}")
            continue

        header = att.get("blob_inclusion_info", {}).get("batch_header", {})
        batch_root = header.get("batch_root")
        rbn = header.get("reference_block_number")
        if not batch_root or rbn is None:
            continue

        batch_key = f"{batch_root}:{rbn}"
        if batch_key in seen_batches:
            continue
        seen_batches.add(batch_key)

        recent.append(
            {
                "blob_key": blob_key,
                "batch_root": batch_root,
                "reference_block_number": rbn,
                "batch_header_hash": att.get("batch_header_hash"),
                "blocks_behind_head": block_number - int(rbn),
                "within_stale_window": int(rbn) + stale_measure >= block_number,
            }
        )

    payload = {
        "batch_id": batch_id,
        "head_block": block_number,
        "block_stale_measure": stale_measure,
        "recent_batches": recent,
    }

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(json.dumps(payload, indent=2))
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()