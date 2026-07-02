#!/usr/bin/env python3
"""Collect recent mainnet EigenDA blob fixtures for Phase 3 multi-batch replay."""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

DATA_API = "https://dataapi.eigenda.xyz/api/v2"
DEFAULT_LIMIT = 8
OUT_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "eigenlayer-hunt-fixture-collector/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_LIMIT
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    feed = fetch_json(f"{DATA_API}/blobs/feed?direction=backward&limit={limit}")
    manifest: list[dict] = []

    for entry in feed.get("blobs", []):
        blob_key = entry.get("blob_key")
        if not blob_key:
            continue

        try:
            att = fetch_json(f"{DATA_API}/blobs/{blob_key}/attestation-info")
        except Exception as exc:  # noqa: BLE001
            print(f"skip {blob_key}: attestation fetch failed ({exc})")
            continue

        inclusion = att.get("blob_inclusion_info", {})
        batch_header = inclusion.get("batch_header", {})
        rbn = batch_header.get("reference_block_number")
        if rbn is None:
            continue

        fixture = {
            "blob_key": blob_key,
            "reference_block_number": rbn,
            "batch_root": batch_header.get("batch_root"),
            "batch_header_hash": att.get("batch_header_hash"),
            "blob_index": inclusion.get("blob_index"),
            "quorum_results": att.get("attestation_info", {})
            .get("attestation", {})
            .get("QuorumResults", {}),
        }

        manifest.append(fixture)

        att_path = OUT_DIR / f"attestation_{blob_key[:16]}.json"
        with att_path.open("w", encoding="utf-8") as f:
            json.dump(att, f, indent=2)

        try:
            cert = fetch_json(f"{DATA_API}/blobs/{blob_key}/certificate")
            cert_path = OUT_DIR / f"certificate_{blob_key[:16]}.json"
            with cert_path.open("w", encoding="utf-8") as f:
                json.dump(cert, f, indent=2)
        except Exception as exc:  # noqa: BLE001
            print(f"warn {blob_key}: certificate fetch failed ({exc})")

        print(f"ok {blob_key} rbn={rbn}")

    manifest_path = OUT_DIR / "batch_manifest.json"
    with manifest_path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"Wrote {len(manifest)} entries to {manifest_path}")


if __name__ == "__main__":
    main()