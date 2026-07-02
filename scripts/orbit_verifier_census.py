#!/usr/bin/env python3
"""Quick filter: enumerate EigenDA Orbit SequencerInbox deployments and classify eigenDACertVerifier status."""

import json
import os
import subprocess
import sys
from collections import Counter

RPCS = {
    "eth-mainnet": os.environ.get("RPC_MAINNET", "https://eth-mainnet.g.alchemy.com/v2/uRHZx6BMHe1tc35r49YV3"),
    "eth-sepolia": "https://ethereum-sepolia-rpc.publicnode.com",
    "arb-sepolia": "https://sepolia-rollup.arbitrum.io/rpc",
    "arb-mainnet": "https://arb1.arbitrum.io/rpc",
    "base-sepolia": "https://sepolia.base.org",
    "base-mainnet": "https://mainnet.base.org",
}

CREATORS = [
    ("eth-mainnet", "0xdD6258539c41687B9afd38983c0456493423C73d", 21000000),
    ("eth-sepolia", "0x5af6fe79EB79A8177268ab143f31f7e0A9b7Fd53", 8000000),
    ("arb-sepolia", "0x0F7f71c48c6278422736a4a9441cd1d59ba0C2dB", 100000000),
    ("arb-mainnet", "0x4231Dd9e6717aB9a9ABC5618d8a4Fcf1a432F698", 200000000),
    ("base-sepolia", "0xfc2a0CD44A6CB0b72d5a7F8Db2C044F62db50781", 10000000),
    ("base-mainnet", "0xcC272c9249d1638B7985eFb84c0E9Cdc001b73F7", 10000000),
]

TOPIC = "0x481277de518d1f364b196166b90219b996fba76138a3dc84e7fe02540eb1cbdb"
HOSTED = {
    "0x787c88e70900f6ae10e7b9d18024482895ebd1eb",
    "0xb1ffa45789f1e3ea513d58202389c8eea1e6de4e",
}
ZERO = "0x0000000000000000000000000000000000000000"

MANUAL = [
    ("eth-sepolia", "docs-L1-sepolia-ref", "0x8b4b9BA6715aB493073d9e8426f3E9eb8404f12a"),
    ("eth-mainnet", "docs-L1-mainnet-ref", "0x128f64272804f17502A189A862449F2C8d6B5448"),
    ("arb-sepolia", "docs-L2-arb-sepolia-ref", "0xf099152D84dd3473442Ee659276b6d374c008c5a"),
    ("base-sepolia", "docs-L2-base-sepolia-ref", "0x28303a297e31ac5376047b128867e9D339B58Bf0"),
    ("arb-sepolia", "Discovery-AltLayer-L3", "0x28688B47599E629B0DdFcF3caa470664e6aa5411"),
]


def run(cmd):
    return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True).strip()


def classify(addr: str) -> str:
    a = addr.lower()
    if a == ZERO:
        return "DISABLED"
    if a in HOSTED:
        return "HOSTED_V1"
    try:
        code = run(["cast", "code", addr, "--rpc-url", RPCS["eth-mainnet"]])
        if code in ("0x", ""):
            return "BROKEN_NONZERO"
    except Exception:
        pass
    return "CUSTOM"


def probe(net: str, seq: str):
    rpc = RPCS[net]
    try:
        code = run(["cast", "code", seq, "--rpc-url", rpc])
        if code in ("0x", ""):
            return "NO_CODE", "NO_CODE", None
        verifier = run(["cast", "call", seq, "eigenDACertVerifier()(address)", "--rpc-url", rpc]).split()[0]
        status = classify(verifier) if verifier else "UNKNOWN"
        batch_count = None
        try:
            batch_count = int(run(["cast", "call", seq, "batchCount()(uint256)", "--rpc-url", rpc]).split()[0])
        except Exception:
            pass
        return verifier, status, batch_count
    except subprocess.CalledProcessError:
        return "NO_FN", "NOT_EIGENDA_INBOX", None
    except Exception as e:
        return "ERR", str(e), None


def decode_addrs(data: str):
    hexdata = data[2:] if data.startswith("0x") else data
    return ["0x" + hexdata[i : i + 64][-40:] for i in range(0, len(hexdata), 64)]


def main():
    results = []

    print("=== ROLLUP CREATOR ENUMERATION ===")
    for net, creator, from_block in CREATORS:
        rpc = RPCS[net]
        try:
            logs_raw = run([
                "cast", "logs", "--json", "--rpc-url", rpc,
                "--address", creator, TOPIC,
                "--from-block", str(from_block), "--to-block", "latest",
            ])
            logs = json.loads(logs_raw)
        except Exception as e:
            print(f"{net}: FAILED ({e})")
            continue

        print(f"\n{net}: {len(logs)} rollups (creator {creator})")
        for i, log in enumerate(logs):
            rollup = "0x" + log["topics"][1][-40:]
            addrs = decode_addrs(log.get("data", ""))
            if len(addrs) < 6:
                continue
            seq = addrs[5]
            verifier, status, batches = probe(net, seq)
            block = int(log["blockNumber"], 16)
            row = {
                "net": net, "name": f"rollup-{i}", "rollup": rollup, "seq": seq,
                "verifier": verifier, "status": status, "batches": batches, "block": block,
            }
            results.append(row)
            print(f"  [{i}] block={block} rollup={rollup}")
            print(f"       seq={seq} verifier={verifier} status={status} batches={batches}")

    print("\n=== MANUAL PROBES ===")
    for net, name, seq in MANUAL:
        verifier, status, batches = probe(net, seq)
        results.append({
            "net": net, "name": name, "rollup": "", "seq": seq,
            "verifier": verifier, "status": status, "batches": batches, "block": "",
        })
        print(f"{net}|{name}|{seq}|{verifier}|{status}|batches={batches}")

    print("\n=== SUMMARY ===")
    print(dict(Counter(r["status"] for r in results)))
    print("\nDISABLED (verifier=0):")
    for r in results:
        if r["status"] == "DISABLED":
            print(f"  {r['net']} {r['name']} seq={r['seq']} batches={r['batches']}")
    print("\nBROKEN_NONZERO (non-zero but no code):")
    for r in results:
        if r["status"] == "BROKEN_NONZERO":
            print(f"  {r['net']} {r['name']} seq={r['seq']} verifier={r['verifier']}")


if __name__ == "__main__":
    main()