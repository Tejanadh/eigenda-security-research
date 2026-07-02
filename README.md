# EigenDA Security Research

Offensive security research on [EigenDA](https://github.com/Layr-Labs/eigenda) and EigenLayer middleware integration paths. Mainnet-fork PoCs, cert mutation tests, ejection logic, and Orbit deployment census.

**Status:** Closed — no Critical found. Strong negative evidence on internal paths and production Orbit deployments.

## Scope

| Area | Tests | Result |
|------|-------|--------|
| Cert verification (V4 `checkDACert`) | Mutation, multi-batch, RBN boundary, stake index, quorum strip | Cleared |
| Task validation (`confirmBatch`) | Fork attacks on header/stake seams | Seam documented, not exploitable via known consumers |
| Ejection manager | Fork offensive tests | Cleared |
| Consumer trust | V1 inequality + V4 verifier vs header `signedStakeForQuorums` | Mitigated in known integrations |
| Orbit `eigenDACertVerifier` census | Mainnet + testnet deployment scan | Only active mainnet chain (Syndicate) has verifier **enabled** |

## Repository layout

```
test/hunt/          # Foundry fork-attack PoCs (59+ test cases across files)
scripts/            # Orbit verifier census tooling
```

## Setup

These tests are written against the [eigenlayer-middleware](https://github.com/Layr-Labs/eigenlayer-middleware) layout. Clone middleware, then overlay this repo's `test/hunt` directory:

```bash
git clone https://github.com/Layr-Labs/eigenlayer-middleware.git eigenlayer-middleware-hunt
cd eigenlayer-middleware-hunt
forge install

# Overlay hunt tests (or clone this repo into test/hunt)
git clone https://github.com/tejanadh/eigenda-security-research.git /tmp/eigenda-hunt
cp -r /tmp/eigenda-hunt/test/hunt/* test/hunt/
cp /tmp/eigenda-hunt/scripts/* scripts/ 2>/dev/null || mkdir -p scripts && cp /tmp/eigenda-hunt/scripts/* scripts/

# Env
export RPC_MAINNET="https://your-mainnet-rpc"
```

## Run tests

```bash
# All hunt tests (skipped without RPC_MAINNET)
forge test --match-path "test/hunt/*" -vv

# Consumer trust closure tests
forge test --match-contract EigenDAConsumerTrustForkAttack -vv

# Cert verifier fork attacks
forge test --match-contract EigenDACertVerifierForkAttack -vv
```

## Orbit verifier census

```bash
export RPC_MAINNET="https://your-mainnet-rpc"
python3 scripts/orbit_verifier_census.py
```

## Key findings

### 1. `confirmBatch` header-trust seam (real, contained)

`EigenDAServiceManager.confirmBatch` checks crypto stake against whatever `signedStakeForQuorums` the confirmer puts in the header — not the registry's 55% confirmation threshold. A confirmer can persist metadata claiming 33% (adversary) when real stake is higher.

**Why not Critical today:**

- V4 `checkDACert` re-verifies BLS signatures at hardcoded 55%; never reads `batchIdToBatchMetadataHash`.
- V1 `verifyDACertV1` enforces `metadata.signedStake >= blob.confirmationThreshold >= registry.confirmation`.
- Production Orbit chain (Syndicate) deploys with hosted V1 verifier enabled.

### 2. Orbit deployment census

| Deployment | `eigenDACertVerifier()` | Activity |
|----------|------------------------|----------|
| **Syndicate** (mainnet L2) `0x12ad349e5d72b582856290736e0f13fe5fa57aa4` | `0x787c88E...` (hosted V1) | **33,733** batches |
| Arb Sepolia test rollups | `0x0` or broken non-zero | ~1 batch each |
| L3 testnet refs (Arb/Base Sepolia) | `0x0` (by design) | Reference only |

The only mainnet `Create Rollup` tx on EigenDA's hosted creator (`0xdD625...`) explicitly passes the hosted V1 verifier in deploy calldata.

### 3. Verdict

Pivot. Internal middleware + cert paths exhausted. External consumer blind-trust path mitigated in known integrations. `eigenDACertVerifier == 0` + meaningful mainnet activity does not exist.

## Hunt test files

| File | Target |
|------|--------|
| `EigenDAForkAttack.t.sol` | `confirmBatch` ↔ stake registry seams |
| `EigenDATaskValidationForkAttack.t.sol` | Task validation paths |
| `EigenDACertVerifierForkAttack.t.sol` | V4 cert verifier |
| `EigenDACertMutationForkAttack.t.sol` | Cert field mutations |
| `EigenDACertMultiBatchForkAttack.t.sol` | Multi-batch mutations |
| `EigenDACertQuorum0MinimalForkAttack.t.sol` | Quorum-0 minimal certs |
| `EigenDACertRBNBoundaryForkAttack.t.sol` | Reference block number edges |
| `EigenDACertStakeIndexForkAttack.t.sol` | Stake index handling |
| `EigenDACertCrossBatchForkAttack.t.sol` | Cross-batch attacks |
| `EigenDAConsumerTrustForkAttack.t.sol` | External consumer trust closure |
| `EigenDAEjectionForkAttack.t.sol` | Ejection manager |
| `MiddlewareSlashAttack.t.sol` | Middleware slashing |
| `MiddlewareTableAttack.t.sol` | Table calculator paths |

## Contact

[tejanadh927@gmail.com](mailto:tejanadh927@gmail.com) | [@TEJANadh10](https://x.com/TEJANadh10)