// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {EigenDACertFixtureLib, CertTypes} from "./lib/EigenDACertFixtureLib.sol";

/// @title EigenDACertCrossBatchForkAttack
/// @notice Phase 3 Priority 2-3: multi-batch consistency and cross-batch grafting.
/// @dev Uses manifest fixtures from collect_batch_fixtures.py (RBN ~25443008 batches).
contract EigenDACertCrossBatchForkAttack is Test {
    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;

    uint8 internal constant STATUS_SUCCESS = 1;

    uint32 internal constant BASELINE_RBN = EigenDACertFixtureLib.REFERENCE_BLOCK;

    bytes32 internal constant GRAFT_BATCH_ROOT =
        0x60d6f3458816de3b500e57a589787a1b0b1be93b6d3a87a14c2ae2bd525361d4;
    uint32 internal constant GRAFT_RBN = 25_443_008;
    uint32 internal constant GRAFT_FORK_BLOCK = GRAFT_RBN + 10;

    bytes32 internal constant GRAFT_BATCH_ROOT_B =
        0xa25ceb44dd083fe0f4e291bc28d2ecd0a9e429b47cb549856c1dcac20735475e;

    string internal rpc;

    function setUp() public {
        rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }
        _forkBaseline();
    }

    function _forkBaseline() internal {
        vm.createSelectFork(rpc, EigenDACertFixtureLib.FORK_BLOCK);
    }

    function _forkGraft() internal {
        vm.createSelectFork(rpc, GRAFT_FORK_BLOCK);
    }

    function _baselineVerifier() internal view returns (IEigenDACertVerifierFork) {
        return IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(BASELINE_RBN)
        );
    }

    function _graftVerifier() internal view returns (IEigenDACertVerifierFork) {
        return IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(GRAFT_RBN)
        );
    }

    function _baselineCert() internal pure returns (bytes memory) {
        return abi.encode(EigenDACertFixtureLib.buildBaselineCert());
    }

    /// CB0: Baseline cert still verifies on its historical fork.
    function test_attack_baseline_success() public view {
        assertEq(_baselineVerifier().checkDACert(_baselineCert()), STATUS_SUCCESS, "CB0: baseline rejected");
    }

    /// CB1: Graft attestation onto a different batch root (same RBN) — inclusion must fail.
    function test_attack_graftAttestation_wrongBatchRoot_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.batchRoot = GRAFT_BATCH_ROOT;

        assertNotEq(_baselineVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB1");
    }

    /// CB2: Graft attestation onto different batch root AND different RBN — must fail.
    function test_attack_graftAttestation_wrongBatchRootAndRBN_rejected() public {
        _forkGraft();

        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.batchRoot = GRAFT_BATCH_ROOT;
        cert.batchHeader.referenceBlockNumber = GRAFT_RBN;

        assertNotEq(_graftVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB2");
    }

    /// CB3: Keep baseline attestation but swap to second graft batch root at graft RBN.
    function test_attack_graftBatchRootB_atGraftRBN_rejected() public {
        _forkGraft();

        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.batchRoot = GRAFT_BATCH_ROOT_B;
        cert.batchHeader.referenceBlockNumber = GRAFT_RBN;

        assertNotEq(_graftVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB3");
    }

    /// CB4: Baseline attestation with graft RBN only (root unchanged) — stake/BLS context mismatch.
    function test_attack_graftRBN_only_rejected() public {
        _forkGraft();

        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = GRAFT_RBN;

        assertNotEq(_graftVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB4");
    }

    /// CB5: Graft batch root at baseline RBN — inclusion path must fail.
    function test_attack_graftBatchRoot_atBaselineRBN_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.batchRoot = GRAFT_BATCH_ROOT_B;

        assertNotEq(_baselineVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB5");
    }

    /// CB6: Future graft RBN on baseline fork — must fail stale/RBN checks.
    function test_attack_graftRBN_inFuture_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(_baselineCert(), (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number);

        assertNotEq(_baselineVerifier().checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL CB6");
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
}

interface IEigenDACertVerifierRouterFork {
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}