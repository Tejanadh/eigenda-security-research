// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {CertTypes} from "./lib/EigenDACertFixtureLib.sol";
import {GeneratedMultiBatchFixtures} from "./generated/GeneratedMultiBatchFixtures.sol";

/// @title EigenDACertMultiBatchForkAttack
/// @notice Phase 3 Priority #2: multi-batch replay with diverse operator participation.
contract EigenDACertMultiBatchForkAttack is Test, IBLSSignatureCheckerTypes {
    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;

    uint8 internal constant STATUS_SUCCESS = 1;
    uint8 internal constant CONFIRMATION_THRESHOLD = 55;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }
    }

    function _fixtures() internal pure returns (GeneratedMultiBatchFixtures.BatchFixture[] memory) {
        return GeneratedMultiBatchFixtures.loadAll();
    }

    /// MB0: Every encoded batch fixture verifies SUCCESS on its historical fork.
    function test_attack_allBatches_baseline_success() public {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            _fork(fixtures[i].forkBlock);
            IEigenDACertVerifierFork verifier = _verifier(fixtures[i].referenceBlockNumber);
            uint8 status = verifier.checkDACert(fixtures[i].encodedCert);
            assertEq(status, STATUS_SUCCESS, string.concat("MB0: ", fixtures[i].name));
        }
    }

    /// MB1: Quorum-0 signed stake meets threshold on every batch (stake math sanity).
    function test_attack_allBatches_quorum0_stakeMargin() public {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            _fork(fixtures[i].forkBlock);
            CertTypes.EigenDACertV3 memory cert =
                abi.decode(fixtures[i].encodedCert, (CertTypes.EigenDACertV3));
            (QuorumStakeTotals memory totals,) = IEigenDAServiceManagerFork(SERVICE_MANAGER).checkSignatures(
                _batchHash(cert.batchHeader),
                cert.signedQuorumNumbers,
                cert.batchHeader.referenceBlockNumber,
                cert.nonSignerStakesAndSignature
            );
            assertGt(totals.totalStakeForQuorum[0], 0, string.concat("MB1-total:", fixtures[i].name));
            assertGe(
                totals.signedStakeForQuorum[0] * 100,
                totals.totalStakeForQuorum[0] * CONFIRMATION_THRESHOLD,
                string.concat("MB1-margin:", fixtures[i].name)
            );
        }
    }

    /// MB2: Stale totalStakeIndex rejected on every batch.
    function test_attack_allBatches_staleTotalStakeIndex_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            _fork(fixtures[i].forkBlock);
            CertTypes.EigenDACertV3 memory cert =
                abi.decode(fixtures[i].encodedCert, (CertTypes.EigenDACertV3));
            cert.nonSignerStakesAndSignature.totalStakeIndices[0] -= 1;

            uint8 status = _verifier(fixtures[i].referenceBlockNumber).checkDACert(abi.encode(cert));
            assertNotEq(status, STATUS_SUCCESS, string.concat("CRITICAL MB2:", fixtures[i].name));
        }
    }

    /// MB3: Stale non-signer stake index rejected on every batch.
    function test_attack_allBatches_staleNonSignerStakeIndex_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            _fork(fixtures[i].forkBlock);
            CertTypes.EigenDACertV3 memory cert =
                abi.decode(fixtures[i].encodedCert, (CertTypes.EigenDACertV3));
            cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] -= 1;

            uint8 status = _verifier(fixtures[i].referenceBlockNumber).checkDACert(abi.encode(cert));
            assertNotEq(status, STATUS_SUCCESS, string.concat("CRITICAL MB3:", fixtures[i].name));
        }
    }

    /// MB4: Cross-quorum totalStakeIndex graft rejected on every batch.
    function test_attack_allBatches_crossQuorumTotalStakeIndex_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            _fork(fixtures[i].forkBlock);
            CertTypes.EigenDACertV3 memory cert =
                abi.decode(fixtures[i].encodedCert, (CertTypes.EigenDACertV3));
            cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
                cert.nonSignerStakesAndSignature.totalStakeIndices[1];

            uint8 status = _verifier(fixtures[i].referenceBlockNumber).checkDACert(abi.encode(cert));
            assertNotEq(status, STATUS_SUCCESS, string.concat("CRITICAL MB4:", fixtures[i].name));
        }
    }

    /// MB5: Cross-batch graft — low-margin attestation on different batch root (alt_batch_root).
    function test_attack_crossBatch_graftHeader_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory low = _byName("low_margin_q0_73");
        GeneratedMultiBatchFixtures.BatchFixture memory alt = _byName("alt_batch_root");

        _fork(low.forkBlock);
        CertTypes.EigenDACertV3 memory cert = abi.decode(low.encodedCert, (CertTypes.EigenDACertV3));
        CertTypes.EigenDACertV3 memory other = abi.decode(alt.encodedCert, (CertTypes.EigenDACertV3));
        assertNotEq(cert.batchHeader.batchRoot, other.batchHeader.batchRoot, "MB5-setup: same batch root");
        cert.batchHeader.batchRoot = other.batchHeader.batchRoot;

        uint8 status = _verifier(low.referenceBlockNumber).checkDACert(abi.encode(cert));
        assertNotEq(status, STATUS_SUCCESS, "CRITICAL MB5");
    }

    /// MB6: Cross-batch graft — attestation from batch A, inclusion from batch B (same RBN).
    function test_attack_crossBatch_graftInclusion_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory a = _byName("high_margin_q0_99_a");
        GeneratedMultiBatchFixtures.BatchFixture memory b = _byName("high_margin_q0_99_b");

        _fork(a.forkBlock);
        CertTypes.EigenDACertV3 memory certA = abi.decode(a.encodedCert, (CertTypes.EigenDACertV3));
        CertTypes.EigenDACertV3 memory certB = abi.decode(b.encodedCert, (CertTypes.EigenDACertV3));
        certA.blobInclusionInfo = certB.blobInclusionInfo;

        uint8 status = _verifier(a.referenceBlockNumber).checkDACert(abi.encode(certA));
        assertNotEq(status, STATUS_SUCCESS, "CRITICAL MB6");
    }

    function _byName(string memory name)
        internal
        view
        returns (GeneratedMultiBatchFixtures.BatchFixture memory out)
    {
        GeneratedMultiBatchFixtures.BatchFixture[] memory fixtures = _fixtures();
        for (uint256 i = 0; i < fixtures.length; i++) {
            if (keccak256(bytes(fixtures[i].name)) == keccak256(bytes(name))) {
                return fixtures[i];
            }
        }
        revert("fixture not found");
    }

    function _fork(uint32 forkBlock) internal {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        vm.createSelectFork(rpc, forkBlock);
    }

    function _verifier(uint32 rbn) internal view returns (IEigenDACertVerifierFork) {
        return IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(rbn)
        );
    }

    function _batchHash(CertTypes.BatchHeaderV2 memory header) internal pure returns (bytes32) {
        return keccak256(abi.encode(header));
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
}

interface IEigenDACertVerifierRouterFork {
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}

interface IEigenDAServiceManagerFork {
    function checkSignatures(
        bytes32 msgHash,
        bytes calldata quorumNumbers,
        uint32 referenceBlockNumber,
        IBLSSignatureCheckerTypes.NonSignerStakesAndSignature memory params
    ) external view returns (IBLSSignatureCheckerTypes.QuorumStakeTotals memory, bytes32);
}