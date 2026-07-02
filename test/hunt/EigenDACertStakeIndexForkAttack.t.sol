// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {BN254} from "../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {IStakeRegistry} from "../../src/interfaces/IStakeRegistry.sol";
import {EigenDACertFixtureLib, CertTypes} from "./lib/EigenDACertFixtureLib.sol";

/// @title EigenDACertStakeIndexForkAttack
/// @notice Phase 3: stake-table manipulation while keeping BLS fields intact.
/// @dev StakeRegistry._validateStakeUpdateAtBlockNumber enforces exactly one valid index per
///      (quorum, RBN) and (operator, quorum, RBN). Lower indices revert at the reference block.
contract EigenDACertStakeIndexForkAttack is Test, IBLSSignatureCheckerTypes {
    using BN254 for BN254.G1Point;

    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    address internal constant REGISTRY_COORDINATOR = 0x0BAAc79acD45A023E19345c352d8a7a83C4e5656;

    uint8 internal constant STATUS_SUCCESS = 1;
    uint8 internal constant CONFIRMATION_THRESHOLD = 55;
    uint256 internal constant SCAN_WINDOW = 12;

    IEigenDACertVerifierFork public activeVerifier;
    IStakeRegistry public stakeRegistry;

    bytes internal baselineCert;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc, EigenDACertFixtureLib.FORK_BLOCK);

        activeVerifier = IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER)
                .getCertVerifierAt(EigenDACertFixtureLib.REFERENCE_BLOCK)
        );
        stakeRegistry = IStakeRegistry(IRegistryCoordinatorFork(REGISTRY_COORDINATOR).stakeRegistry());

        baselineCert = abi.encode(EigenDACertFixtureLib.buildBaselineCert());
    }

    /// SI0: Baseline quorum-0 signed stake must meet 55% (sanity before mutation sweep).
    function test_attack_baseline_quorum0_stakeMargin() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        (QuorumStakeTotals memory totals,) = IEigenDAServiceManagerFork(SERVICE_MANAGER).checkSignatures(
            EigenDACertFixtureLib.batchHash(cert.batchHeader),
            cert.signedQuorumNumbers,
            cert.batchHeader.referenceBlockNumber,
            cert.nonSignerStakesAndSignature
        );

        uint256 signed = totals.signedStakeForQuorum[0];
        uint256 total = totals.totalStakeForQuorum[0];
        assertGt(total, 0, "SI0: zero total stake");
        assertGe(signed * 100, total * CONFIRMATION_THRESHOLD, "SI0: baseline below threshold");
    }

    /// SI0b: Stale totalStakeIndex (canonical - 1) is not valid at RBN — must not verify.
    function test_attack_staleTotalStakeIndex_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
            EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX - 1;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI0b");
    }

    /// SI0c: Stale non-signer stake index (canonical - 1) is not valid at RBN — must not verify.
    function test_attack_staleNonSignerStakeIndex_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] =
            EigenDACertFixtureLib.QUORUM0_NONSIGNER_STAKE_INDEX_0 - 1;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI0c");
    }

    /// SI1: Scan window below canonical — no alternate valid total stake index at RBN.
    function test_attack_scan_noAlternateTotalStakeIndexAtRBN() public view {
        uint96 canonicalTotal = stakeRegistry.getTotalStakeAtBlockNumberFromIndex(
            0, EigenDACertFixtureLib.REFERENCE_BLOCK, EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX
        );

        uint256 start = _scanStart(EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX);
        uint256 validAlternates;

        for (uint256 i = start; i < EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX; i++) {
            try stakeRegistry.getTotalStakeAtBlockNumberFromIndex(0, EigenDACertFixtureLib.REFERENCE_BLOCK, i) returns (
                uint96 totalAtIndex
            ) {
                validAlternates++;
                assertGe(totalAtIndex, canonicalTotal, "SI1: valid lower index with lower stake");
            } catch {}
        }

        assertEq(validAlternates, 0, "SI1: unexpected valid alternate total stake index at RBN");
    }

    /// SI2: Scan window below canonical — no alternate valid non-signer stake index at RBN.
    function test_attack_scan_noAlternateNonSignerStakeIndexAtRBN() public view {
        bytes32[2] memory opIds = [
            EigenDACertFixtureLib.NONSIGNER_OP_ID_0,
            EigenDACertFixtureLib.NONSIGNER_OP_ID_1
        ];
        uint32[2] memory canonicalIndices = [
            EigenDACertFixtureLib.QUORUM0_NONSIGNER_STAKE_INDEX_0,
            EigenDACertFixtureLib.QUORUM0_NONSIGNER_STAKE_INDEX_1
        ];

        uint256 validAlternates;

        for (uint256 n = 0; n < opIds.length; n++) {
            uint96 canonicalStake = stakeRegistry.getStakeAtBlockNumberAndIndex(
                0, EigenDACertFixtureLib.REFERENCE_BLOCK, opIds[n], canonicalIndices[n]
            );

            uint256 start = _scanStart(canonicalIndices[n]);
            for (uint256 i = start; i < canonicalIndices[n]; i++) {
                try stakeRegistry.getStakeAtBlockNumberAndIndex(
                    0, EigenDACertFixtureLib.REFERENCE_BLOCK, opIds[n], i
                ) returns (uint96 stakeAtIndex) {
                    validAlternates++;
                    assertGe(stakeAtIndex, canonicalStake, "SI2: valid lower index with lower stake");
                } catch {}
            }
        }

        assertEq(validAlternates, 0, "SI2: unexpected valid alternate non-signer stake index at RBN");
    }

    /// SI3: Combined stale indices (total + both non-signers) must not verify.
    function test_attack_combined_staleStakeIndices_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));

        cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
            EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX - 1;
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] =
            EigenDACertFixtureLib.QUORUM0_NONSIGNER_STAKE_INDEX_0 - 1;
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][1] =
            EigenDACertFixtureLib.QUORUM0_NONSIGNER_STAKE_INDEX_1 - 1;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI3");
    }

    /// SI4: Swap non-signer stake indices between operators (wrong operator binding).
    function test_attack_swapNonSignerStakeIndices_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        uint32 tmp = cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0];
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] =
            cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][1];
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][1] = tmp;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI4");
    }

    /// SI5: Ancient non-signer stake index (0) is stale at RBN — must not verify.
    function test_attack_ancientNonSignerStakeIndex_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] = 0;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI5");
    }

    /// SI6: Cross-quorum totalStakeIndex graft (quorum-1 index on quorum-0 slot) must not verify.
    function test_attack_crossQuorumTotalStakeIndex_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
            cert.nonSignerStakesAndSignature.totalStakeIndices[1];

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI6");
    }

    /// SI7: Future totalStakeIndex (canonical + 1) must not verify.
    function test_attack_futureTotalStakeIndex_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
            EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX + 1;

        assertNotEq(activeVerifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL SI7");
    }

    /// SI8: Only the canonical totalStakeIndex is valid at RBN (registry-level proof).
    function test_attack_onlyCanonicalTotalStakeIndex_validAtRBN() public view {
        uint96 canonical = stakeRegistry.getTotalStakeAtBlockNumberFromIndex(
            0, EigenDACertFixtureLib.REFERENCE_BLOCK, EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX
        );
        assertGt(canonical, 0, "SI8: canonical total stake zero");

        bool staleIndexReadable;
        try stakeRegistry.getTotalStakeAtBlockNumberFromIndex(
            0, EigenDACertFixtureLib.REFERENCE_BLOCK, EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX - 1
        ) returns (uint96) {
            staleIndexReadable = true;
        } catch {}

        assertFalse(staleIndexReadable, "SI8: stale total stake index readable at RBN");
    }

    function _scanStart(uint256 canonicalIndex) internal pure returns (uint256) {
        return canonicalIndex > SCAN_WINDOW ? canonicalIndex - SCAN_WINDOW : 0;
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
}

interface IEigenDACertVerifierRouterFork {
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}

interface IRegistryCoordinatorFork {
    function stakeRegistry() external view returns (address);
}

interface IEigenDAServiceManagerFork {
    function checkSignatures(
        bytes32 msgHash,
        bytes calldata quorumNumbers,
        uint32 referenceBlockNumber,
        IBLSSignatureCheckerTypes.NonSignerStakesAndSignature memory params
    ) external view returns (IBLSSignatureCheckerTypes.QuorumStakeTotals memory, bytes32);
}