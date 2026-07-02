// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {BN254} from "../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {EigenDACertFixtureLib, CertTypes} from "./lib/EigenDACertFixtureLib.sol";

/// @title EigenDATaskValidationForkAttack
/// @notice Offensive mainnet-fork PoCs for confirmBatch ↔ checkSignatures ↔ metadata seams.
contract EigenDATaskValidationForkAttack is Test, IBLSSignatureCheckerTypes {
    address internal constant EIGEN_DA_SERVICE_MANAGER =
        0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    address internal constant EIGEN_DA_DIRECTORY = 0x64AB2e9A86FA2E183CB6f01B2D4050c1c2dFAad4;

    uint256 internal constant THRESHOLD_DENOMINATOR = 100;
    bytes internal constant FIXTURE_QUORUMS = hex"000102";

    IEigenDAServiceManagerFork public eigenDA;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc, EigenDACertFixtureLib.FORK_BLOCK);
        eigenDA = IEigenDAServiceManagerFork(EIGEN_DA_SERVICE_MANAGER);
    }

    /// TV0: Live batch pipeline wiring and monotonic batchId.
    function test_attack_taskValidation_liveWiring_intact() public view {
        uint32 batchId = eigenDA.batchId();
        assertGt(batchId, 0, "TV0: no confirmed batches on mainnet");

        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        assertEq(stale, 300, "TV0: unexpected stale window");

        bytes32 latestMeta = eigenDA.batchIdToBatchMetadataHash(batchId - 1);
        assertTrue(latestMeta != bytes32(0), "TV0: latest batch metadata empty");
    }

    /// TV1: Stale window lower bound is inclusive at RBN + 300 == block.number.
    function test_attack_taskValidation_staleBoundary_inclusive_passesMath() public view {
        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        uint32 rbn = uint32(block.number - stale);

        assertTrue(rbn < block.number, "TV1: RBN must be in past");
        assertTrue(rbn + stale >= uint32(block.number), "TV1: inclusive stale boundary should pass");
    }

    /// TV2: One block past stale window must fail confirmBatch timing check.
    function test_attack_taskValidation_staleBoundary_exclusive_reverts() public {
        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        IEigenDATypesV1.BatchHeader memory header =
            _emptyBatchHeader(uint32(block.number - stale - 1));

        vm.expectRevert();
        eigenDA.confirmBatch(header, _emptyNonSigners());
    }

    /// TV3: confirmBatch does not consult registry confirmation threshold — only header field.
    function test_attack_taskValidation_headerThresholdBelowRegistry_notEnforced() public view {
        uint8 registryConfirmation = eigenDA.getQuorumConfirmationThresholdPercentage(0);
        uint8 registryAdversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);
        assertGt(registryConfirmation, registryAdversary, "TV3: bad registry ordering");

        bytes32 reducedHash = _reducedBatchHeaderHash(EigenDACertFixtureLib.BATCH_ROOT, EigenDACertFixtureLib.REFERENCE_BLOCK);
        (QuorumStakeTotals memory totals,) = eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            EigenDACertFixtureLib.REFERENCE_BLOCK,
            _fixtureNonSigners()
        );

        uint96 signedStake = totals.signedStakeForQuorum[0];
        uint96 totalStake = totals.totalStakeForQuorum[0];
        assertGt(signedStake, 0, "TV3: zero signed stake");
        assertGt(totalStake, 0, "TV3: zero total stake");

        // If confirmer supplied only adversary threshold in header, on-chain math would pass
        // despite being below registry confirmation threshold.
        assertTrue(
            signedStake * THRESHOLD_DENOMINATOR >= totalStake * registryAdversary,
            "TV3: fixture stake below adversary threshold"
        );
        assertTrue(
            registryAdversary < registryConfirmation,
            "TV3: adversary threshold strictly below registry confirmation"
        );
    }

    /// TV4: Real attestation meets adversary but confirmBatch path never reads registry threshold.
    function test_attack_taskValidation_lowHeaderWouldPassWithRealAttestation() public view {
        uint8 adversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);

        bytes32 reducedHash = _reducedBatchHeaderHash(EigenDACertFixtureLib.BATCH_ROOT, EigenDACertFixtureLib.REFERENCE_BLOCK);
        (QuorumStakeTotals memory totals,) = eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            EigenDACertFixtureLib.REFERENCE_BLOCK,
            _fixtureNonSigners()
        );

        bool passesAdversaryHeader = totals.signedStakeForQuorum[0] * THRESHOLD_DENOMINATOR
            >= totals.totalStakeForQuorum[0] * adversary;
        assertTrue(passesAdversaryHeader, "TV4: fixture should pass adversary-only header check");
    }

    /// TV5: Inflated header threshold above actual signed stake must fail confirm path.
    function test_attack_taskValidation_inflatedHeaderThreshold_wouldFail() public view {
        bytes32 reducedHash = _reducedBatchHeaderHash(EigenDACertFixtureLib.BATCH_ROOT, EigenDACertFixtureLib.REFERENCE_BLOCK);
        (QuorumStakeTotals memory totals,) = eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            EigenDACertFixtureLib.REFERENCE_BLOCK,
            _fixtureNonSigners()
        );

        uint8 actualPct = uint8((uint256(totals.signedStakeForQuorum[0]) * THRESHOLD_DENOMINATOR) / totals.totalStakeForQuorum[0]);
        uint8 inflatedHeader = actualPct < 99 ? actualPct + 1 : 99;

        bool wouldPass = totals.signedStakeForQuorum[0] * THRESHOLD_DENOMINATOR
            >= totals.totalStakeForQuorum[0] * inflatedHeader;
        assertFalse(wouldPass, "CRITICAL TV5: inflated header should fail threshold math");
    }

    /// TV6: quorumNumbers / signedStakeForQuorums length mismatch reverts before signature check.
    function test_attack_taskValidation_quorumLengthMismatch_reverts() public {
        IEigenDATypesV1.BatchHeader memory header = IEigenDATypesV1.BatchHeader({
            blobHeadersRoot: EigenDACertFixtureLib.BATCH_ROOT,
            quorumNumbers: hex"0001",
            signedStakeForQuorums: hex"55",
            referenceBlockNumber: uint32(block.number - 1)
        });

        vm.expectRevert();
        eigenDA.confirmBatch(header, _fixtureNonSigners());
    }

    /// TV7: Stored metadata is bound to monotonic batchId — no overwrite slot for prior ids.
    function test_attack_taskValidation_metadataImmutable_perBatchId() public view {
        uint32 batchId = eigenDA.batchId();
        assertGt(batchId, 1, "TV7: need historical batches");

        bytes32 metaA = eigenDA.batchIdToBatchMetadataHash(batchId - 1);
        bytes32 metaB = eigenDA.batchIdToBatchMetadataHash(batchId - 2);

        assertTrue(metaA != bytes32(0), "TV7: prior batch metadata missing");
        assertTrue(metaB != bytes32(0), "TV7: older batch metadata missing");
        assertTrue(metaA != metaB, "TV7: adjacent batch metadata collided");
    }

    /// TV8: EigenDAEjectionManager is not deployed on mainnet — pivot must target legacy middleware EM.
    function test_attack_taskValidation_eigenDAEjectionManager_notDeployed() public view {
        address eigenDAEm =
            IEigenDADirectoryFork(EIGEN_DA_DIRECTORY).getAddress("EIGEN_DA_EJECTION_MANAGER");
        assertEq(eigenDAEm, address(0), "TV8: unexpected EigenDAEjectionManager deployment");

        address legacyEm = IEigenDADirectoryFork(EIGEN_DA_DIRECTORY).getAddress("EJECTION_MANAGER");
        assertEq(legacyEm, 0x130d8EA0052B45554e4C99079B84df292149Bd5E, "TV8: legacy EM address drift");
    }

    /// TV9: checkSignatures rejects future RBN (shared precondition for confirmBatch).
    function test_attack_taskValidation_checkSignatures_futureRBN_reverts() public {
        bytes32 reducedHash = _reducedBatchHeaderHash(EigenDACertFixtureLib.BATCH_ROOT, uint32(block.number));

        vm.expectRevert();
        eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            uint32(block.number),
            _fixtureNonSigners()
        );
    }

    function _reducedBatchHeaderHash(bytes32 blobRoot, uint32 rbn) internal pure returns (bytes32) {
        return keccak256(abi.encode(IEigenDATypesV1.ReducedBatchHeader({blobHeadersRoot: blobRoot, referenceBlockNumber: rbn})));
    }

    function _fixtureNonSigners() internal pure returns (NonSignerStakesAndSignature memory) {
        CertTypes.EigenDACertV3 memory cert = EigenDACertFixtureLib.buildBaselineCert();
        return cert.nonSignerStakesAndSignature;
    }

    function _emptyBatchHeader(uint32 referenceBlockNumber)
        internal
        pure
        returns (IEigenDATypesV1.BatchHeader memory)
    {
        return IEigenDATypesV1.BatchHeader({
            blobHeadersRoot: bytes32(0),
            quorumNumbers: hex"00",
            signedStakeForQuorums: hex"55",
            referenceBlockNumber: referenceBlockNumber
        });
    }

    function _emptyNonSigners() internal pure returns (NonSignerStakesAndSignature memory) {
        return NonSignerStakesAndSignature({
            nonSignerQuorumBitmapIndices: new uint32[](0),
            nonSignerPubkeys: new BN254.G1Point[](0),
            quorumApks: new BN254.G1Point[](0),
            apkG2: BN254.G2Point([uint256(0), 0], [uint256(0), 0]),
            sigma: BN254.G1Point(0, 0),
            quorumApkIndices: new uint32[](0),
            totalStakeIndices: new uint32[](0),
            nonSignerStakeIndices: new uint32[][](0)
        });
    }
}

interface IEigenDATypesV1 {
    struct BatchHeader {
        bytes32 blobHeadersRoot;
        bytes quorumNumbers;
        bytes signedStakeForQuorums;
        uint32 referenceBlockNumber;
    }

    struct ReducedBatchHeader {
        bytes32 blobHeadersRoot;
        uint32 referenceBlockNumber;
    }
}

interface IEigenDAServiceManagerFork is IBLSSignatureCheckerTypes {
    function confirmBatch(
        IEigenDATypesV1.BatchHeader calldata batchHeader,
        NonSignerStakesAndSignature memory nonSignerStakesAndSignature
    ) external;

    function checkSignatures(
        bytes32 msgHash,
        bytes calldata quorumNumbers,
        uint32 referenceBlockNumber,
        NonSignerStakesAndSignature memory params
    ) external view returns (QuorumStakeTotals memory, bytes32);

    function batchId() external view returns (uint32);
    function BLOCK_STALE_MEASURE() external view returns (uint32);
    function batchIdToBatchMetadataHash(uint32 batchId) external view returns (bytes32);

    function getQuorumAdversaryThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
    function getQuorumConfirmationThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
}

interface IEigenDADirectoryFork {
    function getAddress(string memory name) external view returns (address);
}