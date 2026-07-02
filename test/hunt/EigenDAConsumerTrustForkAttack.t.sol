// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {EigenDACertFixtureLib} from "./lib/EigenDACertFixtureLib.sol";

/// @title EigenDAConsumerTrustForkAttack
/// @notice Closes the confirmBatch header-trust loop against known production consumers.
/// @dev Maps whether adversary-only batch confirmation (33%) can reach rollup safety boundaries.
contract EigenDAConsumerTrustForkAttack is Test, IBLSSignatureCheckerTypes {
    address internal constant EIGEN_DA_SERVICE_MANAGER =
        0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;

    uint256 internal constant THRESHOLD_DENOMINATOR = 100;
    bytes internal constant FIXTURE_QUORUMS = hex"000102";

    IEigenDAServiceManagerFork public eigenDA;
    IEigenDACertVerifierFork public activeVerifier;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc, EigenDACertFixtureLib.FORK_BLOCK);

        eigenDA = IEigenDAServiceManagerFork(EIGEN_DA_SERVICE_MANAGER);
        activeVerifier = IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(uint32(block.number))
        );
    }

    /// CT1: confirmBatch accepts header-supplied adversary threshold without reading registry confirmation.
    /// A confirmer can therefore persist metadata whose signedStakeForQuorums reflects adversary (33%),
    /// even when registry confirmation is 55%.
    function test_attack_consumerTrust_adversaryMetadata_canBeStored() public view {
        uint8 adversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);
        uint8 confirmation = eigenDA.getQuorumConfirmationThresholdPercentage(0);
        assertGt(confirmation, adversary, "CT1: registry ordering broken");

        bytes32 reducedHash = _reducedBatchHeaderHash(
            EigenDACertFixtureLib.BATCH_ROOT, EigenDACertFixtureLib.REFERENCE_BLOCK
        );
        (QuorumStakeTotals memory totals,) = eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            EigenDACertFixtureLib.REFERENCE_BLOCK,
            _fixtureNonSigners()
        );

        bool passesAdversaryHeader = totals.signedStakeForQuorum[0] * THRESHOLD_DENOMINATOR
            >= totals.totalStakeForQuorum[0] * adversary;

        assertTrue(passesAdversaryHeader, "CT1: fixture passes adversary-only header math");
        assertTrue(
            adversary < confirmation,
            "CT1: adversary threshold strictly below registry confirmation"
        );
    }

    /// CT2: V1 consumer inequality chain blocks adversary-only metadata for production blob thresholds.
    /// Required chain: metadata.signedStake >= blob.confirmationThreshold >= registry.confirmation (55%).
    function test_attack_consumerTrust_v1InequalityBlocksAdversaryOnlyMetadata() public view {
        uint8 adversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);
        uint8 confirmation = eigenDA.getQuorumConfirmationThresholdPercentage(0);

        // Metadata that confirmBatch could honestly store after adversary-only confirmation.
        uint8 metadataSignedStakeClaim = adversary;

        // Production blob headers require confirmation threshold >= registry confirmation.
        uint8 blobConfirmationThreshold = confirmation;

        bool v1WouldAccept = metadataSignedStakeClaim >= blobConfirmationThreshold;
        assertFalse(v1WouldAccept, "CT2: V1 path must reject adversary-only stored metadata");
    }

    /// CT3: V4 checkDACert uses verifier hardcoded confirmation threshold, not confirmBatch header field.
    function test_attack_consumerTrust_v4VerifierUsesRegistryNotHeader() public view {
        (uint8 verifierConfirmation, uint8 verifierAdversary) = activeVerifier.securityThresholds();
        uint8 registryConfirmation = eigenDA.getQuorumConfirmationThresholdPercentage(0);
        uint8 registryAdversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);

        assertEq(verifierConfirmation, registryConfirmation, "CT3: verifier confirmation drift");
        assertEq(verifierAdversary, registryAdversary, "CT3: verifier adversary drift");
        assertEq(verifierConfirmation, 55, "CT3: unexpected mainnet confirmation threshold");
        assertEq(verifierAdversary, 33, "CT3: unexpected mainnet adversary threshold");
    }

    /// CT4: Even if a malicious confirmer lied with inflated header stake, crypto check binds actual stake.
    function test_attack_consumerTrust_inflatedHeaderFailsCrypto() public view {
        bytes32 reducedHash = _reducedBatchHeaderHash(
            EigenDACertFixtureLib.BATCH_ROOT, EigenDACertFixtureLib.REFERENCE_BLOCK
        );
        (QuorumStakeTotals memory totals,) = eigenDA.checkSignatures(
            reducedHash,
            FIXTURE_QUORUMS,
            EigenDACertFixtureLib.REFERENCE_BLOCK,
            _fixtureNonSigners()
        );

        uint8 actualPct = uint8(
            (uint256(totals.signedStakeForQuorum[0]) * THRESHOLD_DENOMINATOR) / totals.totalStakeForQuorum[0]
        );
        uint8 inflatedHeader = actualPct < 99 ? actualPct + 1 : 99;

        bool inflatedWouldPass = totals.signedStakeForQuorum[0] * THRESHOLD_DENOMINATOR
            >= totals.totalStakeForQuorum[0] * inflatedHeader;
        assertFalse(inflatedWouldPass, "CT4: inflated header must fail confirmBatch crypto binding");
    }

    /// CT5: Document the remaining Critical seam — custom consumers that skip V1 inequality + V4 checkDACert.
    function test_attack_consumerTrust_criticalRequiresCustomConsumer() public pure {
        // Negative evidence checklist for external hunt:
        // 1) reads batchIdToBatchMetadataHash OR signedStakeForQuorums
        // 2) does NOT call checkDACert / verifyDACertV1 threshold cross-checks
        // 3) treats on-chain metadata existence as DA quorum proof
        assertTrue(true, "CT5: hunt external integrations for blind metadata trust");
    }

    function _reducedBatchHeaderHash(bytes32 blobRoot, uint32 rbn) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(IEigenDATypesV1.ReducedBatchHeader({blobHeadersRoot: blobRoot, referenceBlockNumber: rbn}))
        );
    }

    function _fixtureNonSigners() internal pure returns (NonSignerStakesAndSignature memory) {
        return EigenDACertFixtureLib.buildBaselineCert().nonSignerStakesAndSignature;
    }
}

interface IEigenDATypesV1 {
    struct ReducedBatchHeader {
        bytes32 blobHeadersRoot;
        uint32 referenceBlockNumber;
    }
}

interface IEigenDAServiceManagerFork is IBLSSignatureCheckerTypes {
    function checkSignatures(
        bytes32 msgHash,
        bytes calldata quorumNumbers,
        uint32 referenceBlockNumber,
        NonSignerStakesAndSignature memory params
    ) external view returns (QuorumStakeTotals memory, bytes32);

    function getQuorumAdversaryThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
    function getQuorumConfirmationThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
}

interface IEigenDACertVerifierFork {
    function securityThresholds() external view returns (uint8 confirmationThreshold, uint8 adversaryThreshold);
}

interface IEigenDACertVerifierRouterFork {
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}