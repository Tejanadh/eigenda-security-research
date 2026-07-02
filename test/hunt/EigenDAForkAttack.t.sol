// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {BN254} from "../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {IStakeRegistry} from "../../src/interfaces/IStakeRegistry.sol";
import {IDelegationManager} from
    "eigenlayer-contracts/src/contracts/interfaces/IDelegationManager.sol";
import {
    IAllocationManager,
    OperatorSet
} from "eigenlayer-contracts/src/contracts/interfaces/IAllocationManager.sol";

/// @title EigenDAForkAttack
/// @notice Offensive mainnet-fork PoCs targeting EigenDA confirmBatch ↔ stake registry seams.
contract EigenDAForkAttack is Test, IBLSSignatureCheckerTypes {
    using BN254 for BN254.G1Point;

    // Mainnet EigenDA M2 deployment (middleware README)
    address internal constant EIGEN_DA_SERVICE_MANAGER =
        0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    address internal constant REGISTRY_COORDINATOR = 0x0BAAc79acD45A023E19345c352d8a7a83C4e5656;
    address internal constant STAKE_REGISTRY = 0x006124Ae7976137266feeBFb3F4D2BE4C073139D;
    address internal constant DELEGATION_MANAGER = 0x39053D51B77DC0d36036Fc1fCc8Cb819df8Ef37A;
    address internal constant ALLOCATION_MANAGER = 0x948a420b8CC1d6BFd0B6087C2E7c344a2CD0bc39;

    IEigenDAServiceManagerFork public eigenDA;
    IStakeRegistry public stakeRegistry;
    IAllocationManager public allocationManager;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc);

        eigenDA = IEigenDAServiceManagerFork(EIGEN_DA_SERVICE_MANAGER);
        stakeRegistry = IStakeRegistry(STAKE_REGISTRY);
        allocationManager = IAllocationManager(ALLOCATION_MANAGER);
    }

    /// EDA1: Live mainnet wiring — EigenDA → coordinator → stake → core.
    function test_attack_fork_mainnet_wiring_intact() public view {
        assertEq(address(eigenDA.registryCoordinator()), REGISTRY_COORDINATOR);
        assertEq(address(eigenDA.stakeRegistry()), STAKE_REGISTRY);
        assertEq(address(stakeRegistry.delegation()), DELEGATION_MANAGER);
        assertEq(
            address(IDelegationManagerExtended(DELEGATION_MANAGER).allocationManager()),
            ALLOCATION_MANAGER
        );

        uint32 batchId = eigenDA.batchId();
        assertGt(batchId, 0, "ATTACK EDA1: no batches ever confirmed on mainnet");

        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        assertGt(stale, 0, "ATTACK EDA1: zero stale measure");
        assertLe(stale, 10_000, "ATTACK EDA1: implausible stale window");
    }

    /// EDA2: Non-confirmer cannot drive confirmBatch (access control seam).
    function test_attack_confirmBatch_nonConfirmer_reverts() public {
        IEigenDATypesV1.BatchHeader memory header = _emptyBatchHeader(uint32(block.number - 1));
        NonSignerStakesAndSignature memory nonsigners = _emptyNonSigners();

        vm.prank(address(0xBEEF));
        vm.expectRevert();
        eigenDA.confirmBatch(header, nonsigners);
    }

    /// EDA3: Reference block in the future must revert (timing seam).
    function test_attack_confirmBatch_futureReferenceBlock_reverts() public {
        IEigenDATypesV1.BatchHeader memory header =
            _emptyBatchHeader(uint32(block.number + 1));
        NonSignerStakesAndSignature memory nonsigners = _emptyNonSigners();

        vm.expectRevert();
        eigenDA.confirmBatch(header, nonsigners);
    }

    /// EDA4: Reference block older than BLOCK_STALE_MEASURE must revert.
    function test_attack_confirmBatch_staleReferenceBlock_reverts() public {
        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        IEigenDATypesV1.BatchHeader memory header =
            _emptyBatchHeader(uint32(block.number - stale - 1));
        NonSignerStakesAndSignature memory nonsigners = _emptyNonSigners();

        vm.expectRevert();
        eigenDA.confirmBatch(header, nonsigners);
    }

    /// EDA5: Forged signature + low threshold header cannot confirm (validation seam).
    function test_attack_confirmBatch_garbageSignature_reverts() public {
        bytes memory quorumNumbers = hex"00";
        uint8 confirmThreshold = eigenDA.getQuorumConfirmationThresholdPercentage(0);

        IEigenDATypesV1.BatchHeader memory header = IEigenDATypesV1.BatchHeader({
            blobHeadersRoot: keccak256("attack-root"),
            quorumNumbers: quorumNumbers,
            signedStakeForQuorums: abi.encodePacked(confirmThreshold),
            referenceBlockNumber: uint32(block.number - 1)
        });

        NonSignerStakesAndSignature memory nonsigners = _emptyNonSigners();
        nonsigners.quorumApks = new BN254.G1Point[](1);
        nonsigners.quorumApkIndices = new uint32[](1);
        nonsigners.totalStakeIndices = new uint32[](1);
        nonsigners.nonSignerStakeIndices = new uint32[][](1);
        nonsigners.nonSignerStakeIndices[0] = new uint32[](0);
        nonsigners.sigma = BN254.G1Point(1, 2);

        vm.expectRevert();
        eigenDA.confirmBatch(header, nonsigners);
    }

    /// EDA6: Probe EigenDA ↔ AllocationManager slash path on live mainnet.
    function test_attack_fork_operatorSetSlashPath_probe() public view {
        OperatorSet memory opSet = OperatorSet({avs: EIGEN_DA_SERVICE_MANAGER, id: 0});
        uint256 slashCount = allocationManager.getSlashCount(opSet);

        // M2 mainnet RegistryCoordinator has no operatorSetsEnabled(); slash path is off-chain/trusted.
        assertEq(slashCount, 0, "ATTACK EDA6: unexpected on-chain slashes for EigenDA opSet 0");
    }

    /// EDA7: Total stake at reference block is non-zero for quorum 0 (confirmBatch precondition).
    function test_attack_fork_quorumStake_nonzeroAtReference() public view {
        uint32 refBlock = uint32(block.number - 1);
        uint96 totalStake = stakeRegistry.getCurrentTotalStake(0);
        assertGt(totalStake, 0, "ATTACK EDA7: quorum 0 has zero live stake");

        uint32 stale = eigenDA.BLOCK_STALE_MEASURE();
        assertGe(refBlock + stale, uint32(block.number), "ATTACK EDA7: ref block outside stale window");
    }

    /// EDA8: Threshold registry must require confirmation > adversary (quorum manipulation guard).
    function test_attack_fork_thresholdOrdering_enforced() public view {
        uint8 adversary = eigenDA.getQuorumAdversaryThresholdPercentage(0);
        uint8 confirmation = eigenDA.getQuorumConfirmationThresholdPercentage(0);
        assertGt(confirmation, adversary, "ATTACK EDA8: confirmation threshold not above adversary");
        assertTrue(eigenDA.getIsQuorumRequired(0), "ATTACK EDA8: quorum 0 not required");
    }

    function _emptyBatchHeader(
        uint32 referenceBlockNumber
    ) internal pure returns (IEigenDATypesV1.BatchHeader memory) {
        return IEigenDATypesV1.BatchHeader({
            blobHeadersRoot: bytes32(0),
            quorumNumbers: hex"00",
            signedStakeForQuorums: hex"55",
            referenceBlockNumber: referenceBlockNumber
        });
    }

    function _emptyNonSigners()
        internal
        pure
        returns (NonSignerStakesAndSignature memory)
    {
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
}

interface IEigenDAServiceManagerFork is IBLSSignatureCheckerTypes {
    function confirmBatch(
        IEigenDATypesV1.BatchHeader calldata batchHeader,
        NonSignerStakesAndSignature memory nonSignerStakesAndSignature
    ) external;

    function batchId() external view returns (uint32);
    function BLOCK_STALE_MEASURE() external view returns (uint32);
    function registryCoordinator() external view returns (address);
    function stakeRegistry() external view returns (address);

    function getQuorumAdversaryThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
    function getQuorumConfirmationThresholdPercentage(uint8 quorumNumber) external view returns (uint8);
    function getIsQuorumRequired(uint8 quorumNumber) external view returns (bool);
}

interface IDelegationManagerExtended {
    function allocationManager() external view returns (address);
}