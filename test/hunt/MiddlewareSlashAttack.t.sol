// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {
    IAllocationManager,
    IAllocationManagerTypes
} from "eigenlayer-contracts/src/contracts/interfaces/IAllocationManager.sol";
import {OperatorSet} from "eigenlayer-contracts/src/contracts/interfaces/IAllocationManager.sol";
import {IStrategy} from "eigenlayer-contracts/src/contracts/interfaces/IStrategy.sol";
import {IStrategyManager} from "eigenlayer-contracts/src/contracts/interfaces/IStrategyManager.sol";
import {IVetoableSlasherErrors} from "../../src/interfaces/IVetoableSlasher.sol";
import {IVetoableSlasherTypes} from "../../src/interfaces/IVetoableSlasher.sol";
import {ISlasherErrors} from "../../src/interfaces/ISlasher.sol";
import {IStakeRegistry} from "../../src/interfaces/IStakeRegistry.sol";

import "../unit/InstantSlasher.t.sol";
import "../unit/VetoableSlasher.t.sol";

/// @title MiddlewareSlashAttack
/// @notice Offensive PoCs for middleware ↔ core slashing seams (Instant + Vetoable slashers).

contract MiddlewareSlashAttack_Instant is InstantSlasherTest {
    /// M1: Instant slash+burn cannot double-pay via second clear.
    function test_attack_instantSlashBurn_noDoubleClear() public {
        _setupOperatorForSlashing();
        IAllocationManagerTypes.SlashingParams memory params = _getPartialSlashingParams();

        vm.prank(slasher);
        uint256 slashId = instantSlasher.fulfillSlashingRequestAndBurnOrRedistribute(params);

        OperatorSet memory opSet = OperatorSet({avs: address(serviceManager), id: 0});
        uint secondClear = IStrategyManager(coreDeployment.strategyManager)
            .clearBurnOrRedistributableSharesByStrategy(opSet, slashId, mockStrategy);
        assertEq(secondClear, 0, "ATTACK M1: double-clear paid twice");
    }

    /// M2: Slash-only path records burn shares; clear pays once without inflation.
    function test_attack_instantSlashThenClear_singlePayout() public {
        _setupOperatorForSlashing();
        IAllocationManagerTypes.SlashingParams memory params = _getPartialSlashingParams();

        vm.prank(slasher);
        uint256 slashId = instantSlasher.fulfillSlashingRequest(params);

        OperatorSet memory opSet = OperatorSet({avs: address(serviceManager), id: 0});
        uint pending = IStrategyManager(coreDeployment.strategyManager)
            .getBurnOrRedistributableShares(opSet, slashId, mockStrategy);
        assertGt(pending, 0, "ATTACK M2: slash should record pending burn shares");

        uint paid = IStrategyManager(coreDeployment.strategyManager)
            .clearBurnOrRedistributableSharesByStrategy(opSet, slashId, mockStrategy);
        assertGt(paid, 0, "ATTACK M2: clear should pay pending shares");

        uint secondPaid = IStrategyManager(coreDeployment.strategyManager)
            .clearBurnOrRedistributableSharesByStrategy(opSet, slashId, mockStrategy);
        assertEq(secondPaid, 0, "ATTACK M2: second clear inflated payout");
    }

    /// M3: Partial slash cannot exceed requested wad (stake weight bounded).
    function testFuzz_attack_partialSlash_weightBounded(uint96 slashBips) public {
        slashBips = uint96(bound(slashBips, 1, 9_999));
        _setupOperatorForSlashing();

        uint96 stakeBefore = stakeRegistry.weightOfOperatorForQuorum(0, operatorWallet.key.addr);
        assertGt(stakeBefore, 0, "precondition: operator has stake");

        IAllocationManagerTypes.SlashingParams memory params = _getPartialSlashingParams();
        params.wadsToSlash[0] = (uint256(slashBips) * 1e18) / 10_000;

        vm.prank(slasher);
        instantSlasher.fulfillSlashingRequest(params);

        uint96 stakeAfter = stakeRegistry.weightOfOperatorForQuorum(0, operatorWallet.key.addr);
        uint96 minExpected = stakeBefore - (stakeBefore * slashBips / 10_000) - 1;
        assertGe(stakeAfter, minExpected, "ATTACK M3: slash removed more than wad allows");
        assertLe(stakeAfter, stakeBefore, "ATTACK M3: stake increased after slash");
    }

    /// M4: Non-slasher cannot fulfill slash request (access control).
    function test_attack_nonSlasherCannotFulfill() public {
        _setupOperatorForSlashing();
        IAllocationManagerTypes.SlashingParams memory params = _getPartialSlashingParams();

        address attacker = address(0xBEEF);
        vm.prank(attacker);
        vm.expectRevert(ISlasherErrors.OnlySlasher.selector);
        instantSlasher.fulfillSlashingRequest(params);
    }
}

contract MiddlewareSlashAttack_Vetoable is VetoableSlasherTest {
    /// M5: Cannot fulfill vetoable slash before veto window elapses.
    function test_attack_vetoableFulfillBeforeWindow_reverts() public {
        IAllocationManagerTypes.SlashingParams memory params = _getFullSlashingParams();

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(params);

        vm.prank(slasher);
        vm.expectRevert(IVetoableSlasherErrors.VetoPeriodNotPassed.selector);
        vetoableSlasher.fulfillSlashingRequest(0);
    }

    /// M6: Cancelled vetoable slash cannot be fulfilled (no delayed drain).
    function test_attack_vetoableCancelledCannotFulfill() public {
        IAllocationManagerTypes.SlashingParams memory params = _getFullSlashingParams();

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(params);

        vm.prank(vetoCommittee);
        vetoableSlasher.cancelSlashingRequest(0);

        vm.roll(block.number + vetoWindowBlocks + 1);

        vm.prank(slasher);
        vm.expectRevert(IVetoableSlasherErrors.SlashingRequestIsCancelled.selector);
        vetoableSlasher.fulfillSlashingRequest(0);
    }

    /// M7: Requeue after cancel reuses pending slash slot (getSlashCount id) — no double-slash.
    function test_attack_vetoableRequeueAfterCancel_reusesSlashSlot() public {
        _setupOperatorForSlashing();

        IAllocationManagerTypes.SlashingParams memory params = _getFullSlashingParams();

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(params);

        vm.prank(vetoCommittee);
        vetoableSlasher.cancelSlashingRequest(0);

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(params);

        OperatorSet memory opSet = OperatorSet({avs: address(serviceManager), id: 0});
        uint slashCount = IAllocationManager(coreDeployment.allocationManager).getSlashCount(opSet);
        assertEq(slashCount, 0, "ATTACK M7: cancelled queue should not slash");

        (,, IVetoableSlasherTypes.SlashingStatus status0) = vetoableSlasher.slashingRequests(0);
        assertEq(uint8(status0), uint8(IVetoableSlasherTypes.SlashingStatus.Requested));

        vm.roll(block.number + vetoWindowBlocks + 1);
        vm.prank(slasher);
        vetoableSlasher.fulfillSlashingRequest(0);

        slashCount = IAllocationManager(coreDeployment.allocationManager).getSlashCount(opSet);
        assertEq(slashCount, 1, "ATTACK M7: requeued slash should fulfill exactly once");
    }

    /// M8: Slasher can overwrite a matured pending slash before fulfill (trusted-role griefing only).
    function test_attack_vetoableOverwritePendingSlash_beforeFulfill() public {
        _setupOperatorForSlashing();

        IAllocationManagerTypes.SlashingParams memory fullParams = _getFullSlashingParams();
        IAllocationManagerTypes.SlashingParams memory partialParams = _getPartialSlashingParams();

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(fullParams);

        vm.roll(block.number + vetoWindowBlocks + 1);

        vm.prank(slasher);
        vetoableSlasher.queueSlashingRequest(partialParams);

        (IAllocationManagerTypes.SlashingParams memory stored,,) = vetoableSlasher.slashingRequests(0);
        assertEq(stored.wadsToSlash[0], partialParams.wadsToSlash[0], "ATTACK M8: overwrite changed slash params");

        vm.roll(block.number + vetoWindowBlocks + 1);

        vm.prank(slasher);
        vetoableSlasher.fulfillSlashingRequest(0);

        uint96 stakeAfter = stakeRegistry.weightOfOperatorForQuorum(0, operatorWallet.key.addr);
        assertEq(stakeAfter, 1 ether, "ATTACK M8: fulfilled overwritten partial slash, not full");
    }
}