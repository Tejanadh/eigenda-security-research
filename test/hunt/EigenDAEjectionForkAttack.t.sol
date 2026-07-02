// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {IEjectionManager} from "../../src/interfaces/IEjectionManager.sol";
import {IStakeRegistry} from "../../src/interfaces/IStakeRegistry.sol";
import {ISlashingRegistryCoordinator} from "../../src/interfaces/ISlashingRegistryCoordinator.sol";

/// @title EigenDAEjectionForkAttack
/// @notice Offensive mainnet-fork PoCs for live middleware EjectionManager rate limits and access control.
/// @dev EigenDAEjectionManager (per-operator delay/cooldown) is NOT deployed on mainnet as of fork block.
contract EigenDAEjectionForkAttack is Test {
    address internal constant EJECTION_MANAGER = 0x130d8EA0052B45554e4C99079B84df292149Bd5E;
    address internal constant REGISTRY_COORDINATOR = 0x0BAAc79acD45A023E19345c352d8a7a83C4e5656;
    address internal constant STAKE_REGISTRY = 0x006124Ae7976137266feeBFb3F4D2BE4C073139D;
    address internal constant DA_OPS_MULTISIG = 0x002721B4790d97dC140a049936aA710152Ba92D5;

    uint16 internal constant BIPS_DENOMINATOR = 10_000;

    IEjectionManager public ejectionManager;
    IStakeRegistry public stakeRegistry;
    ISlashingRegistryCoordinator public registryCoordinator;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc);

        ejectionManager = IEjectionManager(EJECTION_MANAGER);
        stakeRegistry = IStakeRegistry(STAKE_REGISTRY);
        registryCoordinator = ISlashingRegistryCoordinator(REGISTRY_COORDINATOR);
    }

    /// EJ0: Live wiring — coordinator ejector points at middleware EjectionManager.
    function test_attack_ejection_liveWiring_intact() public view {
        assertEq(address(registryCoordinator.ejector()), EJECTION_MANAGER, "EJ0: ejector wiring drift");
        assertEq(address(ejectionManager.stakeRegistry()), STAKE_REGISTRY, "EJ0: stake registry drift");
    }

    /// EJ1: Non-privileged caller cannot invoke ejectOperators.
    function test_attack_ejection_nonEjector_reverts() public {
        bytes32[][] memory operatorIds = _emptyOperatorIds();

        vm.prank(address(0xBEEF));
        vm.expectRevert("Ejector: Only owner or ejector can eject");
        ejectionManager.ejectOperators(operatorIds);
    }

    /// EJ2: Owner is not an ejector — cannot bypass rate limit via isEjector path.
    function test_attack_ejection_ownerNotMarkedEjector() public view {
        assertFalse(ejectionManager.isEjector(DA_OPS_MULTISIG), "EJ2: owner incorrectly flagged as ejector");
        assertEq(IOwnableFork(EJECTION_MANAGER).owner(), DA_OPS_MULTISIG, "EJ2: owner address drift");
    }

    /// EJ3: Quorum 0/1 rate-limit params match expected 3-day / 33.33% deployment config.
    function test_attack_ejection_quorumRateLimitParams_live() public view {
        (uint32 window0, uint16 pct0) = ejectionManager.quorumEjectionParams(0);
        (uint32 window1, uint16 pct1) = ejectionManager.quorumEjectionParams(1);

        assertEq(window0, 259_200, "EJ3: Q0 window drift");
        assertEq(pct0, 3333, "EJ3: Q0 percent drift");
        assertEq(window1, 259_200, "EJ3: Q1 window drift");
        assertEq(pct1, 3333, "EJ3: Q1 percent drift");
    }

    /// EJ4: amountEjectableForQuorum is non-zero and bounded by configured percent of live stake.
    function test_attack_ejection_amountEjectable_boundedByConfig() public view {
        uint96 totalStake0 = stakeRegistry.getCurrentTotalStake(0);
        uint96 totalStake1 = stakeRegistry.getCurrentTotalStake(1);
        assertGt(totalStake0, 0, "EJ4: Q0 total stake zero");
        assertGt(totalStake1, 0, "EJ4: Q1 total stake zero");

        uint256 ejectable0 = ejectionManager.amountEjectableForQuorum(0);
        uint256 ejectable1 = ejectionManager.amountEjectableForQuorum(1);

        uint256 max0 = (uint256(totalStake0) * 3333) / BIPS_DENOMINATOR;
        uint256 max1 = (uint256(totalStake1) * 3333) / BIPS_DENOMINATOR;

        assertLe(ejectable0, max0, "CRITICAL EJ4: Q0 ejectable exceeds configured cap");
        assertLe(ejectable1, max1, "CRITICAL EJ4: Q1 ejectable exceeds configured cap");
        assertGt(ejectable0, 0, "EJ4: Q0 ejectable unexpectedly zero");
        assertGt(ejectable1, 0, "EJ4: Q1 ejectable unexpectedly zero");
    }

    /// EJ5: Prior ejection history reduces remaining ejectable stake within window.
    function test_attack_ejection_priorHistory_reducesHeadroom() public view {
        (uint256 ts0, uint256 stake0) = ejectionManager.stakeEjectedForQuorum(0, 0);
        assertGt(ts0, 0, "EJ5: no Q0 ejection history on mainnet");
        assertGt(stake0, 0, "EJ5: zero stake in Q0 ejection history");

        uint256 ejectable0 = ejectionManager.amountEjectableForQuorum(0);
        uint96 totalStake0 = stakeRegistry.getCurrentTotalStake(0);
        uint256 max0 = (uint256(totalStake0) * 3333) / BIPS_DENOMINATOR;

        assertLt(ejectable0, max0, "EJ5: history did not reduce Q0 headroom");
    }

    /// EJ6: Empty operator list is a no-op (no revert, no state corruption).
    function test_attack_ejection_emptyOperatorIds_noop() public {
        bytes32[][] memory operatorIds = _emptyOperatorIds();

        vm.prank(DA_OPS_MULTISIG);
        ejectionManager.ejectOperators(operatorIds);
    }

    /// EJ7: Zero operator id is a silent no-op on owner path (ejectOperator swallows downstream failure).
    function test_attack_ejection_zeroOperatorId_ownerSilentNoop() public {
        bytes32[][] memory operatorIds = new bytes32[][](2);
        operatorIds[0] = new bytes32[](1);
        operatorIds[0][0] = bytes32(0);
        operatorIds[1] = new bytes32[](0);

        vm.prank(DA_OPS_MULTISIG);
        ejectionManager.ejectOperators(operatorIds);
    }

    /// EJ8: Registry coordinator only accepts ejections from configured ejector.
    function test_attack_ejection_directCoordinatorCall_reverts() public {
        address operator = registryCoordinator.getOperatorFromId(
            0x298a5d7f39ddadc4ea6ec53dfe8f53da3bcb79f78959d6f0b052db493af7a750
        );

        vm.prank(address(0xBEEF));
        vm.expectRevert();
        registryCoordinator.ejectOperator(operator, hex"00");
    }

    function _emptyOperatorIds() internal pure returns (bytes32[][] memory operatorIds) {
        operatorIds = new bytes32[][](2);
        operatorIds[0] = new bytes32[](0);
        operatorIds[1] = new bytes32[](0);
    }
}

interface IOwnableFork {
    function owner() external view returns (address);
}