// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {
    KeyRegistrar,
    IKeyRegistrarTypes
} from "eigenlayer-contracts/src/contracts/permissions/KeyRegistrar.sol";
import {IAllocationManager} from
    "eigenlayer-contracts/src/contracts/interfaces/IAllocationManager.sol";
import {IAVSRegistrar} from "eigenlayer-contracts/src/contracts/interfaces/IAVSRegistrar.sol";
import {IKeyRegistrar} from "eigenlayer-contracts/src/contracts/interfaces/IKeyRegistrar.sol";
import {IOperatorTableCalculatorTypes} from
    "eigenlayer-contracts/src/contracts/interfaces/IOperatorTableCalculator.sol";
import {IStrategy} from "eigenlayer-contracts/src/contracts/interfaces/IStrategy.sol";
import {
    OperatorSet,
    OperatorSetLib
} from "eigenlayer-contracts/src/contracts/libraries/OperatorSetLib.sol";
import {BN254} from "eigenlayer-contracts/src/contracts/libraries/BN254.sol";

import {BN254TableCalculator} from "../../src/middlewareV2/tableCalculator/BN254TableCalculator.sol";
import {MockEigenLayerDeployer} from "../unit/middlewareV2/MockDeployer.sol";
import {BLSWallet, OperatorWalletLib} from "../utils/OperatorWalletLib.sol";

contract BN254TableCalculatorHarness is BN254TableCalculator {
    constructor(
        IKeyRegistrar _keyRegistrar,
        IAllocationManager _allocationManager,
        uint256 _LOOKAHEAD_BLOCKS
    ) BN254TableCalculator(_keyRegistrar, _allocationManager, _LOOKAHEAD_BLOCKS) {}

    function exposed_getOperatorWeights(
        OperatorSet calldata operatorSet
    ) external view returns (address[] memory operators, uint256[][] memory weights) {
        return _getOperatorWeights(operatorSet);
    }
}

/// @title MiddlewareTableAttack
/// @notice Offensive PoCs for BN254TableCalculator ↔ AllocationManager desync seams.
contract MiddlewareTableAttack is MockEigenLayerDeployer, IOperatorTableCalculatorTypes {
    using BN254 for BN254.G1Point;
    using OperatorSetLib for OperatorSet;

    BN254TableCalculatorHarness public calculator;

    address public avs = address(0xA11CE);
    address public keyedOperator = address(0xBEEF);
    address public unkeyedOperator = address(0xCAFE);

    IStrategy public strategy1 = IStrategy(address(0x100));
    IStrategy public strategy2 = IStrategy(address(0x200));

    OperatorSet public operatorSet;
    uint256 public constant LOOKAHEAD = 100;

    BN254.G1Point bn254G1Key;
    BN254.G2Point bn254G2Key;
    uint256 bn254PrivKey;

    function setUp() public {
        _deployMockEigenLayer();

        calculator = new BN254TableCalculatorHarness(
            IKeyRegistrar(address(keyRegistrar)),
            IAllocationManager(address(allocationManagerMock)),
            LOOKAHEAD
        );

        operatorSet = OperatorSet({avs: avs, id: 0});

        allocationManagerMock.setAVSRegistrar(avs, IAVSRegistrar(avs));

        vm.prank(avs);
        keyRegistrar.configureOperatorSet(operatorSet, IKeyRegistrarTypes.CurveType.BN254);

        BLSWallet memory blsWallet = OperatorWalletLib.createBLSWallet(777);
        bn254PrivKey = blsWallet.privateKey;

        bn254G2Key.X[1] = blsWallet.publicKeyG2.X[1];
        bn254G2Key.X[0] = blsWallet.publicKeyG2.X[0];
        bn254G2Key.Y[1] = blsWallet.publicKeyG2.Y[1];
        bn254G2Key.Y[0] = blsWallet.publicKeyG2.Y[0];

        bn254G1Key = BN254.generatorG1().scalar_mul(bn254PrivKey);

        _registerOperatorKey(keyedOperator, operatorSet, bn254G1Key, bn254G2Key, bn254PrivKey);
    }

    function _registerOperatorKey(
        address operator,
        OperatorSet memory set,
        BN254.G1Point memory g1Key,
        BN254.G2Point memory g2Key,
        uint256 privKey
    ) internal {
        bytes memory pubkey = abi.encode(g1Key.X, g1Key.Y, g2Key.X, g2Key.Y);
        bytes memory signature = _generateBN254Signature(operator, set, pubkey, privKey);
        vm.prank(operator);
        keyRegistrar.registerKey(operator, set, pubkey, signature);
    }

    function _generateBN254Signature(
        address operator,
        OperatorSet memory set,
        bytes memory pubkey,
        uint256 privKey
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                keyRegistrar.BN254_KEY_REGISTRATION_TYPEHASH(),
                operator,
                set.avs,
                set.id,
                keccak256(pubkey)
            )
        );
        bytes32 messageHash = keyRegistrar.domainSeparator();
        messageHash = keccak256(abi.encodePacked("\x19\x01", messageHash, structHash));

        BN254.G1Point memory msgPoint = BN254.hashToG1(messageHash);
        BN254.G1Point memory signature = msgPoint.scalar_mul(privKey);

        return abi.encode(signature.X, signature.Y);
    }

    function _setupOperatorSet(
        address[] memory operators,
        IStrategy[] memory strategies,
        uint256[][] memory minSlashableStake
    ) internal {
        allocationManagerMock.setMembersInOperatorSet(operatorSet, operators);
        allocationManagerMock.setStrategiesInOperatorSet(operatorSet, strategies);
        allocationManagerMock.setMinimumSlashableStake(
            operatorSet, operators, strategies, minSlashableStake
        );
    }

    /// T1: Slashable AM member without BN254 key is excluded from cert table (desync surface).
    function test_attack_slashableMemberWithoutKey_excludedFromTable() public {
        address[] memory operators = new address[](2);
        operators[0] = keyedOperator;
        operators[1] = unkeyedOperator;

        IStrategy[] memory strategies = new IStrategy[](1);
        strategies[0] = strategy1;

        uint256[][] memory minSlashableStake = new uint256[][](2);
        minSlashableStake[0] = new uint256[](1);
        minSlashableStake[0][0] = 1_000e18;
        minSlashableStake[1] = new uint256[](1);
        minSlashableStake[1][0] = 2_000e18;

        _setupOperatorSet(operators, strategies, minSlashableStake);

        BN254OperatorSetInfo memory table = calculator.calculateOperatorTable(operatorSet);
        assertEq(table.numOperators, 1, "ATTACK T1: unkeyed slashable operator leaked into table");

        address[] memory members = allocationManagerMock.getMembers(operatorSet);
        assertEq(members.length, 2, "precondition: both operators are AM members");
    }

    /// T2: Table weights must equal summed min slashable stake for keyed operators.
    function test_attack_tableWeightMatchesSlashableStake() public {
        address[] memory operators = new address[](1);
        operators[0] = keyedOperator;

        IStrategy[] memory strategies = new IStrategy[](2);
        strategies[0] = strategy1;
        strategies[1] = strategy2;

        uint256[][] memory minSlashableStake = new uint256[][](1);
        minSlashableStake[0] = new uint256[](2);
        minSlashableStake[0][0] = 500e18;
        minSlashableStake[0][1] = 300e18;

        _setupOperatorSet(operators, strategies, minSlashableStake);

        (address[] memory tableOps, uint256[][] memory tableWeights) =
            calculator.exposed_getOperatorWeights(operatorSet);

        assertEq(tableOps.length, 1, "precondition");
        assertEq(tableWeights[0][0], 800e18, "ATTACK T2: table weight desynced from slashable stake");

        BN254OperatorSetInfo memory table = calculator.calculateOperatorTable(operatorSet);
        assertEq(table.totalWeights[0], 800e18, "ATTACK T2: aggregate weight desynced");
    }

    /// T3: Fuzz — table never includes zero-slashable operators and weights stay bounded.
    function testFuzz_attack_tableWeightSum_bounded(uint96 stakeA, uint96 stakeB) public {
        stakeA = uint96(bound(stakeA, 1, type(uint96).max / 2));
        stakeB = uint96(bound(stakeB, 1, type(uint96).max / 2));

        address[] memory operators = new address[](2);
        operators[0] = keyedOperator;
        operators[1] = unkeyedOperator;

        IStrategy[] memory strategies = new IStrategy[](2);
        strategies[0] = strategy1;
        strategies[1] = strategy2;

        uint256[][] memory minSlashableStake = new uint256[][](2);
        minSlashableStake[0] = new uint256[](2);
        minSlashableStake[0][0] = stakeA;
        minSlashableStake[0][1] = stakeB;
        minSlashableStake[1] = new uint256[](2);
        minSlashableStake[1][0] = 0;
        minSlashableStake[1][1] = 0;

        _setupOperatorSet(operators, strategies, minSlashableStake);

        (address[] memory tableOps, uint256[][] memory tableWeights) =
            calculator.exposed_getOperatorWeights(operatorSet);

        assertEq(tableOps.length, 1, "ATTACK T3: zero-stake operator included");
        assertEq(tableOps[0], keyedOperator, "ATTACK T3: wrong operator in table");
        assertLe(tableWeights[0][0], uint256(stakeA) + uint256(stakeB), "ATTACK T3: weight inflated");
        assertGe(tableWeights[0][0], uint256(stakeA) + uint256(stakeB) - 1, "ATTACK T3: weight deflated");
    }

    /// T4: getOperatorWeights for unregistered operator returns empty (no phantom weight).
    function test_attack_unregisteredOperator_returnsEmptyWeight() public {
        address[] memory operators = new address[](1);
        operators[0] = keyedOperator;

        IStrategy[] memory strategies = new IStrategy[](1);
        strategies[0] = strategy1;

        uint256[][] memory minSlashableStake = new uint256[][](1);
        minSlashableStake[0] = new uint256[](1);
        minSlashableStake[0][0] = 1_000e18;

        _setupOperatorSet(operators, strategies, minSlashableStake);

        uint256[] memory weights = calculator.getOperatorWeights(operatorSet, unkeyedOperator);
        assertEq(weights.length, 0, "ATTACK T4: phantom weight for non-member");
    }
}