// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {EigenDACertFixtureLib, CertTypes} from "./lib/EigenDACertFixtureLib.sol";

/// @title EigenDACertRBNBoundaryForkAttack
/// @notice Phase 3 Priority #4: RBN boundary, stale window, and stake-index transition edges.
contract EigenDACertRBNBoundaryForkAttack is Test {
    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    uint8 internal constant STATUS_SUCCESS = 1;

    IEigenDACertVerifierFork public verifier;

    bytes internal baselineCert;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc, EigenDACertFixtureLib.FORK_BLOCK);

        verifier = IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER)
                .getCertVerifierAt(EigenDACertFixtureLib.REFERENCE_BLOCK)
        );
        baselineCert = abi.encode(EigenDACertFixtureLib.buildBaselineCert());
    }

    /// RB0: Baseline cert verifies at its historical RBN.
    function test_attack_baseline_atCanonicalRBN_success() public view {
        assertEq(verifier.checkDACert(baselineCert), STATUS_SUCCESS, "RB0: baseline rejected");
    }

    /// RB1: RBN equal to current fork block must fail (BLSSignatureChecker: RBN < block.number).
    function test_attack_RBN_equalCurrentBlock_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number);

        assertNotEq(verifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL RB1");
    }

    /// RB2: RBN one below fork block with unchanged attestation must fail (context mismatch).
    function test_attack_RBN_oneBelowForkBlock_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number - 1);

        assertNotEq(verifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL RB2");
    }

    /// RB3: Shifted RBN to stale-boundary block (fork - 300) with unchanged attestation must fail.
    function test_attack_shiftedRBN_staleBoundary_rejected() public view {
        uint32 stale = IEigenDAServiceManagerFork(SERVICE_MANAGER).BLOCK_STALE_MEASURE();
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number - stale);

        assertNotEq(verifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL RB3");
    }

    /// RB4: Shifted RBN one block past stale window (fork - 301) must fail.
    function test_attack_shiftedRBN_pastStaleBoundary_rejected() public view {
        uint32 stale = IEigenDAServiceManagerFork(SERVICE_MANAGER).BLOCK_STALE_MEASURE();
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number - stale - 1);

        assertNotEq(verifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL RB4");
    }

    /// RB5: Stale total stake index remains invalid at shifted-but-valid RBN (fork - 10).
    function test_attack_staleStakeIndex_atRecentRBN_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = uint32(block.number - 10);
        cert.nonSignerStakesAndSignature.totalStakeIndices[0] =
            EigenDACertFixtureLib.QUORUM0_TOTAL_STAKE_INDEX - 1;

        assertNotEq(verifier.checkDACert(abi.encode(cert)), STATUS_SUCCESS, "CRITICAL RB5");
    }

    /// RB6: Router rejects future RBN when resolving verifier.
    function test_attack_router_futureRBN_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(IEigenDACertVerifierRouterFork.RBNInFuture.selector, uint32(block.number + 1))
        );
        IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(uint32(block.number + 1));
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
}

interface IEigenDACertVerifierRouterFork {
    error RBNInFuture(uint32 referenceBlockNumber);
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}

interface IEigenDAServiceManagerFork {
    function BLOCK_STALE_MEASURE() external view returns (uint32);
    function checkSignatures(
        bytes32 msgHash,
        bytes calldata quorumNumbers,
        uint32 referenceBlockNumber,
        IBLSSignatureCheckerTypes.NonSignerStakesAndSignature memory params
    ) external view returns (IBLSSignatureCheckerTypes.QuorumStakeTotals memory, bytes32);
}