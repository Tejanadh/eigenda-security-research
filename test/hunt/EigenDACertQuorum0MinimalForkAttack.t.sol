// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {CertTypes} from "./lib/EigenDACertFixtureLib.sol";
import {EigenDACertQuorumStripLib} from "./lib/EigenDACertQuorumStripLib.sol";
import {GeneratedMultiBatchFixtures} from "./generated/GeneratedMultiBatchFixtures.sol";

/// @title EigenDACertQuorum0MinimalForkAttack
/// @notice Priority #5: minimal / stripped quorum certs — time-boxed rollup-shaped attacks.
contract EigenDACertQuorum0MinimalForkAttack is Test, IBLSSignatureCheckerTypes {
    using EigenDACertQuorumStripLib for CertTypes.EigenDACertV3;

    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;

    uint8 internal constant STATUS_SUCCESS = 1;
    uint8 internal constant CONFIRMATION_THRESHOLD = 55;

    function setUp() public {
        if (bytes(vm.envOr("RPC_MAINNET", string(""))).length == 0) {
            vm.skip(true);
        }
    }

    /// Q0-0: Verifier requires quorums 0+1 on mainnet (documents rollup minimum).
    function test_attack_verifier_requiresQuorum01() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        vm.createSelectFork(rpc, 25_443_018);

        bytes memory required =
            IEigenDACertVerifierFork(IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(25_443_008))
                .quorumNumbersRequired();
        assertEq(required, hex"0001", "Q0-0: expected required quorums 0,1");
    }

    /// Q0-1: Real blob shape (Q0+Q1 request) + full attestation on 73% batch verifies.
    function test_attack_minimalBlob01_fullAttestation_lowMargin_success() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory cert = abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3));
        cert = cert.blobQuorum01();

        assertEq(_check(fx.referenceBlockNumber, cert), STATUS_SUCCESS, "Q0-1: minimal blob01 rejected");
    }

    /// Q0-2: Blob requests Q0 only — must fail (required quorums 0,1 not subset of blob).
    function test_attack_blobQuorum0Only_lowMargin_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory cert = abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3));
        cert = cert.blobQuorum0Only();

        assertNotEq(_check(fx.referenceBlockNumber, cert), STATUS_SUCCESS, "CRITICAL Q0-2");
    }

    /// Q0-3: Strip signed quorums to Q0 only (arrays trimmed, BLS fields unchanged) — must not verify.
    function test_attack_stripSignedQuorum0Only_lowMargin_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory cert = abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3));
        cert = cert.stripSignedQuorums(1);
        assertEq(cert.signedQuorumNumbers, hex"00");

        assertNotEq(_check(fx.referenceBlockNumber, cert), STATUS_SUCCESS, "CRITICAL Q0-3");
    }

    /// Q0-4: Strip signed quorums to Q0+Q1 only (drop Q2) — BLS context mismatch, must not verify.
    function test_attack_stripSignedQuorum01_lowMargin_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory cert = abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3));
        cert = cert.stripSignedQuorums(2);
        assertEq(cert.signedQuorumNumbers, hex"0001");

        assertNotEq(_check(fx.referenceBlockNumber, cert), STATUS_SUCCESS, "CRITICAL Q0-4");
    }

    /// Q0-5: Stripped Q0-only + stale totalStakeIndex — still must not verify.
    function test_attack_stripQ0_staleTotalStakeIndex_rejected() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory cert = abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3));
        cert = cert.stripSignedQuorums(1);
        cert.nonSignerStakesAndSignature.totalStakeIndices[0] -= 1;

        assertNotEq(_check(fx.referenceBlockNumber, cert), STATUS_SUCCESS, "CRITICAL Q0-5");
    }

    /// Q0-6: Stripped Q0-only cannot bypass via ServiceManager.checkSignatures (BLS invalid).
    function test_attack_stripQ0_checkSignatures_reverts() public {
        GeneratedMultiBatchFixtures.BatchFixture memory fx = _fixture("low_margin_q0_73");
        _fork(fx.forkBlock);

        CertTypes.EigenDACertV3 memory stripped =
            abi.decode(fx.encodedCert, (CertTypes.EigenDACertV3)).stripSignedQuorums(1);

        vm.expectRevert();
        IEigenDAServiceManagerFork(SERVICE_MANAGER).checkSignatures(
            _batchHash(stripped.batchHeader),
            stripped.signedQuorumNumbers,
            stripped.batchHeader.referenceBlockNumber,
            stripped.nonSignerStakesAndSignature
        );
    }

    function _fixture(string memory name)
        internal
        pure
        returns (GeneratedMultiBatchFixtures.BatchFixture memory out)
    {
        GeneratedMultiBatchFixtures.BatchFixture[] memory all = GeneratedMultiBatchFixtures.loadAll();
        for (uint256 i = 0; i < all.length; i++) {
            if (keccak256(bytes(all[i].name)) == keccak256(bytes(name))) {
                return all[i];
            }
        }
        revert("fixture not found");
    }

    function _fork(uint32 forkBlock) internal {
        vm.createSelectFork(vm.envOr("RPC_MAINNET", string("")), forkBlock);
    }

    function _check(uint32 rbn, CertTypes.EigenDACertV3 memory cert) internal view returns (uint8) {
        IEigenDACertVerifierFork verifier = IEigenDACertVerifierFork(
            IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER).getCertVerifierAt(rbn)
        );
        return verifier.checkDACert(abi.encode(cert));
    }

    function _batchHash(CertTypes.BatchHeaderV2 memory header) internal pure returns (bytes32) {
        return keccak256(abi.encode(header));
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
    function quorumNumbersRequired() external view returns (bytes memory);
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