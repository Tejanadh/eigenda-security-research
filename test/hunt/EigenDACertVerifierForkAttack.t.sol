// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {BN254} from "../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";

/// @title EigenDACertVerifierForkAttack
/// @notice Offensive mainnet-fork PoCs for EigenDA cert verification (router + active verifier).
contract EigenDACertVerifierForkAttack is Test, IBLSSignatureCheckerTypes {
    using BN254 for BN254.G1Point;

    address internal constant EIGEN_DA_DIRECTORY = 0x64AB2e9A86FA2E183CB6f01B2D4050c1c2dFAad4;
    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;
    address internal constant THRESHOLD_REGISTRY = 0xdb4c89956eEa6F606135E7d366322F2bDE609F15;

    uint8 internal constant STATUS_SUCCESS = 1;
    uint8 internal constant STATUS_INVALID_CERT = 6;

    IEigenDACertVerifierFork public activeVerifier;
    IEigenDACertVerifierRouterFork public router;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc);

        router = IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER);
        activeVerifier = IEigenDACertVerifierFork(router.getCertVerifierAt(uint32(block.number)));
    }

    /// CV1: Live router resolves to verifier wired to ServiceManager + ThresholdRegistry.
    function test_attack_fork_certVerifier_wiring_intact() public view {
        assertEq(
            IEigenDADirectoryFork(EIGEN_DA_DIRECTORY).getAddress("SERVICE_MANAGER"),
            SERVICE_MANAGER
        );
        assertEq(
            IEigenDADirectoryFork(EIGEN_DA_DIRECTORY).getAddress("CERT_VERIFIER_ROUTER"),
            CERT_VERIFIER_ROUTER
        );
        assertEq(activeVerifier.eigenDASignatureVerifier(), SERVICE_MANAGER);
        assertEq(activeVerifier.eigenDAThresholdRegistry(), THRESHOLD_REGISTRY);

        (uint8 confirmation, uint8 adversary) = activeVerifier.securityThresholds();
        assertGt(confirmation, adversary, "ATTACK CV1: threshold ordering broken on mainnet");
        assertEq(activeVerifier.quorumNumbersRequired(), hex"0001");
    }

    /// CV2: Garbage / empty certs must not return SUCCESS on the active verifier.
    function test_attack_checkDACert_garbageRejected() public view {
        uint8 emptyStatus = activeVerifier.checkDACert(hex"");
        assertEq(emptyStatus, STATUS_INVALID_CERT, "ATTACK CV2: empty cert accepted");

        uint8 garbageStatus = activeVerifier.checkDACert(hex"deadbeef");
        assertEq(garbageStatus, STATUS_INVALID_CERT, "ATTACK CV2: garbage cert accepted");
    }

    /// CV3: Router rejects undersized certs before verifier dispatch (InvalidCertLength).
    function test_attack_router_shortCert_reverts() public {
        vm.expectRevert(IEigenDACertVerifierRouterFork.InvalidCertLength.selector);
        router.checkDACert(hex"");
    }

    /// CV4: Router rejects future reference block extracted from cert bytes (RBNInFuture).
    function test_attack_router_futureRBN_reverts() public {
        bytes memory cert = _encodeCertV3(uint32(block.number + 1000));
        vm.expectRevert(
            abi.encodeWithSelector(IEigenDACertVerifierRouterFork.RBNInFuture.selector, block.number + 1000)
        );
        router.checkDACert(cert);
    }

    /// CV5: Manipulated inclusion proof cannot pass checkDACert.
    function test_attack_checkDACert_badInclusionProof_rejected() public view {
        bytes memory cert = _encodeCertV3(uint32(block.number - 1));
        uint8 status = activeVerifier.checkDACert(cert);
        assertEq(status, STATUS_INVALID_CERT, "ATTACK CV5: bad inclusion proof accepted");
    }

    /// CV6: Tampered batch root invalidates merkle inclusion.
    function test_attack_checkDACert_tamperedBatchRoot_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = _buildCertV3(uint32(block.number - 1));
        cert.batchHeader.batchRoot = keccak256("ATTACK-tampered-root");
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "ATTACK CV6: tampered batch root accepted");
    }

    /// CV7: Forged BLS signature with valid structure still rejected.
    function test_attack_checkDACert_forgedSignature_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = _buildCertV3(uint32(block.number - 1));
        cert.nonSignerStakesAndSignature.sigma = BN254.G1Point(123, 456);
        cert.signedQuorumNumbers = hex"00";
        cert.blobInclusionInfo.blobCertificate.blobHeader.quorumNumbers = hex"00";

        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "ATTACK CV7: forged signature accepted");
    }

    /// CV8: Oversized calldata bounded (verifier must not accept or OOG-hang).
    function test_attack_checkDACert_oversizedCalldata_rejected() public view {
        bytes memory huge = new bytes(262_145);
        uint8 status = activeVerifier.checkDACert(huge);
        assertEq(status, STATUS_INVALID_CERT, "ATTACK CV8: oversized cert accepted");
    }

    /// CV9: Stale reference block beyond BLOCK_STALE_MEASURE cannot verify.
    function test_attack_checkDACert_staleReferenceBlock_rejected() public view {
        uint32 stale = IEigenDAServiceManagerFork(SERVICE_MANAGER).BLOCK_STALE_MEASURE();
        bytes memory cert = _encodeCertV3(uint32(block.number - stale - 1));
        uint8 status = activeVerifier.checkDACert(cert);
        assertEq(status, STATUS_INVALID_CERT, "ATTACK CV9: stale reference block accepted");
    }

    function _buildCertV3(
        uint32 refBlock
    ) internal pure returns (CertTypes.EigenDACertV3 memory) {
        CertTypes.BlobCommitment memory commitment = CertTypes.BlobCommitment({
            commitment: BN254.G1Point(1, 2),
            lengthCommitment: BN254.G2Point([uint256(3), 4], [uint256(5), 6]),
            lengthProof: BN254.G2Point([uint256(7), 8], [uint256(9), 10]),
            length: 4096
        });

        CertTypes.BlobHeaderV2 memory blobHeader = CertTypes.BlobHeaderV2({
            version: 0,
            quorumNumbers: hex"00",
            commitment: commitment,
            paymentHeaderHash: keccak256("payment")
        });

        CertTypes.BlobCertificate memory blobCert = CertTypes.BlobCertificate({
            blobHeader: blobHeader,
            signature: hex"01",
            relayKeys: new uint32[](0)
        });

        CertTypes.BlobInclusionInfo memory inclusion = CertTypes.BlobInclusionInfo({
            blobCertificate: blobCert,
            blobIndex: 0,
            inclusionProof: bytes("badproof")
        });

        return CertTypes.EigenDACertV3({
            batchHeader: CertTypes.BatchHeaderV2({
                batchRoot: keccak256("batch-root"),
                referenceBlockNumber: refBlock
            }),
            blobInclusionInfo: inclusion,
            nonSignerStakesAndSignature: NonSignerStakesAndSignature({
                nonSignerQuorumBitmapIndices: new uint32[](0),
                nonSignerPubkeys: new BN254.G1Point[](0),
                quorumApks: new BN254.G1Point[](0),
                apkG2: BN254.G2Point([uint256(0), 0], [uint256(0), 0]),
                sigma: BN254.G1Point(0, 0),
                quorumApkIndices: new uint32[](0),
                totalStakeIndices: new uint32[](0),
                nonSignerStakeIndices: new uint32[][](0)
            }),
            signedQuorumNumbers: hex"00"
        });
    }

    function _encodeCertV3(uint32 refBlock) internal pure returns (bytes memory) {
        return abi.encode(_buildCertV3(refBlock));
    }
}

library CertTypes {
    struct BatchHeaderV2 {
        bytes32 batchRoot;
        uint32 referenceBlockNumber;
    }

    struct BlobCommitment {
        BN254.G1Point commitment;
        BN254.G2Point lengthCommitment;
        BN254.G2Point lengthProof;
        uint32 length;
    }

    struct BlobHeaderV2 {
        uint16 version;
        bytes quorumNumbers;
        BlobCommitment commitment;
        bytes32 paymentHeaderHash;
    }

    struct BlobCertificate {
        BlobHeaderV2 blobHeader;
        bytes signature;
        uint32[] relayKeys;
    }

    struct BlobInclusionInfo {
        BlobCertificate blobCertificate;
        uint32 blobIndex;
        bytes inclusionProof;
    }

    struct EigenDACertV3 {
        BatchHeaderV2 batchHeader;
        BlobInclusionInfo blobInclusionInfo;
        IBLSSignatureCheckerTypes.NonSignerStakesAndSignature nonSignerStakesAndSignature;
        bytes signedQuorumNumbers;
    }
}

interface IEigenDACertVerifierFork {
    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
    function securityThresholds() external view returns (uint8 confirmationThreshold, uint8 adversaryThreshold);
    function quorumNumbersRequired() external view returns (bytes memory);
    function eigenDAThresholdRegistry() external view returns (address);
    function eigenDASignatureVerifier() external view returns (address);
    function certVersion() external view returns (uint8);
}

interface IEigenDACertVerifierRouterFork {
    error InvalidCertLength();
    error RBNInFuture(uint32 referenceBlockNumber);

    function checkDACert(bytes calldata abiEncodedCert) external view returns (uint8 status);
    function getCertVerifierAt(uint32 referenceBlockNumber) external view returns (address);
}

interface IEigenDADirectoryFork {
    function getAddress(string memory name) external view returns (address);
}

interface IEigenDAServiceManagerFork {
    function BLOCK_STALE_MEASURE() external view returns (uint32);
}