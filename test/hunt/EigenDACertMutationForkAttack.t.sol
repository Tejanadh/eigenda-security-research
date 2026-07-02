// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {BN254} from "../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../src/interfaces/IBLSSignatureChecker.sol";
import {Merkle} from "eigenlayer-contracts/src/contracts/libraries/Merkle.sol";

/// @title EigenDACertMutationForkAttack
/// @notice Phase 2: replay a real mainnet BatchConfirmed cert and apply targeted semantic mutations.
/// @dev Forks at REFERENCE_BLOCK + 10 so RBN is in the past and within the 300-block stale window.
contract EigenDACertMutationForkAttack is Test, IBLSSignatureCheckerTypes {
    using BN254 for BN254.G1Point;

    address internal constant CERT_VERIFIER_ROUTER = 0x1be7258230250Bc6a4548F8D59d576a87D216C12;
    address internal constant SERVICE_MANAGER = 0x870679E138bCdf293b7Ff14dD44b70FC97e12fc0;

    uint32 internal constant REFERENCE_BLOCK = 25_439_183;
    uint32 internal constant FORK_BLOCK = REFERENCE_BLOCK + 10;

    uint8 internal constant STATUS_SUCCESS = 1;
    uint8 internal constant STATUS_INVALID_CERT = 6;
    uint8 internal constant STATUS_INTERNAL_ERROR = 7;

    bytes32 internal constant BATCH_ROOT =
        0x47d98bf3f5f6b08504a818035cda1b8b94c3c9949d91ad680377dfd94b190eac;
    // Must use EIP-55 checksummed account_id (0x41FA832fAd553C3b92976344D44b3548517679ac), not lowercase.
    bytes32 internal constant PAYMENT_HEADER_HASH =
        0x82cf06bcb3b9f625974bfcb9a4dac67307a5b762a1908411f473ade65175ca3b;

    IEigenDACertVerifierRouterFork public router;
    IEigenDACertVerifierFork public activeVerifier;

    bytes internal baselineCert;

    function setUp() public {
        string memory rpc = vm.envOr("RPC_MAINNET", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
        }

        vm.createSelectFork(rpc, FORK_BLOCK);

        router = IEigenDACertVerifierRouterFork(CERT_VERIFIER_ROUTER);
        activeVerifier = IEigenDACertVerifierFork(router.getCertVerifierAt(REFERENCE_BLOCK));

        baselineCert = abi.encode(_buildRealCert());
    }

    /// CM0: Real mainnet cert must verify SUCCESS on historical fork.
    function test_attack_realCert_baseline_success() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        bytes32 blobCertHash = _hashBlobCertificate(cert.blobInclusionInfo.blobCertificate);
        bytes32 encodedLeaf = keccak256(abi.encodePacked(blobCertHash));
        bool inclusionOk = Merkle.verifyInclusionKeccak(
            cert.blobInclusionInfo.inclusionProof, BATCH_ROOT, encodedLeaf, cert.blobInclusionInfo.blobIndex
        );
        assertTrue(inclusionOk, "CM0-debug: inclusion proof failed locally");

        uint8 status = activeVerifier.checkDACert(baselineCert);
        assertEq(status, STATUS_SUCCESS, "CM0: real cert rejected on historical fork");
    }

    /// CM0b: ServiceManager.checkSignatures path used by cert verifier must succeed on real cert.
    function test_attack_realCert_checkSignatures_success() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        (IBLSSignatureCheckerTypes.QuorumStakeTotals memory totals,) = IEigenDAServiceManagerFork(SERVICE_MANAGER)
            .checkSignatures(
            _batchHash(cert.batchHeader),
            cert.signedQuorumNumbers,
            cert.batchHeader.referenceBlockNumber,
            cert.nonSignerStakesAndSignature
        );
        assertGt(totals.signedStakeForQuorum[0], 0, "CM0b: quorum 0 signed stake zero");
    }

    /// CM-A1: Wrong quorum 0 APK while keeping BLS fields — must not pass stake/signature path.
    function test_attack_mutation_wrongQuorumApk_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.quorumApks[0] = BN254.G1Point(1, 2);
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "CM-A1: wrong quorum APK accepted");
    }

    /// CM-A2: Inflate signed stake by omitting quorum-0 non-signer stake subtractions (indices cleared).
    function test_attack_mutation_omitNonSignerStakeSubtraction_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0] = new uint32[](0);
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertTrue(
            status == STATUS_INVALID_CERT || status == STATUS_INTERNAL_ERROR,
            "CM-A2: stake inflation via omitted subtraction accepted"
        );
    }

    /// CM-A3: Under-subtract stake using a zero-stake operator index for quorum 0.
    function test_attack_mutation_underSubtractStake_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        // Index 0 for quorum 0 historically maps to a different operator than the real non-signers.
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0] = 0;
        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][1] = 0;
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "CM-A3: under-subtracted stake accepted");
    }

    /// CM-B1: Hide a real non-signer by dropping them from the list (signature must break).
    function test_attack_mutation_hideNonSigner_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        _dropLastNonSigner(cert);
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertTrue(
            status == STATUS_INVALID_CERT || status == STATUS_INTERNAL_ERROR,
            "CM-B1: hidden non-signer accepted"
        );
    }

    /// CM-B2: Fake extra non-signer with valid G1 point but wrong stake indices.
    function test_attack_mutation_fakeNonSigner_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        _appendFakeNonSigner(cert);
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "CM-B2: fake non-signer accepted");
    }

    /// CM-C: Shift reference block by +1 while keeping other fields — stake table desync.
    function test_attack_mutation_shiftReferenceBlock_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = REFERENCE_BLOCK + 1;
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertTrue(
            status == STATUS_INVALID_CERT || status == STATUS_INTERNAL_ERROR,
            "CM-C: shifted reference block accepted"
        );
    }

    /// CM-D: Tamper batch root while keeping inclusion proof unchanged.
    function test_attack_mutation_tamperedBatchRoot_rejected() public view {
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.batchRoot = keccak256("ATTACK-tampered-root");
        uint8 status = activeVerifier.checkDACert(abi.encode(cert));
        assertEq(status, STATUS_INVALID_CERT, "CM-D: tampered batch root accepted");
    }

    /// CM-E1: Reference block exactly at stale boundary (fork - 300) should fail via confirmBatch path.
    function test_attack_mutation_staleBoundary_confirmBatch_reverts() public {
        uint32 stale = IEigenDAServiceManagerFork(SERVICE_MANAGER).BLOCK_STALE_MEASURE();
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = FORK_BLOCK - stale;
        vm.expectRevert();
        IEigenDAServiceManagerFork(SERVICE_MANAGER).checkSignatures(
            _batchHash(cert.batchHeader),
            cert.signedQuorumNumbers,
            cert.batchHeader.referenceBlockNumber,
            cert.nonSignerStakesAndSignature
        );
    }

    /// CM-E2: Reference block one past stale boundary.
    function test_attack_mutation_pastStaleBoundary_confirmBatch_reverts() public {
        uint32 stale = IEigenDAServiceManagerFork(SERVICE_MANAGER).BLOCK_STALE_MEASURE();
        CertTypes.EigenDACertV3 memory cert = abi.decode(baselineCert, (CertTypes.EigenDACertV3));
        cert.batchHeader.referenceBlockNumber = FORK_BLOCK - stale - 1;
        vm.expectRevert();
        IEigenDAServiceManagerFork(SERVICE_MANAGER).checkSignatures(
            _batchHash(cert.batchHeader),
            cert.signedQuorumNumbers,
            cert.batchHeader.referenceBlockNumber,
            cert.nonSignerStakesAndSignature
        );
    }

    function _buildRealCert() internal pure returns (CertTypes.EigenDACertV3 memory) {
        CertTypes.BlobCommitment memory commitment = CertTypes.BlobCommitment({
            commitment: BN254.G1Point(
                21_207_740_637_621_329_366_893_986_688_224_945_880_852_339_661_936_512_083_309_547_673_249_641_216_432,
                2_784_135_943_849_796_115_683_616_975_097_010_053_373_832_702_413_527_043_677_169_838_389_348_642_886
            ),
            lengthCommitment: BN254.G2Point(
                [uint256(5_045_939_091_233_343_110_917_270_787_957_345_910_415_689_641_493_360_420_776_286_519_014_453_383_631), 19_178_898_252_020_004_441_550_657_759_163_794_083_439_592_067_814_364_140_872_377_781_593_327_214_327],
                [uint256(4_532_517_713_420_822_725_125_088_638_723_690_417_102_408_780_917_045_645_922_817_208_430_476_608_742), 12_591_635_033_030_731_411_820_716_649_312_486_971_800_562_285_498_867_969_356_669_543_762_683_279_709]
            ),
            lengthProof: BN254.G2Point(
                [uint256(6_679_383_098_244_786_713_231_644_765_123_435_917_257_171_420_231_274_388_546_467_296_869_326_568_011), 8_185_293_456_903_657_283_130_046_690_489_746_870_907_525_614_773_882_344_848_268_107_632_546_171_896],
                [uint256(12_539_892_922_287_906_682_910_635_021_403_826_774_709_305_112_541_725_146_510_209_862_531_326_276_170), 1_892_777_260_367_398_474_605_745_440_728_751_615_960_530_804_194_983_238_665_575_553_444_638_058_112]
            ),
            length: 65_536
        });

        CertTypes.BlobHeaderV2 memory blobHeader = CertTypes.BlobHeaderV2({
            version: 0,
            quorumNumbers: hex"0001",
            commitment: commitment,
            paymentHeaderHash: PAYMENT_HEADER_HASH
        });

        uint32[] memory relayKeys = new uint32[](1);
        relayKeys[0] = 0;

        CertTypes.BlobCertificate memory blobCert = CertTypes.BlobCertificate({
            blobHeader: blobHeader,
            signature: hex"c56c6c113ec6e9e1cfe52c23b80246324bc851b30edb449dfda935fffed4b0595b5a98486fc07cb6e125fdc70018519067c279ff3e6097ba3c23bbd88af40ce301",
            relayKeys: relayKeys
        });

        CertTypes.BlobInclusionInfo memory inclusion = CertTypes.BlobInclusionInfo({
            blobCertificate: blobCert,
            blobIndex: 0,
            inclusionProof: hex"eb0722d98e6ea2a60b51682e07fd4ee8cb5dc8a79349977963f67b669f82742e"
        });

        BN254.G1Point[] memory nonSignerPubkeys = new BN254.G1Point[](3);
        nonSignerPubkeys[0] = BN254.G1Point(
            15_477_287_297_266_204_057_437_174_061_275_921_445_257_760_144_602_506_616_182_479_115_869_734_298_878,
            19_910_860_819_640_006_472_772_287_766_706_100_090_783_408_014_594_329_396_633_234_590_493_858_888_837
        );
        nonSignerPubkeys[1] = BN254.G1Point(
            2_358_328_128_321_302_874_738_169_219_641_985_530_311_496_023_056_707_902_743_599_195_833_986_584_402,
            20_423_525_555_617_668_586_476_030_951_095_516_580_576_618_542_850_420_469_015_501_514_067_149_320_880
        );
        nonSignerPubkeys[2] = BN254.G1Point(
            3_777_887_992_369_531_730_101_593_023_215_173_026_114_506_505_833_945_162_754_843_137_247_170_208_402,
            15_951_270_387_050_640_154_140_822_241_805_735_836_341_689_155_007_334_653_765_038_884_160_852_870_823
        );

        BN254.G1Point[] memory quorumApks = new BN254.G1Point[](3);
        quorumApks[0] = BN254.G1Point(
            20_921_276_804_116_793_072_151_479_862_583_208_848_242_070_158_895_758_461_177_283_480_584_679_643_130,
            1_577_457_301_580_427_466_485_003_442_745_836_955_238_547_602_079_453_989_693_254_573_514_934_851_856
        );
        quorumApks[1] = BN254.G1Point(
            8_204_659_007_716_902_699_161_602_829_730_992_673_105_376_148_255_479_306_099_709_776_706_782_201_252,
            760_464_987_515_730_778_175_808_003_259_406_151_633_774_363_022_008_465_403_811_289_207_400_119_7317
        );
        quorumApks[2] = BN254.G1Point(
            1_527_488_359_321_205_502_511_221_795_989_105_474_459_264_396_195_720_570_946_932_649_479_131_245_439,
            19_311_092_888_786_728_897_981_052_323_497_993_268_960_269_068_885_606_587_033_205_129_783_019_576_232
        );

        uint32[] memory bitmapIndices = new uint32[](3);
        bitmapIndices[0] = 0;
        bitmapIndices[1] = 2;
        bitmapIndices[2] = 3;

        uint32[] memory apkIndices = new uint32[](3);
        apkIndices[0] = 713;
        apkIndices[1] = 924;
        apkIndices[2] = 31;

        uint32[] memory totalStakeIndices = new uint32[](3);
        totalStakeIndices[0] = 1141;
        totalStakeIndices[1] = 1258;
        totalStakeIndices[2] = 127;

        uint32[][] memory nonSignerStakeIndices = new uint32[][](3);
        nonSignerStakeIndices[0] = _u32s(107, 252);
        nonSignerStakeIndices[1] = new uint32[](0);
        nonSignerStakeIndices[2] = _u32(0);

        return CertTypes.EigenDACertV3({
            batchHeader: CertTypes.BatchHeaderV2({
                batchRoot: BATCH_ROOT,
                referenceBlockNumber: REFERENCE_BLOCK
            }),
            blobInclusionInfo: inclusion,
            nonSignerStakesAndSignature: NonSignerStakesAndSignature({
                nonSignerQuorumBitmapIndices: bitmapIndices,
                nonSignerPubkeys: nonSignerPubkeys,
                quorumApks: quorumApks,
                apkG2: BN254.G2Point(
                    [uint256(16_820_085_940_733_445_042_378_327_126_653_965_161_575_058_239_851_962_315_926_300_937_528_674_241_477), 20_882_334_386_983_051_388_896_529_184_227_337_991_606_708_021_654_170_124_018_700_378_122_094_862_825],
                    [uint256(15_400_690_597_480_913_724_581_244_651_568_704_264_323_065_093_554_754_632_892_208_853_576_158_228_141), 8_952_764_659_030_530_617_810_540_370_810_779_228_189_119_712_749_819_613_343_502_580_332_067_856_673]
                ),
                sigma: BN254.G1Point(
                    13027387535513633477083536502363239489731070898346452678157711544621912770124,
                    3637673421478431175177245380441601523277995480996288979200531252090251423631
                ),
                quorumApkIndices: apkIndices,
                totalStakeIndices: totalStakeIndices,
                nonSignerStakeIndices: nonSignerStakeIndices
            }),
            signedQuorumNumbers: hex"000102"
        });
    }

    function _batchHash(CertTypes.BatchHeaderV2 memory header) internal pure returns (bytes32) {
        return keccak256(abi.encode(header));
    }

    function _hashBlobHeaderV2(CertTypes.BlobHeaderV2 memory blobHeader) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(abi.encode(blobHeader.version, blobHeader.quorumNumbers, blobHeader.commitment)),
                blobHeader.paymentHeaderHash
            )
        );
    }

    function _hashBlobCertificate(CertTypes.BlobCertificate memory blobCertificate)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                _hashBlobHeaderV2(blobCertificate.blobHeader),
                blobCertificate.signature,
                blobCertificate.relayKeys
            )
        );
    }

    function _u32(uint32 a) internal pure returns (uint32[] memory arr) {
        arr = new uint32[](1);
        arr[0] = a;
    }

    function _u32s(uint32 a, uint32 b) internal pure returns (uint32[] memory arr) {
        arr = new uint32[](2);
        arr[0] = a;
        arr[1] = b;
    }

    function _dropLastNonSigner(CertTypes.EigenDACertV3 memory cert) internal pure {
        uint256 n = cert.nonSignerStakesAndSignature.nonSignerPubkeys.length;
        require(n > 0);

        BN254.G1Point[] memory pubkeys = new BN254.G1Point[](n - 1);
        uint32[] memory bitmapIdx = new uint32[](n - 1);
        for (uint256 i = 0; i < n - 1; i++) {
            pubkeys[i] = cert.nonSignerStakesAndSignature.nonSignerPubkeys[i];
            bitmapIdx[i] = cert.nonSignerStakesAndSignature.nonSignerQuorumBitmapIndices[i];
        }
        cert.nonSignerStakesAndSignature.nonSignerPubkeys = pubkeys;
        cert.nonSignerStakesAndSignature.nonSignerQuorumBitmapIndices = bitmapIdx;

        cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0] = _u32(
            cert.nonSignerStakesAndSignature.nonSignerStakeIndices[0][0]
        );
    }

    function _appendFakeNonSigner(CertTypes.EigenDACertV3 memory cert) internal pure {
        uint256 n = cert.nonSignerStakesAndSignature.nonSignerPubkeys.length;
        BN254.G1Point[] memory pubkeys = new BN254.G1Point[](n + 1);
        uint32[] memory bitmapIdx = new uint32[](n + 1);
        for (uint256 i = 0; i < n; i++) {
            pubkeys[i] = cert.nonSignerStakesAndSignature.nonSignerPubkeys[i];
            bitmapIdx[i] = cert.nonSignerStakesAndSignature.nonSignerQuorumBitmapIndices[i];
        }
        pubkeys[n] = BN254.G1Point(999_999, 888_888);
        bitmapIdx[n] = 0;
        cert.nonSignerStakesAndSignature.nonSignerPubkeys = pubkeys;
        cert.nonSignerStakesAndSignature.nonSignerQuorumBitmapIndices = bitmapIdx;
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
}

interface IEigenDACertVerifierRouterFork {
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