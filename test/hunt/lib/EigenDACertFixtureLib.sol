// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {BN254} from "../../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../../src/interfaces/IBLSSignatureChecker.sol";

/// @notice Shared mainnet cert fixture (blob 8d9ca9c8..., batch RBN 25439183).
library EigenDACertFixtureLib {
    uint32 internal constant REFERENCE_BLOCK = 25_439_183;
    uint32 internal constant FORK_BLOCK = REFERENCE_BLOCK + 10;

    bytes32 internal constant BATCH_ROOT =
        0x47d98bf3f5f6b08504a818035cda1b8b94c3c9949d91ad680377dfd94b190eac;
    bytes32 internal constant PAYMENT_HEADER_HASH =
        0x82cf06bcb3b9f625974bfcb9a4dac67307a5b762a1908411f473ade65175ca3b;

    uint32 internal constant QUORUM0_TOTAL_STAKE_INDEX = 1141;
    uint32 internal constant QUORUM0_NONSIGNER_STAKE_INDEX_0 = 107;
    uint32 internal constant QUORUM0_NONSIGNER_STAKE_INDEX_1 = 252;

    bytes32 internal constant NONSIGNER_OP_ID_0 =
        0x298a5d7f39ddadc4ea6ec53dfe8f53da3bcb79f78959d6f0b052db493af7a750;
    bytes32 internal constant NONSIGNER_OP_ID_1 =
        0xa4a276a179a448bb62e32a82dafe3993b3766e4356d14d48ff4b71ac43eb510c;
    bytes32 internal constant NONSIGNER_OP_ID_2 =
        0xb8da985da602277762b88bf534754cde59fc01f1dbbb780c76a2725d4e63e83d;

    function buildBaselineCert() internal pure returns (CertTypes.EigenDACertV3 memory) {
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
        totalStakeIndices[0] = QUORUM0_TOTAL_STAKE_INDEX;
        totalStakeIndices[1] = 1258;
        totalStakeIndices[2] = 127;

        uint32[][] memory nonSignerStakeIndices = new uint32[][](3);
        nonSignerStakeIndices[0] = _pair(QUORUM0_NONSIGNER_STAKE_INDEX_0, QUORUM0_NONSIGNER_STAKE_INDEX_1);
        nonSignerStakeIndices[1] = new uint32[](0);
        nonSignerStakeIndices[2] = _single(0);

        return CertTypes.EigenDACertV3({
            batchHeader: CertTypes.BatchHeaderV2({batchRoot: BATCH_ROOT, referenceBlockNumber: REFERENCE_BLOCK}),
            blobInclusionInfo: inclusion,
            nonSignerStakesAndSignature: IBLSSignatureCheckerTypes.NonSignerStakesAndSignature({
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

    function batchHash(CertTypes.BatchHeaderV2 memory header) internal pure returns (bytes32) {
        return keccak256(abi.encode(header));
    }

    function _single(uint32 a) private pure returns (uint32[] memory arr) {
        arr = new uint32[](1);
        arr[0] = a;
    }

    function _pair(uint32 a, uint32 b) private pure returns (uint32[] memory arr) {
        arr = new uint32[](2);
        arr[0] = a;
        arr[1] = b;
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