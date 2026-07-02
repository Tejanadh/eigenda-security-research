// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.27;

import {BN254} from "../../../src/libraries/BN254.sol";
import {IBLSSignatureCheckerTypes} from "../../../src/interfaces/IBLSSignatureChecker.sol";
import {CertTypes} from "./EigenDACertFixtureLib.sol";

/// @notice Helpers to derive minimal / stripped quorum variants from full certs.
library EigenDACertQuorumStripLib {
    /// @dev Keep the first `n` entries from each signed-quorum parallel array.
    function stripSignedQuorums(CertTypes.EigenDACertV3 memory cert, uint256 n)
        internal
        pure
        returns (CertTypes.EigenDACertV3 memory)
    {
        cert.signedQuorumNumbers = _truncateBytes(cert.signedQuorumNumbers, n);

        IBLSSignatureCheckerTypes.NonSignerStakesAndSignature memory nss =
            cert.nonSignerStakesAndSignature;

        nss.quorumApks = _truncateG1(nss.quorumApks, n);
        nss.quorumApkIndices = _truncateU32(nss.quorumApkIndices, n);
        nss.totalStakeIndices = _truncateU32(nss.totalStakeIndices, n);
        nss.nonSignerStakeIndices = _truncateU32Matrix(nss.nonSignerStakeIndices, n);

        cert.nonSignerStakesAndSignature = nss;
        return cert;
    }

    /// @dev Blob header quorum request to exactly quorum 0.
    function blobQuorum0Only(CertTypes.EigenDACertV3 memory cert) internal pure returns (CertTypes.EigenDACertV3 memory) {
        cert.blobInclusionInfo.blobCertificate.blobHeader.quorumNumbers = hex"00";
        return cert;
    }

    /// @dev Blob header quorum request to quorums 0 and 1 (verifier-required minimum on mainnet).
    function blobQuorum01(CertTypes.EigenDACertV3 memory cert) internal pure returns (CertTypes.EigenDACertV3 memory) {
        cert.blobInclusionInfo.blobCertificate.blobHeader.quorumNumbers = hex"0001";
        return cert;
    }

    function _truncateBytes(bytes memory input, uint256 n) private pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = input[i];
        }
    }

    function _truncateU32(uint32[] memory input, uint256 n) private pure returns (uint32[] memory out) {
        out = new uint32[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = input[i];
        }
    }

    function _truncateG1(BN254.G1Point[] memory input, uint256 n) private pure returns (BN254.G1Point[] memory out) {
        out = new BN254.G1Point[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = input[i];
        }
    }

    function _truncateU32Matrix(uint32[][] memory input, uint256 n)
        private
        pure
        returns (uint32[][] memory out)
    {
        out = new uint32[][](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = input[i];
        }
    }
}