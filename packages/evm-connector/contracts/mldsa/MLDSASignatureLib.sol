// SPDX-License-Identifier: MIT

pragma solidity ^0.8.17;

/**
 * @title ML-DSA-ETH (EIP-8051) signature verification helpers
 * @dev Signature slot of a data package is the EIP-7932 `signature_info` container:
 *   [algType (1B) = 0xD2][ML-DSA-ETH signature (2420B)][pubKeyHash (20B)]
 * where pubKeyHash = keccak256(expandedPubKey)[12:].
 * The expanded public key (A_hat || tr || t1_ntt) is stored once per signer as contract
 * code (SSTORE2 layout: 0x00 STOP byte followed by data) and copied with EXTCODECOPY.
 * The 32-byte message passed to the precompile is the same keccak256 hash of the data
 * package that the secp256k1 flow signs.
 */
library MLDSASignatureLib {
  uint256 internal constant VERIFY_MLDSA_ETH_PRECOMPILE = 0x13;
  uint8 internal constant ALG_TYPE_MLDSA_ETH = 0xD2;

  uint256 internal constant MSG_BS = 32;
  uint256 internal constant ALG_TYPE_BS = 1;
  uint256 internal constant MLDSA_SIG_BS = 2420;
  uint256 internal constant PUBKEY_HASH_BS = 20;
  uint256 internal constant SIG_INFO_BS = 2441; // ALG_TYPE_BS + MLDSA_SIG_BS + PUBKEY_HASH_BS
  // A_hat (16 * 32 words) + tr (64B) + t1_ntt (4 * 32 words); EIP-8051 text says tr is 32B,
  // FIPS-204 and the ZKNOX reference implementation use 64B
  uint256 internal constant EXPANDED_PUBKEY_BS = 20544;
  uint256 internal constant PRECOMPILE_INPUT_BS = 22996; // MSG_BS + MLDSA_SIG_BS + EXPANDED_PUBKEY_BS
  uint256 internal constant SSTORE2_DATA_OFFSET = 1;

  error UnsupportedSignatureAlgorithm(uint8 algType);
  error InvalidMLDSASignature(bytes32 signedHash);

  function extractPubKeyHash(uint256 sigInfoCalldataNegativeOffset)
    internal
    pure
    returns (address pubKeyHash)
  {
    uint8 algType;
    assembly {
      let start := sub(calldatasize(), sigInfoCalldataNegativeOffset)
      algType := byte(0, calldataload(start))
      pubKeyHash := shr(96, calldataload(add(start, 2421))) // ALG_TYPE_BS + MLDSA_SIG_BS
    }
    if (algType != ALG_TYPE_MLDSA_ETH) {
      revert UnsupportedSignatureAlgorithm(algType);
    }
  }

  function verify(
    bytes32 signedHash,
    uint256 sigInfoCalldataNegativeOffset,
    address pubKeyPointer
  ) internal view {
    bool isValid;
    assembly {
      // Free memory is used as a scratch buffer without bumping the pointer,
      // so the same region is reused for every verification
      let input := mload(0x40)
      mstore(input, signedHash)
      calldatacopy(
        add(input, MSG_BS),
        add(sub(calldatasize(), sigInfoCalldataNegativeOffset), ALG_TYPE_BS),
        MLDSA_SIG_BS
      )
      extcodecopy(pubKeyPointer, add(input, 2452), SSTORE2_DATA_OFFSET, EXPANDED_PUBKEY_BS) // MSG_BS + MLDSA_SIG_BS
      mstore(0x00, 0)
      let success := staticcall(gas(), VERIFY_MLDSA_ETH_PRECOMPILE, input, PRECOMPILE_INPUT_BS, 0x00, 0x20)
      isValid := and(success, and(eq(returndatasize(), 0x20), eq(mload(0x00), 1)))
    }
    if (!isValid) {
      revert InvalidMLDSASignature(signedHash);
    }
  }
}
