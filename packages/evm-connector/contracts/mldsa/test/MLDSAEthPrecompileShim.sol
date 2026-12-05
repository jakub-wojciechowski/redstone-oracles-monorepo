// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {nttFw} from "./zknox/ZKNOX_NTT_dilithium.sol";
import {dilithiumCore1, dilithiumCore2} from "./zknox/ZKNOX_dilithium_core.sol";
import {sampleInBallKeccakPrng} from "./zknox/ZKNOX_SampleInBall.sol";
import {KeccakPrng, initPrng, refill} from "./zknox/ZKNOX_keccak_prng.sol";
import {q, expandVec, OMEGA, GAMMA_1_MINUS_BETA, TAU, PubKey, Signature} from "./zknox/ZKNOX_dilithium_utils.sol";

/**
 * @title Test-only stand-in for the EIP-8051 VERIFY_MLDSA_ETH precompile (0x13)
 * @dev Input: msg (32B) || signature (2420B) || expandedPubKey (A_hat 16384B || tr 64B || t1_ntt 4096B).
 * Output: 32-byte 1 on success, 0 otherwise. Verification logic is ZKNOX_ethdilithium.verifyInternal
 * (https://github.com/ZKNoxHQ/ETHDILITHIUM, MIT) with mPrime = 0x00 || 0x00 || msg (FIPS-204, empty ctx).
 */
contract MLDSAEthPrecompileShim {
    uint256 private constant INPUT_BS = 22996;
    uint256 private constant PK_OFFSET = 2452;
    uint256 private constant TR_OFFSET = PK_OFFSET + 16384;
    uint256 private constant T1_OFFSET = TR_OFFSET + 64;

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != INPUT_BS) {
            return abi.encode(uint256(0));
        }
        Signature memory sig = Signature({cTilde: input[32:64], z: input[64:2368], h: input[2368:2452]});
        bool isValid = verifyInternal(_decodePubKey(input), abi.encodePacked(bytes2(0), input[0:32]), sig);
        return abi.encode(isValid ? uint256(1) : uint256(0));
    }

    function _decodePubKey(bytes calldata input) private pure returns (PubKey memory pk) {
        pk.aHat = new uint256[][][](4);
        for (uint256 i = 0; i < 4; i++) {
            pk.aHat[i] = new uint256[][](4);
            for (uint256 j = 0; j < 4; j++) {
                pk.aHat[i][j] = _readWords(input, PK_OFFSET + (i * 4 + j) * 1024);
            }
        }
        pk.tr = input[TR_OFFSET:T1_OFFSET];
        pk.t1 = new uint256[][](4);
        for (uint256 i = 0; i < 4; i++) {
            pk.t1[i] = _readWords(input, T1_OFFSET + i * 1024);
        }
    }

    function _readWords(bytes calldata input, uint256 offset) private pure returns (uint256[] memory words) {
        words = new uint256[](32);
        assembly {
            calldatacopy(add(words, 32), add(input.offset, offset), 1024)
        }
    }

    function verifyInternal(PubKey memory pk, bytes memory mPrime, Signature memory signature)
        internal
        pure
        returns (bool)
    {
        (bool foo, uint256 normH, uint256[][] memory h, uint256[][] memory z) = dilithiumCore1(signature);
        if (foo == false) {
            return false;
        }
        if (normH > OMEGA) {
            return false;
        }
        {
            uint256 _q = q;
            uint256 _bound = GAMMA_1_MINUS_BETA;
            bool failed = false;
            assembly {
                for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                    let data_ptr := add(mload(add(add(z, 32), mul(i, 32))), 32)
                    for { let j := 0 } lt(j, 256) { j := add(j, 1) } {
                        let zij := mload(add(data_ptr, mul(j, 32)))
                        if and(gt(zij, _bound), gt(sub(_q, zij), _bound)) {
                            failed := 1
                        }
                    }
                }
            }
            if (failed) return false;
        }
        uint256[] memory cNtt = nttFw(sampleInBallKeccakPrng(signature.cTilde, TAU, q));
        uint256[][] memory t1New = expandVec(pk.t1);
        bytes memory wPrimeBytes = dilithiumCore2(pk, z, cNtt, h, t1New);

        KeccakPrng memory prng = initPrng(abi.encodePacked(pk.tr, mPrime));
        bytes32 out1 = prng.pool;
        refill(prng);
        bytes32 out2 = prng.pool;
        prng = initPrng(abi.encodePacked(out1, out2, wPrimeBytes));
        return prng.pool == bytes32(signature.cTilde);
    }
}
