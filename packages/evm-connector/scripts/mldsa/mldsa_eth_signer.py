#!/usr/bin/env python3
"""ML-DSA-ETH (EIP-8051) off-chain signer for RedStone data packages (test tooling).

Requires ZKNOX dilithium_py (pythonref is not pip-installable, use PYTHONPATH):
  git clone https://github.com/ZKNoxHQ/ETHDILITHIUM && cd ETHDILITHIUM && git checkout f9f4fe1d
  pip install -r pythonref/requirements.txt && export PYTHONPATH=$PWD/pythonref

Usage:
  mldsa_eth_signer.py keygen <seed32hex>          -> {"expandedPubKey": "0x..", "pubKeyHash": "0x.."}
  mldsa_eth_signer.py sign <seed32hex> <hash32hex> -> {"signature": "0x.."}
"""
import json
import sys

from Crypto.Hash import keccak
from dilithium_py.dilithium.default_parameters import Dilithium2 as D
from dilithium_py.keccak_prng.keccak_prng_wrapper import Keccak256PRNG as K


def keys(seed_hex):
    return D.key_derive(bytes.fromhex(seed_hex.removeprefix("0x")), _xof=K, _xof2=K)


def words(compact):
    return b"".join(w.to_bytes(32, "big") for w in compact)


def expanded_pub_key(pk):
    a_hat, tr, t1 = D.pk_for_eth(pk)
    a = a_hat.compact_256(32)
    t = t1.compact_256(32)
    return (
        b"".join(words(a[i][j]) for i in range(4) for j in range(4))
        + tr
        + b"".join(words(t[i][0]) for i in range(4))
    )


def main():
    cmd = sys.argv[1]
    pk, sk = keys(sys.argv[2])
    if cmd == "keygen":
        epk = expanded_pub_key(pk)
        h = keccak.new(digest_bits=256, data=epk).digest()
        out = {"expandedPubKey": "0x" + epk.hex(), "pubKeyHash": "0x" + h[12:].hex()}
    elif cmd == "sign":
        msg = bytes.fromhex(sys.argv[3].removeprefix("0x"))
        assert len(msg) == 32
        sig = D.sign(sk, msg, _xof=K, _xof2=K)
        assert D.verify(pk, msg, sig, _xof=K, _xof2=K)
        out = {"signature": "0x" + sig.hex()}
    else:
        raise SystemExit(f"unknown command {cmd}")
    print(json.dumps(out))


if __name__ == "__main__":
    main()
