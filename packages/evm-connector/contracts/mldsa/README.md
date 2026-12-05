# ML-DSA-ETH (EIP-8051) alternative to secp256k1 — numeric, single data point

Additive only: no existing contract is modified. Same RedStone payload envelope
(`[dataPackages][count 2B][unsignedMetadata][size 3B][marker 9B]`) and the same signed bytes
per data package; only the 65 B ECDSA signature is replaced with the EIP-7932 `signature_info`.

## Data package layout (one data point)

```
[dataFeedId 32B][value 32B][timestamp 6B][valueByteSize 4B][dataPointsCount=1 3B]   <- signed, keccak256 -> 32B msg
[algType 0xD2 1B][ML-DSA-ETH signature 2420B][pubKeyHash 20B]                      <- signature_info (2441B)
```

`pubKeyHash = keccak256(expandedPubKey)[12:]`. ML-DSA has no key recovery, so the contract maps
`pubKeyHash -> signerIndex` and loads the signer's expanded public key (`A_hat || tr || t1`, 20544 B)
via `EXTCODECOPY` from a pointer contract (SSTORE2 layout: `0x00 || key`), then calls
`VERIFY_MLDSA_ETH` precompile `0x13` with `msg(32) || sig(2420) || expandedPubKey(20544)`.

Note: EIP-8051 text gives 20512 B for the expanded key (`tr` = 32 B); FIPS-204 / ZKNOX use a 64 B `tr`.

## Files

| File | Purpose |
|---|---|
| `MLDSASignatureLib.sol` | parse `signature_info`, call precompile `0x13` |
| `RedstoneConsumerMLDSANumericBase.sol` | consumer base: threshold, unique signers, timestamp, median |
| `samples/SampleRedstoneConsumerMLDSANumericMock.sol` | 5 authorised signers, threshold set in constructor |
| `samples/SampleRedstoneConsumerNumericThresholdMock.sol` | secp256k1 baseline, threshold set in constructor (gas comparison) |
| `test/MLDSAEthPrecompileShim.sol`, `test/zknox/*` | test-only: precompile `0x13` emulated with the ZKNOX Solidity verifier (`hardhat_setCode`) |
| `../../scripts/mldsa/mldsa_eth_signer.py` | off-chain keygen/sign (ZKNOX `dilithium_py`) |
| `../../test/mldsa/mldsa-e2e.test.ts` | e2e for 1 and 3 signers: keygen -> sign -> payload -> on-chain verify, negative cases, gas |

## Run

```sh
git clone https://github.com/ZKNoxHQ/ETHDILITHIUM && git -C ETHDILITHIUM checkout f9f4fe1d
pip install -r ETHDILITHIUM/pythonref/requirements.txt
PYTHONPATH=$PWD/ETHDILITHIUM/pythonref npx hardhat test test/mldsa/mldsa-e2e.test.ts
```

## Gas, 1 and 3 signers (Hardhat, solc optimizer 10000 runs)

| Variant | Signers | Execution gas | Calldata | Tx gas (21000 + calldata + exec) | Tx gas with EIP-7623 floor |
|---|---|---|---|---|---|
| secp256k1 (existing) | 1 | 13,150 | 192 B | ~36.0k | ~36.0k |
| secp256k1 (existing) | 3 | 27,001 | 476 B | ~52.9k | ~52.9k |
| ML-DSA-ETH, EIP-8051 precompile (est.) | 1 | ~20,200 | 2,568 B | ~80.8k | ~119.9k |
| ML-DSA-ETH, EIP-8051 precompile (est.) | 3 | ~45,200 | 7,604 B | ~184k | ~316k |
| ML-DSA-ETH, ZKNOX Solidity verifier | 1 | ~4.71M | 2,568 B | ~4.77M | ~4.77M |
| ML-DSA-ETH, ZKNOX Solidity verifier | 3 | ~14.1M | 7,604 B | ~14.26M | ~14.26M |

The EIP-8051 rows are measured with a stub at `0x13` and corrected to 4,500 gas per call and warm precompile
access. Per extra signer: 4,500 precompile, ~4.5k `EXTCODECOPY` of a 20.5 KB key, 2,441 B of calldata.
Calldata dominates the tx cost.
