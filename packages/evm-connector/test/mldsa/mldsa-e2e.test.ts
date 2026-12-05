import { arrayify, hexConcat, hexDataLength, hexZeroPad, joinSignature } from "@ethersproject/bytes";
import { BigNumber } from "@ethersproject/bignumber";
import { Contract } from "@ethersproject/contracts";
import { keccak256 } from "@ethersproject/keccak256";
import { SigningKey } from "@ethersproject/signing-key";
import { formatBytes32String } from "@ethersproject/strings";
import { expect } from "chai";
import hre from "hardhat";
import { execFileSync } from "node:child_process";
import { hardhatContractFactory, hardhatProvider } from "../hre-utils.js";

// Signer requirements: see scripts/mldsa/mldsa_eth_signer.py
const PYTHON = process.env.MLDSA_PYTHON ?? "python3";
const SIGNER_SCRIPT = new URL("../../scripts/mldsa/mldsa_eth_signer.py", import.meta.url).pathname;

const VERIFY_MLDSA_ETH = "0x0000000000000000000000000000000000000013";
const EIP8051_PRECOMPILE_GAS = 4500;
// PUSH1 1 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN: always returns 1, costs 18 gas
const ACCEPT_ALL_PRECOMPILE_CODE = "0x600160005260206000f3";
const ACCEPT_ALL_PRECOMPILE_EXEC_GAS = 18;
const COLD_MINUS_WARM_ACCOUNT_ACCESS = 2600 - 100;

const ALG_TYPE_MLDSA_ETH = "0xd2";
const REDSTONE_MARKER = "0x000002ed57011e0000";
const DATA_FEED_ID = formatBytes32String("ETH");
const VALUE_BYTE_SIZE = 32;

// Hardhat default accounts #0-#2 (authorised in AuthorisedMockSignersBase)
const ECDSA_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
];

interface MLDSAKey {
  seed: string;
  expandedPubKey: string;
  pubKeyHash: string;
}

function runSigner<T>(...args: string[]): T {
  return JSON.parse(execFileSync(PYTHON, [SIGNER_SCRIPT, ...args], { encoding: "utf8" })) as T;
}

function mldsaKeygen(index: number): MLDSAKey {
  const seed = keccak256(formatBytes32String(`redstone-mldsa-signer-${index}`));
  return { seed, ...runSigner<Omit<MLDSAKey, "seed">>("keygen", seed) };
}

function uintBytes(value: BigNumber | number, byteSize: number) {
  return hexZeroPad(BigNumber.from(value).toHexString(), byteSize);
}

function signableDataPackage(value: BigNumber, timestampMs: number, dataFeedId = DATA_FEED_ID) {
  return hexConcat([
    dataFeedId,
    uintBytes(value, VALUE_BYTE_SIZE),
    uintBytes(timestampMs, 6),
    uintBytes(VALUE_BYTE_SIZE, 4),
    uintBytes(1, 3),
  ]);
}

function mldsaDataPackage(key: MLDSAKey, value: BigNumber, timestampMs: number) {
  const signable = signableDataPackage(value, timestampMs);
  const { signature } = runSigner<{ signature: string }>("sign", key.seed, keccak256(signable));
  return { signable, sigInfo: hexConcat([ALG_TYPE_MLDSA_ETH, signature, key.pubKeyHash]) };
}

function ecdsaDataPackage(privateKey: string, value: BigNumber, timestampMs: number) {
  const signable = signableDataPackage(value, timestampMs);
  const signature = joinSignature(new SigningKey(privateKey).signDigest(keccak256(signable)));
  return hexConcat([signable, signature]);
}

function redstonePayload(dataPackages: string[]) {
  return hexConcat([...dataPackages, uintBytes(dataPackages.length, 2), uintBytes(0, 3), REDSTONE_MARKER]);
}

function calldataGas(data: string) {
  const bytes = arrayify(data);
  const zeros = bytes.filter((b) => b === 0).length;
  const tokens = zeros + 4 * (bytes.length - zeros);
  return { standard: 4 * tokens, eip7623Floor: 10 * tokens };
}

function median(vals: BigNumber[]) {
  const sorted = [...vals].sort((a, b) => (a.lt(b) ? -1 : a.gt(b) ? 1 : 0));
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : sorted[mid - 1].add(sorted[mid]).div(2);
}

for (const threshold of [1, 3]) {
  describe(`ML-DSA-ETH (EIP-8051) RedStone consumer, ${threshold} signer(s) - e2e`, function () {
    const values = [41, 42, 43].slice(0, threshold).map((v) => BigNumber.from(v).mul(1e8));
    let provider: Awaited<ReturnType<typeof hardhatProvider>>;
    let keys: MLDSAKey[];
    let signers: MLDSAKey[];
    let unauthorisedKey: MLDSAKey;
    let consumer: Contract;
    let gasMeter: Contract;
    let shimCode: string;
    let timestampMs: number;

    async function setPrecompileCode(code: string) {
      await provider.send("hardhat_setCode", [VERIFY_MLDSA_ETH, code]);
    }

    async function deployPubKeyPointer(expandedPubKey: string) {
      const data = hexConcat(["0x00", expandedPubKey]);
      const initCode = hexConcat(["0x61", uintBytes(hexDataLength(data), 2), "0x80600c6000396000f3", data]);
      const tx = await provider.getSigner().sendTransaction({ data: initCode });
      return (await tx.wait()).contractAddress;
    }

    function wrappedCalldata(contract: Contract, method: string, dataPackages: string[]) {
      return hexConcat([contract.interface.encodeFunctionData(method, [DATA_FEED_ID]), redstonePayload(dataPackages)]);
    }

    async function callConsumer(dataPackages: string[]) {
      const data = wrappedCalldata(consumer, "getValueForDataFeedId", dataPackages);
      return BigNumber.from(await provider.call({ to: consumer.address, data }));
    }

    async function expectRevert(dataPackages: string[], errorName: string) {
      const data = wrappedCalldata(consumer, "getValueForDataFeedId", dataPackages);
      // ethers v5 JsonRpcProvider.call resolves with the revert data instead of throwing
      const revertData = await provider.call({ to: consumer.address, data });
      expect(consumer.interface.parseError(revertData).name).to.equal(errorName);
    }

    async function measureExecutionGas(contract: Contract, dataPackages: string[]) {
      const data = wrappedCalldata(contract, "getValueForDataFeedId", dataPackages);
      const [gasUsed, success] = await gasMeter.callStatic.measure(contract.address, data);
      expect(success).to.equal(true);
      return { gasUsed: (gasUsed as BigNumber).toNumber(), data };
    }

    async function sendTx(contract: Contract, dataPackages: string[]) {
      const data = wrappedCalldata(contract, "saveOracleValueInContractStorage", dataPackages);
      const tx = await provider.getSigner().sendTransaction({ to: contract.address, data, gasLimit: 30_000_000 });
      return (await tx.wait()).gasUsed.toNumber();
    }

    function packages(pkgSigners: MLDSAKey[], vals = values) {
      return pkgSigners.map((key, i) => {
        const { signable, sigInfo } = mldsaDataPackage(key, vals[i], timestampMs);
        return hexConcat([signable, sigInfo]);
      });
    }

    before(async () => {
      provider = await hardhatProvider(hre);
      keys = [0, 1, 2, 3, 4].map(mldsaKeygen);
      signers = keys.slice(0, threshold);
      unauthorisedKey = mldsaKeygen(99);

      const pointers: string[] = [];
      for (const key of keys) {
        pointers.push(await deployPubKeyPointer(key.expandedPubKey));
      }
      consumer = await (
        await hardhatContractFactory(hre, "SampleRedstoneConsumerMLDSANumericMock")
      ).deploy(pointers, threshold);
      gasMeter = await (await hardhatContractFactory(hre, "GasMeter")).deploy();

      const shim = await (await hardhatContractFactory(hre, "MLDSAEthPrecompileShim")).deploy();
      shimCode = await provider.getCode(shim.address);
      await setPrecompileCode(shimCode);

      timestampMs = (await provider.getBlock("latest")).timestamp * 1000;
    });

    it(`verifies ${threshold} ML-DSA-ETH signature(s) and returns the median`, async () => {
      expect(await callConsumer(packages(signers))).to.deep.equal(median(values));
    });

    it(`accepts any ${threshold} of 5 authorised signers and ignores extra packages`, async () => {
      const vals = [10, 20, 30, 40, 50].map((v) => BigNumber.from(v));
      const subset = [keys[4], keys[2], keys[0]].slice(0, threshold);
      expect(await callConsumer(packages(subset, vals))).to.deep.equal(median(vals.slice(0, threshold)));
      // packages are parsed from the end of calldata; the last `threshold` unique signers win
      expect(await callConsumer(packages(keys, vals))).to.deep.equal(median(vals.slice(5 - threshold)));
    });

    it("reverts on tampered value", async () => {
      const pkgs = packages(signers);
      const { sigInfo } = mldsaDataPackage(keys[0], values[0], timestampMs);
      pkgs[0] = hexConcat([signableDataPackage(values[0].add(1), timestampMs), sigInfo]);
      await expectRevert(pkgs, "InvalidMLDSASignature");
    });

    it("reverts on a signature presented under another authorised signer's pubKeyHash", async () => {
      const pkgs = packages(signers);
      const { signable, sigInfo } = mldsaDataPackage(keys[3], values[0], timestampMs);
      pkgs[0] = hexConcat([signable, sigInfo.slice(0, -40), keys[0].pubKeyHash]);
      await expectRevert(pkgs, "InvalidMLDSASignature");
    });

    it("reverts for unauthorised signer", async () => {
      await expectRevert(packages([...signers.slice(1), unauthorisedKey]), "SignerNotAuthorised");
    });

    it(`reverts with fewer than ${threshold} unique signer(s)`, async () => {
      const pkgs = threshold === 1 ? [] : packages(Array<MLDSAKey>(threshold).fill(keys[0]));
      await expectRevert(pkgs, "InsufficientNumberOfUniqueSigners");
    });

    it("reverts on non-ML-DSA algorithm type", async () => {
      const pkgs = packages(signers);
      const sigInfoStart = hexDataLength(signableDataPackage(values[0], timestampMs));
      pkgs[0] = hexConcat([pkgs[0].slice(0, 2 + 2 * sigInfoStart), "0xd1", "0x" + pkgs[0].slice(4 + 2 * sigInfoStart)]);
      await expectRevert(pkgs, "UnsupportedSignatureAlgorithm");
    });

    it("reverts when the chain has no EIP-8051 precompile", async () => {
      await setPrecompileCode("0x");
      try {
        await expectRevert(packages(signers), "InvalidMLDSASignature");
      } finally {
        await setPrecompileCode(shimCode);
      }
    });

    it(`gas: ${threshold} signer(s) - secp256k1 vs ML-DSA-ETH (EIP-8051 precompile estimate)`, async () => {
      const ecdsaConsumer = await (
        await hardhatContractFactory(hre, "SampleRedstoneConsumerNumericThresholdMock")
      ).deploy(threshold);
      const ecdsaPackages = ECDSA_KEYS.slice(0, threshold).map((k, i) => ecdsaDataPackage(k, values[i], timestampMs));
      const mldsaPackages = packages(signers);

      const ecdsa = await measureExecutionGas(ecdsaConsumer, ecdsaPackages);
      const ecdsaTx = await sendTx(ecdsaConsumer, ecdsaPackages);

      const solidityVerifier = await measureExecutionGas(consumer, mldsaPackages);

      await setPrecompileCode(ACCEPT_ALL_PRECOMPILE_CODE);
      let stub, stubTx;
      try {
        stub = await measureExecutionGas(consumer, mldsaPackages);
        stubTx = await sendTx(consumer, mldsaPackages);
      } finally {
        await setPrecompileCode(shimCode);
      }
      const precompileAdjustment =
        threshold * (EIP8051_PRECOMPILE_GAS - ACCEPT_ALL_PRECOMPILE_EXEC_GAS) - COLD_MINUS_WARM_ACCOUNT_ACCESS;
      const mldsaExec = stub.gasUsed + precompileAdjustment;
      const mldsaTx = stubTx + precompileAdjustment;

      const row = (name: string, exec: number, data: string, tx?: number) => {
        const cd = calldataGas(data);
        return {
          name,
          executionGas: exec,
          calldataBytes: hexDataLength(data),
          calldataGas: cd.standard,
          txGasStandard: 21000 + cd.standard + exec,
          txGasEip7623Floor: 21000 + cd.eip7623Floor,
          txGasUsedOnHardhat: tx ?? "-",
        };
      };
      console.table([
        row("secp256k1 (existing)", ecdsa.gasUsed, ecdsa.data, ecdsaTx),
        row("ML-DSA-ETH, EIP-8051 precompile (est.)", mldsaExec, stub.data, mldsaTx),
        row("ML-DSA-ETH, ZKNOX Solidity verifier", solidityVerifier.gasUsed, solidityVerifier.data),
      ]);
    });
  });
}
