import hardhatMocha from "@nomicfoundation/hardhat-mocha";
import { defineConfig } from "hardhat/config";
import { type EdrNetworkUserConfig } from "hardhat/types/config";

const SIMULATED_NETWORK = {
  type: "edr-simulated",
  blockGasLimit: 0x1fffffffffffff,
  transactionGasCap: false,
} satisfies EdrNetworkUserConfig;

export default defineConfig({
  plugins: [hardhatMocha],
  solidity: {
    compilers: [
      {
        version: "0.8.17",
        settings: {
          optimizer: {
            enabled: true,
            runs: 10000, // it slightly increases gas for contract deployment but decreases for user interactions
          },
        },
      },
    ],
    // Test-only EIP-8051 precompile stand-in (ZKNOX ML-DSA-ETH verifier) requires solc >= 0.8.25
    overrides: Object.fromEntries(
      [
        "MLDSAEthPrecompileShim.sol",
        "zknox/ZKNOX_NTT_dilithium.sol",
        "zknox/ZKNOX_SampleInBall.sol",
        "zknox/ZKNOX_dilithium_core.sol",
        "zknox/ZKNOX_dilithium_utils.sol",
        "zknox/ZKNOX_hint.sol",
        "zknox/ZKNOX_keccak_prng.sol",
        "zknox/ZKNOX_shake.sol",
      ].map((file) => [
        `contracts/mldsa/test/${file}`,
        { version: "0.8.30", settings: { evmVersion: "cancun", optimizer: { enabled: true, runs: 10000 } } },
      ])
    ),
  },
  test: {
    mocha: {
      timeout: 300_000, // 300 seconds
    },
  },
  networks: {
    default: SIMULATED_NETWORK,
  },
});
