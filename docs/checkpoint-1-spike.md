# Checkpoint 1 — Feasibility Spike Report

Date: 2026-12-17  
Network: Stellar Testnet (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`)  
Local Host: Windows x86_64 (`AMD64`), 12 logical CPUs, 15.25 GB RAM (7.04 GB free), `rustc 1.100.1`, `stellar-cli 30.1.0`, **no WSL2**, **no Docker**, **no NVIDIA GPU**.

---

## Summary Status (a–d)

| Item | Status | Summary |
|---|---|---|
| **a) RISC Zero guest (seed -> G-address + journal)** | **PARTIAL / BLOCKED ON LOCAL ELF BUILD** | `no_std` core (`crates/pq-recovery-core`) + RISC Zero v3.0.4 guest (`zkvm/methods/guest`) + host (`zkvm/host`) written. Derivation `Ed25519_basepoint * clamp(SHA-512(seed)[0..32])` + Stellar StrKey `G...` verified byte-for-byte against 5 random `@stellar/stellar-sdk` v14 keypairs (5/5 PASS). **Blocked locally**: compiling `riscv32im-risc0-zkvm-elf` requires `rzup` (`risc0/rust`), which ships prebuilt toolchains ONLY for `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin` (not native Windows), and WSL2/Docker are not installed on this machine. |
| **b) Local CPU proving benchmark (STARK + Groth16 wrap)** | **BLOCKED ON LOCAL WINDOWS** | Verified in `risc0/risc0` v3.0.4 (`risc0/groth16/src/prove/docker.rs`): CPU Groth16 shrink-wrap hard-requires x86_64 Docker (`risczero/risc0-groth16-prover:v2025-04-03.1`, Circom C++ witness generator + Go `gnark` prover + `stark_verify_final.zkey.gz`). Without CUDA, `shrink_wrap()` exits with `"Please install docker first."`. Local proving time and peak RAM could not be measured on native Windows without WSL2 + Docker. |
| **c) Soroban testnet RISC Zero verifier** | **PARTIAL (VERIFIER LIVE & BENCHMARKED WITH UPSTREAM FIXTURE)** | Deployed official `NethermindEth/stellar-risc0-verifier` (`groth16-verifier`, RISC Zero v3.0.0 / selector `73c457ba`, control root `a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56`) to Stellar Testnet (`CAQQA5TAK2XWJ7GYACDV2LHD5PH2K4VPRYTMSGU464B7XDVF726ERPF2`). Verified Nethermind's real 260-byte RISC Zero v3.0.0 Groth16 fixture proof on-chain: **34,302,959 CPU instructions**, **12,470 stroops (0.001247 XLM)** final fee. End-to-end verification of our own seed-to-G guest proof remains blocked on (a)/(b). |
| **d) Soroban Protocol 30 / CAP-87 ML-DSA-44 on-chain** | **PASS (100% LIVE ON TESTNET)** | Confirmed Stellar Testnet runs Protocol 30 and `soroban-sdk v30.0.0` exposes `env.crypto().ml_dsa_44_verify`, `ml_dsa_65_verify`, `ml_dsa_87_verify`. Built `contracts/ml-dsa-spike` (787 bytes WASM), deployed to Testnet (`CBMOJOFYPXESPEQN5FMUGLZESOTRLU2O7QRJPIQMJLMYKTTIR3H4YVVJ`), verified a real FIPS 204 ML-DSA-44 signature (1312B PK, 2420B sig, 22B context) on-chain: **2,057,268 CPU instructions**, **10,523 stroops (0.0010523 XLM)** final fee. Tampered signature rejected on-chain with `HostError: Error(Crypto, InvalidInput): [failed verification, ML_DSA_44]`. |

---

## Measured On-Chain Evidence (Stellar Testnet, Protocol 30)

- Deployer testnet account: `GDBU3DZUWKAO4XZPHCFWKCH6ZCRDTA6P7A2Q5BS6DOKPPDNHTJC5INLU`
- **Nethermind `RiscZeroGroth16Verifier` (v3.0.0)**:
  - Contract ID: `CAQQA5TAK2XWJ7GYACDV2LHD5PH2K4VPRYTMSGU464B7XDVF726ERPF2`
  - Deploy TX: `551e09b766639424e4d4d2d211713a8eb0c0c1251f3ffaf57dea2ba815414c2b`
  - Verify TX (upstream v3.0.0 fixture): `d300d5eaf096edd7386db956e757516a3d6885ab562252d61b96816bbbcf042a` (Ledger `6291964`, `SUCCESS`)
  - Metered CPU instructions: `34,302,959` (~34.3% of 100M tx limit)
  - Fee: Proposed `17,310` stroops, Charged `12,470` stroops (`0.001247 XLM`), Refunded `4,840` stroops
  - Note: Required `cargo update -p ethnum --precise 1.5.3` to compile on `rustc 1.100.1`. `deployment.toml` in Nethermind's repo has no pre-deployed testnet router address.
- **CAP-87 `MlDsaSpikeContract` (`soroban-sdk 30.0.0`)**:
  - Contract ID: `CBMOJOFYPXESPEQN5FMUGLZESOTRLU2O7QRJPIQMJLMYKTTIR3H4YVVJ`
  - WASM size: `787 bytes` optimized
  - Deploy TX: `3d8801f71296dc514560e7029f6f7e69903d682727c846bf2cdb60c63cd8d605`
  - Verify TX (valid FIPS 204 ML-DSA-44 sig): `9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614` (Ledger `6291979`, `SUCCESS`, returned `true`)
  - Metered CPU instructions: `2,057,268` (~2.1% of 100M tx limit; local host unit budget: `1,589,227` insns, `34,499` bytes mem)
  - Fee: Proposed `15,568` stroops, Charged `10,523` stroops (`0.0010523 XLM`), Refunded `5,045` stroops
  - Tampered signature check (live testnet simulation): failed as expected with `HostError: Error(Crypto, InvalidInput): [failed verification, ML_DSA_44]`.

---

## Honest Limitations (Must Appear in README)

1. **Groth16 / BN254 wrapper is NOT quantum-safe**: While the inner RISC Zero STARK (FRI/Poseidon2) is plausibly post-quantum and the bound CAP-87 ML-DSA-44 signature is post-quantum (FIPS 204), wrapping the STARK in Groth16 over BN254 reintroduces elliptic-curve pairing assumptions broken by Shor's algorithm. A real quantum adversary could forge the Groth16 proof. Production protocol recovery would require a native post-quantum ZK verifier (e.g., native STARK/FRI or lattice-based proof verification in Stellar Core / Soroban host functions).
2. **Never send raw Stellar seeds to an untrusted remote prover**: Because the private witness is the account's raw 32-byte Ed25519 seed, STARK proving MUST run locally on the user's machine. Only the STARK-to-Groth16 wrap (whose input is a zero-knowledge STARK receipt containing no seed) could safely be delegated off-device.
3. **Proving environment constraints**: RISC Zero v3.0.4 guest compilation requires Linux x86_64 or macOS arm64 (`rzup`), and CPU Groth16 wrapping requires x86_64 Docker (`risczero/risc0-groth16-prover:v2025-04-03.1`) with ~10–16 GB RAM (tight on a 15.25 GB Windows host running WSL2 + Docker Desktop).
4. **Stage 2 not live yet**: This Soroban Recovery Registry records `G-address -> ML-DSA-44 pubkey` bindings as a reference implementation; it cannot natively sign classic Stellar account transactions until Stellar Stage 2 (Q1 2027) introduces native ML-DSA signers for classic accounts.
5. **Unaudited verifier**: `NethermindEth/stellar-risc0-verifier` explicitly carries an unaudited disclaimer.
6. **SEP-5 mnemonics**: Not yet implemented in Checkpoint 1 (BIP-39 PBKDF2-HMAC-SHA512 x 2048 rounds + SLIP-10 Ed25519 inside zkVM will significantly increase guest cycles; deferred unless core spike passes).
