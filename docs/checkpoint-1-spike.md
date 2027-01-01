# Checkpoint 1 — Feasibility Spike Report (COMPLETE: 4/4 PASS)

Date: 2026-12-17  
Network: Stellar Testnet (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`)  
Local Host: Windows x86_64 (`AMD64`), 12 logical CPUs, 15.25 GB RAM + WSL2 Ubuntu (`11 GiB RAM` + `16 GiB swap` via `.wslconfig`) + native Linux Docker Engine `29.1.3` (no Docker Desktop overhead), no NVIDIA GPU.  
Toolchain: `rustc 1.100.1`, `stellar-cli 30.1.0`, `soroban-sdk 30.0.0`, RISC Zero `v3.2.0` (`risc0-zkvm =3.2.0`, `risc0-build 3.0.8`, `r0vm 3.2.0`, `risczero/risc0-groth16-prover:v2026-12-01.1`).

Note: this report describes the state on 2026-12-17. Since then, the prover CLI also accepts SEP-5 recovery phrases (limitation 6 below), and the [README](../README.md) has the current contracts, tests, and limits. The CPU percentages below use a 100M limit. The per-transaction Testnet limit is 400M (checked 2026-12-22), and the [README](../README.md#system-requirements--measured-proving-benchmarks) has the current percentages.

---

## Summary Status (a–d)

| Item | Status | Measured Result |
|---|---|---|
| **a) RISC Zero guest (seed -> G-address + journal)** | **PASS (100%)** | RISC Zero `v3.2.0` guest (`zkvm/methods/guest`) executes `Ed25519_basepoint * clamp(SHA-512(seed)[0..32])` + Stellar StrKey `G...` + 196-byte canonical journal (`version \| ed25519_pubkey \| stellar_g_address \| ml_dsa_pubkey_hash \| network_id \| registry_id \| nonce`). Tested on random `@stellar/stellar-sdk` v14 keypair `GAA6NLZCMFQTGUSL3C4HQ3C63VCZ77NJCDYAGYXXGPQ5NZG2URE32CTV` (+ 5 random parity tests + SEP-23 vector): **exact byte-for-byte match**. `IMAGE_ID = f44ba50f51d84fed6a78f9e7febe3270039e9786f43fd5f94c4fcae7b146237b`. |
| **b) Local CPU proving benchmark (STARK + Groth16 wrap)** | **PASS (100%)** | **STARK (succinct):** `251.88 s` (~4m 12s), `1,091,278` user cycles (`1,310,720` total cycles, 2 segments), `222,668 B` seal (`223,618 B` receipt). **Groth16 wrap (x86_64 Docker `v2026-12-01.1`):** `86.94 s` (~1m 27s), `260 B` seal (`889 B` receipt, `196 B` journal). **Total:** `338.83 s` (~5m 39s). **Peak RAM:** `9.18 GiB` host RSS (`9,623,340 KB`), `9.80 GiB` system-wide WSL2 peak including Docker (`10,040 MB`), **`0 MB` swap used**. |
| **c) Soroban testnet RISC Zero verifier** | **PASS (100% END-TO-END)** | Official `NethermindEth/stellar-risc0-verifier` upgraded to non-yanked RISC Zero `v3.2.0` parameters (`SELECTOR = 2f34b762`, `CONTROL_ROOT = 361e9e5b...`, `BN254_CONTROL_ID = 06973601...`, patched VK from `risc0 v3.2.0`) and deployed to Testnet (`CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM`). Verified **our real seed-to-G Groth16 proof** on live Testnet (`c3898067e2e39a2d00fa1ea15579de536e82824831d1fbcbcf16c88b4e8281c1`, Ledger `6292647`): **`34,302,959` CPU instructions**, **`12,470 stroops` (`0.001247 XLM`)** final fee. Tampered `journal_digest` rejected on-chain (`HostError: Error(Contract, #0)`). |
| **d) Soroban Protocol 30 / CAP-87 ML-DSA-44 on-chain** | **PASS (100% END-TO-END)** | Stellar Testnet runs Protocol 30; `soroban-sdk v30.0.0` exposes `env.crypto().ml_dsa_44_verify` / `65` / `87`. Built `contracts/ml-dsa-spike` (`787 B` WASM), deployed to Testnet (`CBMOJOFYPXESPEQN5FMUGLZESOTRLU2O7QRJPIQMJLMYKTTIR3H4YVVJ`), verified real FIPS 204 ML-DSA-44 signature (1312B PK, 2420B sig, 22B context `stellar-pq-recovery-v1`) on live Testnet (`9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614`, Ledger `6291979`): **`2,057,268` CPU instructions**, **`10,523 stroops` (`0.0010523 XLM`)** final fee. Tampered signature rejected on-chain (`HostError: Error(Crypto, InvalidInput)`). |

---

## Important Upstream Finding (Security)

All RISC Zero `3.0.x` crates (`3.0.0`–`3.0.6`) were **yanked** on crates.io due to a Groth16 verification soundness patch. The spike therefore uses the latest un-yanked release **`risc0-zkvm =3.2.0`** (published 2026-12-15) and updates `NethermindEth/stellar-risc0-verifier/contracts/groth16-verifier/parameters.json` per Nethermind's documented upgrade flow (`docs/upgrading-groth16-verifier.md`), producing selector `2f34b762`.

---

## Measured On-Chain Evidence (Stellar Testnet, Protocol 30)

- Deployer testnet account: `GDBU3DZUWKAO4XZPHCFWKCH6ZCRDTA6P7A2Q5BS6DOKPPDNHTJC5INLU`
- **Nethermind `RiscZeroGroth16Verifier` (upgraded to RISC Zero `v3.2.0`, selector `2f34b762`)**:
  - Contract ID: `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM`
  - Deploy TX: `fffc76613ffdaedd39271a232b8bb040d04ba46834267ef571a7071df410e3de`
  - Verify TX (**our real seed-to-G guest proof** for `GAA6NLZCMFQTGUSL3C4HQ3C63VCZ77NJCDYAGYXXGPQ5NZG2URE32CTV`): `c3898067e2e39a2d00fa1ea15579de536e82824831d1fbcbcf16c88b4e8281c1` (Ledger `6292647`, `SUCCESS`)
  - Metered CPU instructions: `34,302,959` (~34.3% of 100M tx limit)
  - Fee: Proposed `17,310` stroops, Charged `12,470` stroops (`0.001247 XLM`), Refunded `4,840` stroops
  - Tampered `journal_digest` check (live testnet simulation): rejected (`HostError: Error(Contract, #0)` = `VerifierError::InvalidProof`)
- **CAP-87 `MlDsaSpikeContract` (`soroban-sdk 30.0.0`)**:
  - Contract ID: `CBMOJOFYPXESPEQN5FMUGLZESOTRLU2O7QRJPIQMJLMYKTTIR3H4YVVJ`
  - WASM size: `787 bytes` optimized
  - Deploy TX: `3d8801f71296dc514560e7029f6f7e69903d682727c846bf2cdb60c63cd8d605`
  - Verify TX (valid FIPS 204 ML-DSA-44 sig): `9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614` (Ledger `6291979`, `SUCCESS`, returned `true`)
  - Metered CPU instructions: `2,057,268` (~2.1% of 100M tx limit; local host unit budget: `1,589,227` insns, `34,499` bytes mem)
  - Fee: Proposed `15,568` stroops, Charged `10,523` stroops (`0.0010523 XLM`), Refunded `5,045` stroops
  - Tampered signature check (live testnet simulation): rejected (`HostError: Error(Crypto, InvalidInput): [failed verification, ML_DSA_44]`)
- **Combined Soroban tx budget estimate:** Groth16 (`~34.3M`) + ML-DSA-44 (`~2.1M`) + SHA-256 journal reconstruction & storage write (`<1M`) ≈ **`~37M` instructions** (<40% of Soroban's 100M limit, total fee ~`0.0025 XLM`).

---

## Honest Limitations (Must Appear in README)

1. **Groth16 / BN254 wrapper is NOT quantum-safe**: While the inner RISC Zero STARK (FRI/Poseidon2) is plausibly post-quantum and the bound CAP-87 ML-DSA-44 signature is post-quantum (FIPS 204), wrapping the STARK in Groth16 over BN254 reintroduces elliptic-curve pairing assumptions broken by Shor's algorithm. A real quantum adversary could forge the Groth16 proof. Production protocol recovery requires a native post-quantum ZK verifier (e.g., native STARK/FRI or lattice-based proof verification in Stellar Core / Soroban).
2. **Never send raw Stellar seeds to an untrusted remote prover**: Because the private witness is the account's raw 32-byte Ed25519 seed, STARK proving MUST run locally on the user's machine. Only the STARK-to-Groth16 wrap (whose input is a zero-knowledge STARK receipt containing no seed) could safely be delegated off-device.
3. **Proving environment requirements**: RISC Zero `v3.2.0` guest compilation requires Linux x86_64 or macOS arm64 (`rzup`), and CPU Groth16 wrapping requires x86_64 Docker (`risczero/risc0-groth16-prover:v2026-12-01.1`) with ~10 GiB available RAM (~5.6 min total on a 12-thread CPU without precompiles; RISC Zero SHA-2/curve25519 precompiles can be tested during build phase to reduce STARK time).
4. **Stage 2 not live yet**: This Soroban Recovery Registry records `G-address -> ML-DSA-44 pubkey` bindings as a reference implementation; it cannot natively authorize classic Stellar account transactions until Stellar Stage 2 (Q1 2027) adds native ML-DSA signers for classic accounts.
5. **Unaudited verifier**: `NethermindEth/stellar-risc0-verifier` explicitly carries an unaudited disclaimer.
6. **SEP-5 mnemonics**: Deferred to post-MVP stretch goal (PBKDF2-HMAC-SHA512 x 2048 rounds + SLIP-10 inside zkVM will add significant guest cycles; core MVP uses raw 32-byte Stellar `S...` seeds).
