# Stellar PQ Dormant Account Recovery

Prototype post-quantum recovery registry for dormant classic Stellar accounts (`G...`), implementing the **ZK proof-of-seed-ownership** option outlined in the Stellar Development Foundation's *Quantum Preparedness Update* (Dec 4, 2026) on **Stellar Protocol 30 (CAP-87)**.

The legitimate owner proves in zero knowledge that they know the original 32-byte Ed25519 **seed** behind a classic Stellar `G...` address (not merely the Ed25519 private scalar recoverable by Shor's algorithm), proves possession of a new FIPS 204 **ML-DSA-44** keypair via Soroban's native CAP-87 host function, and binds `G-address -> ML-DSA-44 pubkey` in a Soroban Recovery Registry.

---

## Mandatory Security & Honesty Limitations

> **NEVER USE A REAL STELLAR MAINNET SEED OR MNEMONIC WITH THIS PROTOTYPE.**  
> This repository is an audited-free hackathon reference prototype for **Stellar Testnet only**. The local CLI refuses Mainnet passphrases and checks Stellar Mainnet Horizon to reject active Mainnet accounts.

1. **The Groth16 / BN254 proof wrapper is NOT quantum-safe:**  
   - The inner RISC Zero STARK (FRI + Poseidon2) and the bound **ML-DSA-44** signature (NIST FIPS 204 via CAP-87) are post-quantum components.
   - However, wrapping the STARK into a 260-byte **Groth16 SNARK over BN254** for on-chain Soroban verification reintroduces elliptic-curve pairing assumptions vulnerable to **Shor's algorithm**. A cryptographically relevant quantum computer (CRQC) could forge a Groth16 proof.
   - A production protocol upgrade would require a **native post-quantum ZK verifier** (e.g., native STARK/FRI or lattice-based proof verification host functions in Stellar Core / Soroban).
2. **Reference implementation only — Stage 2 is not live yet:**  
   - Classic Stellar accounts do not yet support native ML-DSA signers (Stage 2 is scheduled for Q1 2027).
   - Bindings recorded in `RecoveryRegistryContract` demonstrate the verification flow and allow post-recovery ML-DSA-44 authentication via `verify_bound_signature`, but **do not yet alter or authorize transactions on classic Stellar accounts natively**.
3. **Never send raw Stellar seeds to an untrusted remote prover:**  
   - Because the private witness is the raw 32-byte Ed25519 seed, STARK proving MUST run locally on the owner's machine. Only the STARK-to-Groth16 wrap (whose input is a zero-knowledge STARK receipt containing no seed) could safely be offloaded.
4. **Unaudited on-chain verifier:**  
   - `NethermindEth/stellar-risc0-verifier` explicitly carries an *unaudited* notice.
5. **SEP-5 mnemonic derivation boundary:**  
   - When using `--mnemonic` in the CLI, BIP-39 PBKDF2-HMAC-SHA512 + SLIP-10 (`m/44'/148'/x'`) runs locally in the CLI to derive the 32-byte Ed25519 seed; the RISC Zero guest proves the SHA-512 + Ed25519 preimage relation for that 32-byte seed.

---

## Cryptographic Core & Public Input Binding

Inside the RISC Zero `v3.2.0` guest (`zkvm/methods/guest/src/main.rs`), the prover proves:

```text
ed25519_pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])
```

- **Why this stops a scalar-recovering quantum adversary:** Shor's algorithm can recover the Ed25519 private scalar from an on-chain public key, but cannot invert SHA-512 (Grover provides at most a quadratic speedup, leaving 256-bit preimage resistance).
- **196-byte canonical journal (`crates/pq-recovery-core`)** committed by the guest and reconstructed authoritatively on-chain:
  - `version: u32` (4 B) = `1`
  - `ed25519_pubkey: [u8; 32]` (32 B)
  - `stellar_g_address: [u8; 56]` (56 B StrKey derived from `ed25519_pubkey`)
  - `ml_dsa_pubkey_hash: [u8; 32]` (32 B = `SHA-256(ml_dsa_pubkey)`) — prevents front-running key substitution
  - `network_id: [u8; 32]` (32 B = `SHA-256(network_passphrase)`) — prevents cross-network replay
  - `registry_id: [u8; 32]` (32 B = `SHA-256(current_contract_C_address)`) — prevents cross-registry replay
  - `nonce: u64` (8 B big-endian, per-account counter starting at `0`) — prevents same-contract replay
- **Proof-of-Possession (CAP-87):** The applicant must also sign the exact 196-byte canonical journal with their new ML-DSA-44 private key under FIPS 204 context `b"stellar-pq-recovery-v1"`, verified natively on-chain via `env.crypto().ml_dsa_44_verify`.

### Nonce vs. Expiring Challenge Design Decision

This contract uses a **monotonic per-account `nonce` (`0 -> 1 -> ...`)** without an expiration ledger (`valid_until_ledger`):
- **Why replay & front-running remain closed:** Every successful registration increments `nonce` on-chain, permanently invalidating the consumed bundle; front-running is blocked because `ml_dsa_pubkey_hash` is cryptographically bound inside the ZK journal and signed by the ML-DSA-44 key.
- **Why no expiration fits dormant recovery:** Local CPU proving takes ~5.5–7 minutes (and users may prove offline on an air-gapped machine before moving the public bundle online). Short expiration windows risk expiring proofs mid-workflow.
- **Explicit trade-off:** An unsubmitted bundle remains valid until `nonce` advances. If a public bundle leaks before submission, a third party still **cannot** redirect recovery to their own ML-DSA key — at worst they can submit the victim's own bundle early to bind the victim's own ML-DSA key.

---

## System Requirements & Measured Proving Benchmarks

| Requirement / Metric | Measured Value |
|---|---|
| **OS for proving** | Linux x86_64 or Windows + **WSL2 Ubuntu** (`rzup` ships prebuilt RISC Zero toolchains only for Linux x86_64 and macOS arm64; Groth16 wrap requires x86_64 Docker) |
| **Container runtime** | Docker Engine (`docker.io` in WSL2 avoids ~2–3 GB Docker Desktop overhead) running `risczero/risc0-groth16-prover:v2026-12-01.1` |
| **RAM** | **16 GB host RAM** (WSL2 `.wslconfig`: `memory=12GB`, `swap=16GB`); measured peak: **`9.18 GiB`** host RSS, **`9.80 GiB`** WSL2 system-wide peak incl. Docker (**`0 MB`** swap used) |
| **STARK proving (12-thread CPU)** | **`251.9 s` – `326.7 s`** (`1,091,291` user cycles, `1,310,720` total cycles, 2 segments, `222,668 B` seal) |
| **Groth16 wrap (x86_64 Docker)** | **`86.9 s` – `93.9 s`** (`260 B` seal = 4B selector `2f34b762` + 256B BN254 proof) |
| **Total local proving time** | **`338.8 s` – `420.6 s`** (~5.6–7.0 min) |
| **On-chain `register_recovery` cost** | **`37,107,074` CPU insns** (~37.1% of 100M Soroban limit), `2,328 B` persistent write |
| **On-chain `verify_bound_signature` cost** | **`2,344,137` CPU insns** (~2.3% of 100M limit), `8,107` stroops (`0.00081 XLM`) |

---

## Live Stellar Testnet Deployments & On-Chain Evidence (Protocol 30)

All transactions below are live on **Stellar Testnet** (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`):

| Item | Contract ID / TX Hash | Result / Cost |
|---|---|---|
| **Nethermind `RiscZeroGroth16Verifier` (`v3.2.0`, selector `2f34b762`)** | Contract: `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM` <br> Deploy TX: `fffc76613ffdaedd39271a232b8bb040d04ba46834267ef571a7071df410e3de` | Deployed (upgraded from yanked `v3.0.x` to patched `v3.2.0`) |
| **`RecoveryRegistryContract` (v2, with field pre-checks `#7..#13`)** | Contract: `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V` <br> Deploy TX: `851e753175b1ed205d77c4a54d12d77452b835215aacd476c72690e9beaf8389` | `15,217 B` WASM, pinned `IMAGE_ID = 2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8` |
| **`RecoveryRegistryContract` (v1, Checkpoint 2 E2E)** | Contract: `CAJ4YYD3A32FY5MK5YLS2ZIATWOV2RIKI6H3VUJZOZMABFXY4UBGOS4S` <br> Deploy TX: `7fbb57ea8f78352c8f751302797b0958d6a868d633aaa3472c98743666fcbebc` | `13,297 B` WASM |
| **Live `register_recovery` (account `GBPCPCZS...4GV67AS`)** | TX: `0002a12b6378fc27800e77f72abd529f0e4fa723a03997c5f685a39874cec494` (Ledger `6292899`) | `SUCCESS` — `37,107,074` CPU insns, `959,066` stroops (incl. 500k-ledger rent for 1312B ML-DSA key) |
| **Live `verify_bound_signature` (post-recovery ML-DSA-44 auth)** | TX: `c657a2e183723c1d3622098b286e74bd8f631a519eea47732af80c7190e93d0f` (Ledger `6292901`) | `SUCCESS` (`true`) — `2,344,137` CPU insns, `8,107` stroops |
| **Live direct Groth16 seed proof verify (`GAA6NLZC...RE32CTV`)** | TX: `c3898067e2e39a2d00fa1ea15579de536e82824831d1fbcbcf16c88b4e8281c1` (Ledger `6292647`) | `SUCCESS` — `34,302,959` CPU insns, `12,470` stroops |
| **Live CAP-87 ML-DSA-44 spike (`CBMOJOFY...R3H4YVVJ`)** | TX: `9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614` (Ledger `6291979`) | `SUCCESS` (`true`) — `2,057,268` CPU insns, `10,523` stroops |
| **Live Testnet Attack Checks (rejected via simulation on `CCN7EQRN...`)** | Pre-bind front-run ML-DSA swap (`#10 ML_DSA_KEY_MISMATCH`), corrupt ML-DSA sig (`CAP-87 Error(Crypto, InvalidInput)`), tampered Groth16 seal (`#2 INVALID_ZK_PROOF`), and post-bind replay (`#13 NONCE_MISMATCH`) | All rejected on live Stellar Testnet (see `scripts/testnet-e2e-verify.mjs`) |

---

## Two Ways to Run: Pre-Generated Demo Bundle vs. Self-Proving CLI

### Path 1 — Instant Demo (No Docker / No 7-Minute Proving Needed)

A pre-generated **disposable Testnet demo bundle** (`G = GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB`, `nonce = 0`, unspent on `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V`) is committed at:

- `demo/testnet-demo-bundle.json` (tagged `"demo_only": true`, generated via `scripts/prove-recovery.mjs --random-demo`, contains **zero private keys**).

Verify it against live Stellar Testnet without consuming its nonce:

```bash
node scripts/testnet-e2e-verify.mjs demo/testnet-demo-bundle.json pq-spike --simulate-only
```

### Path 2 — Generate Your Own Recovery Proof Locally (One-Command CLI)

Requires Linux x86_64 or Windows + WSL2 Ubuntu with `rzup` (`v3.2.0`), Docker Engine, and built `pq-recovery-host`:

```bash
# From a disposable Testnet Ed25519 secret seed (S...)
node scripts/prove-recovery.mjs --seed S... --out my-recovery-bundle.json

# From a disposable Testnet SEP-5 mnemonic (m/44'/148'/0')
node scripts/prove-recovery.mjs --mnemonic "word1 ... word12" --account-index 0 --out my-recovery-bundle.json

# Generate a fresh disposable random Testnet demo bundle
node scripts/prove-recovery.mjs --random-demo --out demo/testnet-demo-bundle.json
```

The CLI automatically refuses Mainnet passphrases and checks `https://horizon.stellar.org/accounts/<G>` to block funded Mainnet accounts before invoking the prover.

---

## Repository Structure

- `crates/pq-recovery-core/` — `no_std` Ed25519 seed-to-G derivation, Stellar StrKey codec, canonical 196-byte journal, and `ML_DSA_44_CONTEXT` shared across guest, host, and Soroban contract.
- `contracts/recovery-registry/` — Protocol 30 Soroban `RecoveryRegistryContract` (pre-checks `#7..#13`, CAP-87 `ml_dsa_44_verify`, Nethermind RISC Zero `v3.2.0` Groth16 verifier call, persistent binding, anti-replay nonce, `verify_bound_signature`, and 12 unit/attack tests).
- `contracts/ml-dsa-spike/` — Minimal Checkpoint 1d CAP-87 ML-DSA-44 contract (4 unit tests).
- `zkvm/` — RISC Zero `v3.2.0` guest (`methods/guest`) and prover bundle host (`host`).
- `client/src/errors.ts` — TypeScript error mapper translating all Soroban contract errors (`#1..#13`), verifier errors (`#0`), and CAP-87 host crypto traps into human-readable messages (8 unit tests).
- `scripts/` — One-command prover CLI (`prove-recovery.mjs`), SEP-5 derivation (`sep5.mjs`), live Testnet E2E & attack verifier (`testnet-e2e-verify.mjs`), and `@stellar/stellar-sdk` parity verifier (`verify-stellar-sdk-parity.mjs`).
- `demo/testnet-demo-bundle.json` — Pre-generated disposable Testnet demo bundle (`nonce = 0`, unspent).

---

## Running Tests

```bash
# 1. Rust workspace (pq-recovery-core + ml-dsa-spike + recovery-registry)
cargo test --offline

# 2. TypeScript client error mapper
node --test client/src/errors.test.ts

# 3. Prover CLI SEP-5 & Mainnet safety guard tests
node --test scripts/prove-recovery.test.mjs

# 4. Random @stellar/stellar-sdk keypair parity check
node scripts/verify-stellar-sdk-parity.mjs
```

---

## Related Work

- **Stellar Quantum Preparedness Plan & CAP-0087 (Protocol 30):** Native Soroban host functions for FIPS 204 ML-DSA (`44`/`65`/`87`) signature verification; Dec 4, 2026 update identifying ZK proof of Ed25519 seed ownership as a dormant account recovery path.
- **[NethermindEth/stellar-risc0-verifier](https://github.com/NethermindEth/stellar-risc0-verifier):** Reference Soroban BN254 Groth16 verifier and versioned router architecture for RISC Zero receipts.
- **[RISC Zero zkVM](https://github.com/risc0/risc0):** RISC-V STARK zkVM (`v3.2.0`) with Groth16 shrink-wrap prover.
