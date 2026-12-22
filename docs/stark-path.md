# Stage 3 Prototype: S-two Circle STARK Recovery Path (No Groth16)

> **Scalar Disclosure Warning (Post-Ed25519 Retirement):** This STARK recovery path reveals the Ed25519 `scalar` (the clamped Ed25519 private key) on-chain. It is **not** a drop-in replacement for the Groth16 path while Ed25519 accounts remain active; it is intended exclusively for Stage 3 (after Ed25519 authorization is retired on Stellar), and in this prototype exclusively for disposable Testnet accounts.

---

## 1. Overview & Architecture

Dormouse's Registry v2 proves `pubkey == Ed25519_G * clamp(SHA-512(seed)[0..32])` inside RISC Zero v3.2.0 and wraps the STARK receipt into a 260-byte BN254 Groth16 proof for on-chain Soroban verification. Because BN254 pairings are vulnerable to Shor's algorithm, removing the Groth16 step is required for Stage 3.

The `stark/` prototype runs side-by-side with Registry v2 on Stellar Testnet (Protocol 30 / CAP-87) with **no BN254 pairing step**:

- **Shared with Registry v2:**
  - Identical 196-byte canonical journal (`crates/pq-recovery-core`): `version (4 B) | ed25519_pubkey (32 B) | stellar_g_address (56 B) | ml_dsa_pubkey_hash (32 B) | network_id (32 B) | registry_id (32 B) | nonce (8 B)`.
  - Identical proof-of-possession check via Soroban's native CAP-87 host function `env.crypto().ml_dsa_44_verify` under FIPS 204 context `b"stellar-pq-recovery-v1"`.
  - Identical storage schema (`Binding`, `Nonce`, `TotalBindings`), read endpoints (`get_binding`, `get_binding_by_g`, `get_nonce`, `get_total_bindings`, `compute_challenge`, `verify_bound_signature`), and typed error codes (`#1`–`#13`).
- **What differs:**
  - The BN254 Groth16 verifier is replaced by `StarkVerifierContract` (`stark/verifier/`), a pure Soroban WASM contract (`111,779 B`, `0` floating-point instructions, single production export `verify_full`) that directly verifies an **S-two Circle STARK** proof (circle FRI over the Mersenne prime field `M31` with `QM31` extension challenges).
  - **Hash functions (from `stark/verifier/src/soroban_keccak.rs`):**
    - Merkle commitments: **Keccak-256** (`SorobanKeccakHasher` calling Soroban host `env.crypto().keccak256`, byte-for-byte identical to S-two's `Keccak256MerkleHasher`).
    - Fiat-Shamir channel and grinding: **Keccak-256** (`SorobanKeccakChannel` calling Soroban host `env.crypto().keccak256`, byte-for-byte identical to S-two's `Keccak256Channel`, PoW prefix `0x12345678`).
    - Journal context digest: **SHA-256** (`SHA-256(canonical_196_byte_journal)`).
    - Proven statement: **SHA-512** one-block compression + RFC 8032 clamping (`clamp(SHA-512(seed)[0..32]) == scalar`), paired with on-chain `env.crypto().ed25519_verify` proving `scalar * B == ed25519_pubkey`.

---

## 2. Cryptographic Design

### 2.1 AIR Layout (`stark/verifier/src/sha512_air.rs`, `stark/prover/src/sha512_air.rs`)
- **Domain:** `LOG_N_ROWS = 8` (`256` rows), `16` preprocessed columns (`is_init`, `is_round`, `is_sched`, `is_pad`, `fin0..3`, `k0..3`, `m0..3`), `260` trace columns, `8` composition columns, `292` polynomial constraints (max degree `3`):
  - `236` base columns: bit-decomposed SHA-512 working state (`a[0..64]`, `e[0..64]`, `w[0..64]`), 16-bit limbs (`al[0..4]`, `el[0..4]`, `wl[0..4]`), and carry bits (`ca[0..12]`, `ce[0..12]`, `cw[0..8]`).
  - `12` auxiliary columns (`s0a_maj[0..4]`, `s1e[0..4]`, `ss_w[0..4]`) keeping constraint degree `<= 3`.
  - `12` blinding `rho` columns (`rho_s0a[0..4]`, `rho_s1e[0..4]`, `rho_ssw[0..4]`).
- **Channel domain separation:** Fixed 32-byte `DOMAIN_TAG = b"dormouse-pq/stark-recovery/v0001"` mixed into the Fiat-Shamir channel before `(public_key, scalar, SHA-256(journal))` and `PcsConfig`.
- **Pinned compile-time constants (never read from the proof):**
  - `LOG_BLOWUP = 8`, `N_QUERIES = 22`, `POW_BITS = 16`, `FOLD_STEP = 2`, `log_last_layer_degree_bound = 0`.
  - `PREPROCESSED_ROOT = 036cd410a78339e8264470024bea82e3165f65fd037fe9e447e1e93331560ebc`.

### 2.2 Trace Blinding (`stark/prover/src/trace_gen.rs`)
- Every proof fills all unused trace cells (`168`–`176` free rows per base column across rows `88..=255`, plus unused boundary rows for `e`/`el`/`w`/`wl`) and all `256` rows of the `12` `rho` columns with uniform `M31` randomness drawn directly from the OS CSPRNG (`getrandom`, rejection-sampled with zero modulo bias).
- Auxiliary columns mask inactive rows with `(1 - gate) * rho`, following the same principle as `zk_blinding` in StarkWare's proving repository.
- Verified empirically via exact Lagrange reconstruction (`260/260`), linear rank checks over `M31` (standard and strict shifted-query matrices), exact seed-swap solvability (`A <-> B` satisfying all `260` openings and all `292` AIR constraints), and byte-level distinctness of repeated proofs. There is **no formal zero-knowledge proof** and **no independent cryptographic review**.

### 2.3 Order of On-Chain Checks (`stark/recovery/src/lib.rs`)
1. Reject empty `proof` -> `RegistryError::EmptyProof` (`#6`).
2. Cheap field-level pre-checks on the caller's 196-byte claimed `journal` via `pq-recovery-core`:
   - length `!= 196` -> `#7 MalformedJournal`
   - version `!= 1` -> `#8 UnsupportedJournalVersion`
   - pubkey / G-address mismatch -> `#9 AccountMismatch` / `#3 InvalidStellarAddress`
   - `SHA-256(ml_dsa_pubkey)` mismatch -> `#10 MlDsaKeyMismatch`
   - `network_id` mismatch -> `#11 NetworkMismatch`
   - `registry_id` mismatch -> `#12 RegistryMismatch`
   - `nonce` mismatch -> `#13 NonceMismatch`
3. Native CAP-87 `env.crypto().ml_dsa_44_verify(&ml_dsa_pubkey, &canonical_journal, &ml_dsa_signature, ML_DSA_44_CONTEXT)` -> traps with `HostError: Error(Crypto, InvalidInput)` on failure.
4. Cross-contract call `verifier.try_verify_full(&proof, &ed25519_pubkey, &scalar, &SHA-256(canonical_journal))`:
   - `StarkVerifierContract::verify_full` checks RFC 8032 clamping on `scalar`, verifies `scalar * B == ed25519_pubkey` via Soroban `ed25519_verify`, validates compact proof decoding, exact `EXPECTED_CONFIG`, pinned `PREPROCESSED_ROOT`, and proof shape, then runs `stwo::core::verifier::verify`.
   - Any verifier error or trap is mapped by `StarkRecoveryContract` to `#2 InvalidZkProof`.
5. Persist `Binding` and incremented `Nonce`, increment `TotalBindings` on initial bind, call `extend_ttl(100_000, 500_000)`, and emit `RecoveryBound`. No admin, no setters, no upgradeability.

---

## 3. Parameter Selection (`j96_b8_q22_p16`)

### 3.1 Query-Phase Estimate in the Proven Johnson Regime
S-two's built-in formula (`log_blowup * n_queries + pow_bits`) relies on an up-to-capacity proximity gap conjecture that has known counterexamples (Crites–Stewart, ePrint 2025/2046; Krachun–Kazanin–Haböck, ePrint 2026/782). In Checkpoint 1b, we raised the query count so a rough count in the proven Johnson regime (`n_queries * (log_blowup / 2 - 0.2224) + pow_bits`, multiplicity `m = 3`) reaches at least 96 bits:

- **Rough query-phase count for `j96_b8_q22_p16`:** About 99 bits (`22 * (8/2 - 0.2224) + 16 ≈ 99.1` bits; `104` without the `0.2224` deduction). This is not a formal analysis and has not been reviewed; error terms that depend on the field size are not computed.

### 3.2 Candidate Comparison (Checkpoint 1b Measurements)

| Metric | `k96_b6_q13_p18` *(CP1 baseline)* | `j96_b6_q29_p18` | `j96_b8_q22_p16` *(Selected)* | Soroban P30 Limit |
|---|---:|---:|---:|---:|
| `log_blowup` / `n_queries` / `pow_bits` | `6` / `13` / `18` | `6` / `29` / `18` | `8` / `22` / `16` | — |
| Rough Johnson query-phase count | `≈ 54.1` bits | `≈ 98.5` bits | **`≈ 99.1` bits** | — |
| `PREPROCESSED_ROOT` | `281dae2f…ea1b` | `281dae2f…ea1b` | `036cd410…0ebc` | — |
| Native prove (20 blinded runs: min / med / max) | `~0.24s` | `0.21s` / `0.32s` / `0.78s` | `0.73s` / `0.76s` / `0.94s` | — |
| Prover Peak RSS (`/usr/bin/time -v`) | — | `46,472 KiB` (`~45.4 MiB`) | `172,232 KiB` (`~168.2 MiB`) | — |
| Proof bytes (20 runs: min / med / max) | `53,020 B` | `86,604` / `89,060` / `91,132 B` | `81,388` / `83,556` / `84,524 B` | — |
| `stark_verifier.wasm` (`0` FP, `["verify_full"]`) | `111,779 B` (`85.3%`) | `111,779 B` (`85.3%`) | **`111,779 B` (`85.3%`)** | `131,072 B` |
| 2-contract WASM `register_recovery` CPU (run0) | `179,824,877` (`45.0%`) | `279,449,475` (`69.9%`) | **`243,503,014` (`60.9%`)** | `400,000,000` |
| 2-contract WASM `register_recovery` MEM (run0) | `3,511,343 B` (`8.4%`) | `4,084,633 B` (`9.7%`) | **`3,996,708 B` (`9.5%`)** | `41,943,040 B` |
| 2-contract WASM TX XDR (run0) | `57,708 B` (`43.7%`) | `93,724 B` (`71.0%`) | **`86,076 B` (`65.2%`)** | `132,096 B` |
| B.1–B.5 seed-hiding (rank & swap) | Full rank, swap `true` | Full rank, swap `true` | **Full rank, swap `true`** | — |

**Selection rationale:** Both candidates fit within all four Soroban limits and stayed below 80% on both CPU and TX size. `j96_b8_q22_p16` used **12.86% fewer CPU instructions** than `j96_b6_q29_p18` (exceeding the 5% tiebreak threshold), produced smaller transactions (`~86–89 KB` vs `~94–96 KB`), gave a higher Johnson-regime count (`~99.1` vs `~98.5` bits), and left wider rank margins in B.2/B.3 (`22` vs `29` queries).

### 3.3 S-two Whitepaper Caveat (Commit `d5a6afa9`)
In the pinned upstream S-two repository (`starkware-libs/stwo`, commit `d5a6afa9be3bea86032156401d37c079ddd3204d`), `.agents/papers/llm/Stwo_Whitepaper.llm.md` explicitly notes that query sampling in the current implementation is not fully covered by the whitepaper's list-decoding proof:

> `- Current implementation uses non-squaring-consistent circle-domain sampling in FRI queries; paper states full LDR proof for this variant is not provided in this writeup. [Sec s:circle:FRI implementation subsection]` *(line 155)*
>
> `- Current release details differ from some idealized protocol choices (Merkle layout/query sampling; quotient style), and list-decoding-regime proof coverage is flagged as incomplete for that variant. [Circle FRI implementation subsection, Circle NIROP implementation subsection]` *(line 163)*

### 3.4 Vendored S-two Pin & Modified Files
`stark/vendor/` vendors `stwo` and `constraint-framework` at commit `d5a6afa9be3bea86032156401d37c079ddd3204d` with `6` modified files (removing prover/std-only gates and adapting imports for `no_std` Soroban WASM compilation):
1. `stark/vendor/constraint-framework/Cargo.toml`
2. `stark/vendor/stwo/Cargo.toml`
3. `stark/vendor/stwo/src/core/channel/mod.rs`
4. `stark/vendor/stwo/src/core/vcs/mod.rs`
5. `stark/vendor/stwo/src/core/vcs/utils.rs`
6. `stark/vendor/stwo/src/core/vcs_lifted/mod.rs`

---

## 4. Groth16 Path (Registry v2) vs. STARK Path Comparison

| Dimension | Registry v2 (Groth16 / BN254) | STARK Path (`StarkRecoveryContract`) |
|---|---|---|
| **Contract ID (Testnet)** | `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V` | `CBQXTUXBXSJFNXEQ2LKGCSDNA3SCEOQUTBMLHYL4ONQRMFOYBXEJLUYE` |
| **Verifier Contract (Testnet)** | `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM` | `CC6K2QPFWI7KSQR5RKSDYSWFBLR5GJLNGWC6V2O2EVTG7O4S2KSVOKYK` |
| **Live `register_recovery` CPU** | `37,154,252` (`9.3%` of 400M) | `260,175,069` (`65.0%` of 400M) |
| **Live `register_recovery` TX size** | `~4.4 KB` (`260 B` seal + journal + ML-DSA key/sig) | `88,484 B` (`67.0%` of 132,096 B; `83,852 B` proof) |
| **Live `register_recovery` fee** | `963,404` stroops (`0.09634 XLM`, TX `2b7fc90c…`) / `1,818,519` stroops (`0.18185 XLM`, TX `9da37439…`) | `1,186,013` stroops (`0.11860 XLM`, TX `187fbbd0…`) |
| **Local proving time (Ryzen 5 6600H)** | `338.8–420.6 s` (~5.6–7.0 min, Docker + ~9.8 GiB RAM) | `0.73–0.94 s` (`0.84 s` live; no Docker; `~168 MiB` peak RAM) |
| **What it reveals on-chain** | Public key (`G...`), new ML-DSA-44 key, 196 B journal (scalar stays hidden) | Public key (`G...`), new ML-DSA-44 key, 196 B journal, **and the Ed25519 private scalar** |
| **Cryptographic assumptions** | BN254 elliptic-curve pairings (vulnerable to Shor's algorithm) + RISC Zero STARK + SHA-512 + CAP-87 ML-DSA-44 | Hash-based S-two circle FRI over M31 (Keccak-256 Merkle & Fiat-Shamir) + SHA-512 + CAP-87 ML-DSA-44 (no BN254 pairing; unreviewed blinding & rough Johnson count) |
| **Recovery Pin coverage** | Covered by `RecoveryPinContract` (`CCXK2…WFZD`) | **Not covered** (Recovery Pin reads Registry v2) |

---

## 5. Checkpoint 1, 1b, and 2 Measurements & Testnet Transactions

### 5.1 Deployed Contracts & On-Chain Config (Stellar Testnet, Protocol 30)
- `StarkVerifierContract`: `CC6K2QPFWI7KSQR5RKSDYSWFBLR5GJLNGWC6V2O2EVTG7O4S2KSVOKYK` (WASM `111,779 B`, SHA-256 `761edddc15f40b9e737a2167f4883ea9102cfd515536efbbd2345f2146f213fe`)
- `StarkRecoveryContract`: `CBQXTUXBXSJFNXEQ2LKGCSDNA3SCEOQUTBMLHYL4ONQRMFOYBXEJLUYE` (WASM `15,435 B`, SHA-256 `0fb1db7631f36ee3c7e3d9c93aff7c2ee8b0f9e413cdd6a4a9251e3fd3b04f60`)
  - `get_config()`: `verifier = CC6K2QPF…OKYK`, `network_id = cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472`, `registry_id = e07ace9c990453ef11a2e5b1811e3bbac44f9bb7ef195de7e056bd0d8dfdb875`
- Deployer (`stark-sim-tmp`): `GAUYSOC4JFVS4LUWTYEMUCJQYICBM3BAOWOVCPHCH62KCCWV3LM73FCH`
- Disposable live recovery account (nonce `1`): `GB6IQLAZVBNQGZE6B44N6NZQ3FHZ7VTXNXDNVW2KFK2R7WXPKSUWJPCQ`
- Unspent demo bundle (`demo/stark-demo-bundle.json`, nonce `0`): `GDOO5GGZSW2CNJ4SCBJKRQPSTPYWJG2RQR7FFHHKJCZXWH7OPYJL4QQY`

### 5.2 Complete Testnet Transaction Log (Total Real Spend: `291.2880195 XLM`)
State at deploy time (ledger `6,390,138`, `2026-12-22T21:19:09Z`): `live_soroban_state_size_avg = 7,293,038,672` B, `write_fee_1kb = 4,880` stroops/KB (`fee_write1_kb = 437` stroops/KB).

| # | Operation | Ledger | CPU | Simulated Fee | Actual Fee | TX Hash |
|---|---|---:|---:|---:|---:|---|
| 1 | Upload `stark_verifier.wasm` | `6,390,146` | `95,075,393` | `52.6416 XLM` | `45.8239 XLM` | [`f3504c91…4b3e`](https://stellar.expert/explorer/testnet/tx/f3504c91ae398a3bd9ead7622f1c719941b647534f5915a3cda9b70bd7f44b3e) |
| 2 | Deploy `StarkVerifierContract` | `6,390,148` | `658,193` | `~0.0085 XLM` | `0.0054 XLM` | [`9a2137de…8a71`](https://stellar.expert/explorer/testnet/tx/9a2137de5991955ab6824b1e73897215a5d7333082dd69d8ad5a6ab181388a71) |
| 3 | Upload `stark_recovery.wasm` | `6,390,150` | `14,083,080` | `5.6418 XLM` | `4.9109 XLM` | [`8554f16d…f6a9`](https://stellar.expert/explorer/testnet/tx/8554f16d450932437e35e718815c82980583b9f8969169216285f03d327ff6a9) |
| 4 | Deploy `StarkRecoveryContract` | `6,390,155` | `951,132` | `~0.0244 XLM` | `0.0182 XLM` | [`351f82bb…3ae0`](https://stellar.expert/explorer/testnet/tx/351f82bbad2d0dceca03e9008f533b4991636ec6670c4ab925a7fa4ec1e13ae0) |
| 5 | Live `register_recovery` (`GB6IQLAZ…`) | `6,390,180` | `260,175,069` | `0.1346 XLM` | `0.1186 XLM` | [`187fbbd0…5576`](https://stellar.expert/explorer/testnet/tx/187fbbd0004493ef8038a4aaed64828a71ee5060012bc985e88ec1f465285576) |
| 6 | Extend TTL: verifier code (`liveUntil=7,083,370`) | `6,390,206` | `0` | `249.1375 XLM` | `216.6412 XLM` | [`6900bf7f…f1ba`](https://stellar.expert/explorer/testnet/tx/6900bf7f04bd9b3e0d7c8f0a4db8cc0b074b3c70fe34a27e37441ed59e49f1ba) |
| 7 | Extend TTL: verifier instance (`liveUntil=7,083,371`) | `6,390,207` | `0` | `0.0276 XLM` | `0.0236 XLM` | [`6b5c815e…e4e6`](https://stellar.expert/explorer/testnet/tx/6b5c815edd5442ae8935c527cdd99aabd4a0b49c2e87a34bf95277f6198ce4e6) |
| 8 | Extend TTL: recovery code (`liveUntil=7,083,373`) | `6,390,209` | `0` | `26.6929 XLM` | `23.2346 XLM` | [`d035a824…426c`](https://stellar.expert/explorer/testnet/tx/d035a8245dd8d0777cf50f05090107e3f6e55d0136e561e7a6c769c92b6c426c) |
| 9 | Extend TTL: recovery instance + live binding & nonce (`liveUntil=7,083,374`) | `6,390,210` | `0` | `0.5887 XLM` | `0.5116 XLM` | [`95821985…321f`](https://stellar.expert/explorer/testnet/tx/95821985b4636100cb8e31bc56e1fbd0b7cf09c984f0f9c61f1ff3bd0b0f321f) |

- All 6 new entries were verified via RPC `getLedgerEntries` (`liveUntilLedgerSeq >= 7,083,370`, beyond the `2027-01-31` target ledger `7,083,268`).
- Live `verify_bound_signature` simulation on `GB6IQLAZ…JPCQ`: valid -> `true` (`2,341,976` CPU, `12,848` stroops), 1-byte tampered -> `HostError: Error(Crypto, InvalidInput)`.
- Live attack simulations on `CBQXTUXB…LUYE` (0 submits): `8/8` matched (`#10`, `#13`, `#9`, `#11`, `#12`, `#2` tampered proof, `#2` unclamped scalar, CAP-87 trap).

---

## 6. How to Rerun All Tests

```bash
# 1. Contract tests (21 tests: happy path, #6-#13 pre-checks, forged Attack #1 & #12 -> #2,
#    legacy k96_b6_q13_p18 proof -> #2, 200 random 1-byte proof flips seed 0x5eed1b2220260001 -> #2,
#    and real 2-contract WASM benchmark when WASMs exist) + 60 stwo tests + 9 doc-tests
cargo test --manifest-path stark/Cargo.toml -- --nocapture

# Optional: build both WASMs first and enforce real-WASM benchmarking
stellar contract build --manifest-path stark/verifier/Cargo.toml --out-dir stark/target/wasm-out
stellar contract build --manifest-path stark/recovery/Cargo.toml --out-dir stark/target/wasm-out
STARK_REQUIRE_WASM=1 cargo test --manifest-path stark/Cargo.toml -- --nocapture

# 2. Prover & seed-hiding tests (B.1 exact Lagrange 260/260, B.2/B.3 full M31 ranks,
#    B.4 exact seed-swap solvability, B.5 distinctness) — uses pinned nightly-2026-01-15
cargo test --release --manifest-path stark/prover/Cargo.toml -- --nocapture

# 3. Generate a disposable Testnet STARK bundle locally (~0.84 s after initial ~40 s nightly build)
node scripts/prove-recovery.mjs --stark --random-demo --out my-stark-bundle.json

# 4. Run full offline suite including STARK contract & prover checks
./check.sh --with-stark

# 5. Verify all 36 live Testnet claims (including STARK contracts, config, tx, nonces, and TTLs)
cd scripts && npm ci && npm run verify
```

---

## 7. Prior Art

Carlos de la Figuera built and deployed a similar S-two STARK recovery path on Stellar Testnet, documented on https://quantumonstellar.aircade.xyz:
- **"Verify a STARK on Stellar"**: a Soroban contract verifying S-two proofs directly on-chain.
- **"Recovery in one transaction"**: a STARK proof of Ed25519 seed knowledge that binds a new key on-chain, noting that the proof reveals the scalar (for after Ed25519 is retired) and that its seed hiding has not been reviewed.

Factual properties of Dormouse's STARK path:
- Shares the exact 196-byte canonical journal and CAP-87 ML-DSA-44 proof-of-possession check with Registry v2, so one recovery statement can be proven with either proof system.
- Open code in this repository (`stark/`).
- Rerunnable seed-hiding tests (`stark/prover/src/blinding_tests.rs`) and full-AIR forged-proof fixtures (`stark/recovery/tests/fixtures/forged_attack_01_sched.json`, `forged_attack_12_aux.json`).
