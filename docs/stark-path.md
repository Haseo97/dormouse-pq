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
  - The BN254 Groth16 verifier is replaced by `StarkVerifierContract` (`stark/verifier/`), a pure Soroban WASM contract (`115,020 B`, `0` floating-point instructions, single production export `verify_full`) that directly verifies an **S-two Circle STARK** proof (circle FRI over the Mersenne prime field `M31` with `QM31` extension challenges).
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

These numbers were measured before the verifier optimization described in section 3.5.

**Selection rationale:** Both candidates fit within all four Soroban limits and stayed below 80% on both CPU and TX size. `j96_b8_q22_p16` used **12.86% fewer CPU instructions** than `j96_b6_q29_p18` (exceeding the 5% tiebreak threshold), produced smaller transactions (`~86–89 KB` vs `~94–96 KB`), gave a higher Johnson-regime count (`~99.1` vs `~98.5` bits), and left wider rank margins in B.2/B.3 (`22` vs `29` queries).

### 3.3 S-two Whitepaper Caveat (Commit `d5a6afa9`)
In the pinned upstream S-two repository (`starkware-libs/stwo`, commit `d5a6afa9be3bea86032156401d37c079ddd3204d`), `.agents/papers/llm/Stwo_Whitepaper.llm.md` explicitly notes that query sampling in the current implementation is not fully covered by the whitepaper's list-decoding proof:

> `- Current implementation uses non-squaring-consistent circle-domain sampling in FRI queries; paper states full LDR proof for this variant is not provided in this writeup. [Sec s:circle:FRI implementation subsection]` *(line 155)*
>
> `- Current release details differ from some idealized protocol choices (Merkle layout/query sampling; quotient style), and list-decoding-regime proof coverage is flagged as incomplete for that variant. [Circle FRI implementation subsection, Circle NIROP implementation subsection]` *(line 163)*

### 3.4 Vendored S-two Pin & Modified Files
`stark/vendor/` vendors `stwo` and `constraint-framework` at commit `d5a6afa9be3bea86032156401d37c079ddd3204d` with `15` modified files and `1` added file.

S-two is licensed under the [Apache License 2.0](../stark/vendor/LICENSE). Each modified file carries a notice that it was changed.

Modified for `no_std` Soroban WASM builds (removing prover/std-only gates and adapting imports):
1. `stark/vendor/constraint-framework/Cargo.toml`
2. `stark/vendor/stwo/Cargo.toml`
3. `stark/vendor/stwo/src/core/channel/mod.rs`
4. `stark/vendor/stwo/src/core/vcs/mod.rs`
5. `stark/vendor/stwo/src/core/vcs/utils.rs`
6. `stark/vendor/stwo/src/core/vcs_lifted/mod.rs`

Modified for speed (section 3.5):

7. `stark/vendor/stwo/src/core/fields/m31.rs`
8. `stark/vendor/stwo/src/core/fields/cm31.rs`
9. `stark/vendor/stwo/src/core/fields/qm31.rs`
10. `stark/vendor/stwo/src/core/circle.rs`
11. `stark/vendor/stwo/src/core/fri.rs`
12. `stark/vendor/stwo/src/core/pcs/quotients.rs`
13. `stark/vendor/stwo/src/core/air/accumulation.rs`
14. `stark/vendor/stwo/src/core/vcs_lifted/verifier.rs`
15. `stark/vendor/stwo/src/core/mod.rs` (registers the test module below)

Added for speed: `stark/vendor/stwo/src/core/fast_path_tests.rs` (tests that compare the faster code with reference formulas).

Outside `stark/vendor/`, `stark/verifier/src/soroban_keccak.rs` is adapted from `core/channel/keccak256.rs` and `core/vcs_lifted/keccak256_merkle.rs` of the same commit. It uses the Soroban host function for Keccak-256 and stays under the Apache License 2.0.

### 3.5 Verifier CPU Optimization
The verifier was rewritten to do the same checks with less arithmetic.

| Measurement | Before | After |
|---|---:|---:|
| Local real-WASM `register_recovery` CPU | `245,006,804` | `121,688,779` (`-50.33%`) |
| Local real-WASM memory | `4,080,740 B` | `3,821,605 B` (`-6.35%`) |
| Live `register_recovery` CPU | `260,175,069` (`65.0%` of 400M) | `130,601,560` (`32.7%` of 400M) |
| `stark_verifier.wasm` | `111,779 B` | `115,020 B` |

The local rows use one fixed proof. The two live transactions use different accounts and proofs, and CPU varies a little with the proof.

**What changed:**
- Sums of products in `M31`, `CM31` and `QM31` are reduced once instead of after every product.
- Circle points come from a table computed at compile time.
- FRI folds by 4 use direct formulas.
- FRI answers are grouped by sample point, so terms that do not depend on the query are computed one time.
- The SHA-512 bit constraints (XOR, Ch, Maj, bit packing) use equivalent, cheaper formulas.
- Proof values are decoded in bulk, and Merkle leaves are hashed directly when query positions are already sorted.

**What did not change:** the proof format, the parameters (`j96_b8_q22_p16`), the prover, the checks, and the error codes.

**How it was checked:**
- 5 `fast_path_tests` compare the new code with reference formulas on edge and pseudo-random inputs.
- The contract tests pass, including 200 random one-byte proof flips, forged attacks #1 and #12, and the legacy `k96_b6_q13_p18` proof (all rejected).
- On Testnet, by simulation against the deployed contracts: 10 fresh proofs accepted (`127,509,565`–`132,930,311` CPU) and 20 proofs with one flipped byte, spread over the whole proof, rejected with `#2`.

**Compiler setting for `stark-verifier` (`opt-level`):**

| Setting | Verifier WASM | Fits 131,072 B | Local CPU |
|---|---:|---|---:|
| `"z"` (selected) | `115,020 B` | yes | `121,688,779` |
| `"s"` | `136,437 B` | no | not measured |
| `2` | `155,460 B` | no | not measured |
| `3` | `172,507 B` | no | not measured |

**Limit:** this rewrites arithmetic in the vendored verifier and has not been independently reviewed.

---

## 4. Groth16 Path (Registry v2) vs. STARK Path Comparison

| Dimension | Registry v2 (Groth16 / BN254) | STARK Path (`StarkRecoveryContract`) |
|---|---|---|
| **Contract ID (Testnet)** | `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V` | `CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI` |
| **Verifier Contract (Testnet)** | `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM` | `CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53` |
| **Live `register_recovery` CPU** | `37,154,252` (`9.3%` of 400M) | `130,601,560` (`32.7%` of 400M) |
| **Live `register_recovery` TX size** | `~4.4 KB` (`260 B` seal + journal + ML-DSA key/sig) | `88,292 B` (`66.8%` of 132,096 B; `83,660 B` proof) |
| **Live `register_recovery` fee** | `963,404` stroops (`0.09634 XLM`, TX `2b7fc90c…`) / `1,818,519` stroops (`0.18185 XLM`, TX `9da37439…`) | `510,723` stroops (`0.05107 XLM`, TX `ec49c4c0…`) |
| **Local proving time (Ryzen 5 6600H)** | `338.8–420.6 s` (~5.6–7.0 min, Docker + ~9.8 GiB RAM) | `1.06 s` live, `1.41–1.73 s` for 10 fresh proofs (`0.73–0.94 s` in the section 3.2 runs); no Docker; `~166 MiB` peak RAM |
| **What it reveals on-chain** | Public key (`G...`), new ML-DSA-44 key, 196 B journal (scalar stays hidden) | Public key (`G...`), new ML-DSA-44 key, 196 B journal, **and the Ed25519 private scalar** |
| **Cryptographic assumptions** | BN254 elliptic-curve pairings (vulnerable to Shor's algorithm) + RISC Zero STARK + SHA-512 + CAP-87 ML-DSA-44 | Hash-based S-two circle FRI over M31 (Keccak-256 Merkle & Fiat-Shamir) + SHA-512 + CAP-87 ML-DSA-44 (no BN254 pairing; unreviewed blinding & rough Johnson count) |
| **Recovery Pin coverage** | Covered by `RecoveryPinContract` (`CCXK2…WFZD`) | Covered by a second instance of the same WASM (`CD4TZ…FEJO`, section 5.4) |

---

## 5. Checkpoint 1, 1b, and 2 Measurements & Testnet Transactions

### 5.1 Deployed Contracts & On-Chain Config (Stellar Testnet, Protocol 30)
- `StarkVerifierContract`: `CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53` (WASM `115,020 B`, SHA-256 `215c7ba0fb4b10d4d4da358888b8b4b665102efe81e872dbc68d07777835c473`)
- `StarkRecoveryContract`: `CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI` (WASM `15,435 B`, SHA-256 `0fb1db7631f36ee3c7e3d9c93aff7c2ee8b0f9e413cdd6a4a9251e3fd3b04f60`, same WASM as the earlier deployment)
  - `get_config()`: `verifier = CDXIXI3D…YD53`, `network_id = cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472`, `registry_id = 5196f696bc757e4f18b1b88d54591618c5439bd1654a41ca8583fd2a7949476c`
- Deployer (`stark-sim-tmp`): `GAUYSOC4JFVS4LUWTYEMUCJQYICBM3BAOWOVCPHCH62KCCWV3LM73FCH`
- Disposable live recovery account (nonce `1`): `GA5TNKXPDUK2S4H26X4UCQEFPRCHLPCAHBVHB3PSHS5476WXY5LXHZLQ`
- Unspent demo bundle (`demo/stark-demo-bundle.json`, nonce `0`): `GARSZPKGGWLLCSBEG3XV5J3MY5DTVCNZZGIJS2WTFA7OXI36Z5S33GUX`
- Spare demo bundles (`demo/stark-spares/`, nonce `0`): Section 04b loads the first unspent one if the demo bundle is submitted by someone

### 5.2 Testnet Transaction Log (Total Real Spend: `78.2531418 XLM`)
State before the upload (ledger `6,399,835`, `2026-12-23`): `live_soroban_state_size_avg = 7,506,287,248` B, `write_fee_1kb = 1,425` stroops/KB (`fee_write1_kb = 437` stroops/KB).

| # | Operation | Ledger | CPU | Simulated Fee | Actual Fee | TX Hash |
|---|---|---:|---:|---:|---:|---|
| 1 | Upload `stark_verifier.wasm` | `6,399,849` | `97,799,711` | `15.7591 XLM` | `13.7054 XLM` | [`6227b6ec…8c9b`](https://stellar.expert/explorer/testnet/tx/6227b6ecc7b4e37cd7806946fb9557b88b69099d5cb2b9fe390319a965918c9b) |
| 2 | Deploy `StarkVerifierContract` | `6,399,851` | `661,170` | `0.0026 XLM` | `0.0019 XLM` | [`88eb7baf…08bd`](https://stellar.expert/explorer/testnet/tx/88eb7baf65ef3651e1acc317b59d33a3944760e64f32042545d91f99c42508bd) |
| 3 | Deploy `StarkRecoveryContract` (existing WASM hash) | `6,399,853` | `951,132` | `0.0070 XLM` | `0.0057 XLM` | [`dea5f78c…5a3b`](https://stellar.expert/explorer/testnet/tx/dea5f78cec4166b7bebe0a22f195e69db78d7fe11ed2153bf6eb210293155a3b) |
| 4 | Live `register_recovery` (`GA5TNKXP…`) | `6,399,939` | `130,601,560` | `0.0575 XLM` | `0.0511 XLM` | [`ec49c4c0…99d7`](https://stellar.expert/explorer/testnet/tx/ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7) |
| 5 | Extend TTL: verifier code & instance, recovery instance, live binding & nonce (`liveUntil=7,083,270`) | `6,399,986` | `0` | `74.1626 XLM` | `64.4891 XLM` | [`6040dd78…bde5`](https://stellar.expert/explorer/testnet/tx/6040dd789fd566e2062919c071f2c298bac32202f3dcba8286045221d448bde5) |

- Fees are not directly comparable with the earlier deployment: the network rent price (`write_fee_1kb`) fell from `4,880` to `1,425` stroops/KB between the two.
- CPU values are the instructions declared in each transaction. For transaction 4, the network metered `125,558,880` instructions.
- The 6 entries of this deployment were verified via RPC `getLedgerEntries`: 5 entries at `liveUntilLedgerSeq = 7,083,270` and the recovery code at `7,083,373`, beyond the `2027-01-31` target ledger `7,083,268`.
- Live `verify_bound_signature` simulation on `GA5TNKXP…HZLQ`: valid -> `true` (`2,341,976` CPU), 1-byte tampered -> `HostError: Error(Crypto, InvalidInput)`.
- Live attack simulations on `CCVH7R24…XPUI` (0 submits): `8/8` matched (`#10`, `#13`, `#9`, `#11`, `#12`, `#2` tampered proof, `#2` unclamped scalar, CAP-87 trap).
- 10 fresh proofs (`80,684`–`86,316 B`) accepted by simulation, and 20 proofs with one flipped byte rejected with `#2`.

### 5.3 Earlier Deployment (`2026-12-22`, before the verifier optimization)
These contracts stay on Testnet, but their TTL will not be extended again.

- `StarkVerifierContract`: `CC6K2QPFWI7KSQR5RKSDYSWFBLR5GJLNGWC6V2O2EVTG7O4S2KSVOKYK` (WASM `111,779 B`, SHA-256 `761edddc15f40b9e737a2167f4883ea9102cfd515536efbbd2345f2146f213fe`)
- `StarkRecoveryContract`: `CBQXTUXBXSJFNXEQ2LKGCSDNA3SCEOQUTBMLHYL4ONQRMFOYBXEJLUYE`
- Live `register_recovery` (`GB6IQLAZVBNQGZE6B44N6NZQ3FHZ7VTXNXDNVW2KFK2R7WXPKSUWJPCQ`): `260,175,069` CPU (`65.0%`), `88,484 B`, `1,186,013` stroops
- Total real spend: `291.2880195 XLM` in 9 transactions, at `write_fee_1kb = 4,880` stroops/KB

| # | Operation | Ledger | Actual Fee | TX Hash |
|---|---|---:|---:|---|
| 1 | Upload `stark_verifier.wasm` | `6,390,146` | `45.8239 XLM` | [`f3504c91…4b3e`](https://stellar.expert/explorer/testnet/tx/f3504c91ae398a3bd9ead7622f1c719941b647534f5915a3cda9b70bd7f44b3e) |
| 2 | Deploy `StarkVerifierContract` | `6,390,148` | `0.0054 XLM` | [`9a2137de…8a71`](https://stellar.expert/explorer/testnet/tx/9a2137de5991955ab6824b1e73897215a5d7333082dd69d8ad5a6ab181388a71) |
| 3 | Upload `stark_recovery.wasm` | `6,390,150` | `4.9109 XLM` | [`8554f16d…f6a9`](https://stellar.expert/explorer/testnet/tx/8554f16d450932437e35e718815c82980583b9f8969169216285f03d327ff6a9) |
| 4 | Deploy `StarkRecoveryContract` | `6,390,155` | `0.0182 XLM` | [`351f82bb…3ae0`](https://stellar.expert/explorer/testnet/tx/351f82bbad2d0dceca03e9008f533b4991636ec6670c4ab925a7fa4ec1e13ae0) |
| 5 | Live `register_recovery` (`GB6IQLAZ…`) | `6,390,180` | `0.1186 XLM` | [`187fbbd0…5576`](https://stellar.expert/explorer/testnet/tx/187fbbd0004493ef8038a4aaed64828a71ee5060012bc985e88ec1f465285576) |
| 6 | Extend TTL: verifier code (`liveUntil=7,083,370`) | `6,390,206` | `216.6412 XLM` | [`6900bf7f…f1ba`](https://stellar.expert/explorer/testnet/tx/6900bf7f04bd9b3e0d7c8f0a4db8cc0b074b3c70fe34a27e37441ed59e49f1ba) |
| 7 | Extend TTL: verifier instance (`liveUntil=7,083,371`) | `6,390,207` | `0.0236 XLM` | [`6b5c815e…e4e6`](https://stellar.expert/explorer/testnet/tx/6b5c815edd5442ae8935c527cdd99aabd4a0b49c2e87a34bf95277f6198ce4e6) |
| 8 | Extend TTL: recovery code (`liveUntil=7,083,373`) | `6,390,209` | `23.2346 XLM` | [`d035a824…426c`](https://stellar.expert/explorer/testnet/tx/d035a8245dd8d0777cf50f05090107e3f6e55d0136e561e7a6c769c92b6c426c) |
| 9 | Extend TTL: recovery instance + live binding & nonce (`liveUntil=7,083,374`) | `6,390,210` | `0.5116 XLM` | [`95821985…321f`](https://stellar.expert/explorer/testnet/tx/95821985b4636100cb8e31bc56e1fbd0b7cf09c984f0f9c61f1ff3bd0b0f321f) |

### 5.4 Recovery Pin on the STARK Path
`RecoveryPinContract` takes a registry address in its constructor and reads it through `get_binding`. `StarkRecoveryContract` has the same `get_binding` and the same six `RecoveryRecord` fields, so the pin WASM already on Testnet covers the STARK path as a second instance. No contract code changed and no WASM was uploaded.

- STARK pin instance: `CD4TZC7GGGARIY375W26W3HEHRBHZZJU5EYTRZA7MUCPNTIJMKBIFEJO` (WASM `8,278 B`, SHA-256 `d125fbad6ad779c3f5fadc01726b20c13d8140f131cc09d4b54d70acfa8d1a63`), `get_registry() = CCVH7R24…XPUI`
- The Registry v2 pin (`CCXK2NKJ…WFZD`) is unchanged. The two instances are independent: a pin for one registry does not affect the other.

**Why it matters here:** re-binding on the STARK path needs a new proof from the seed, and the revealed scalar is not enough. The pin covers a seed that leaks later, or a flaw in the unreviewed verifier.

**Transactions (`2026-12-23`, total `0.2664457 XLM`):**

| # | Operation | Ledger | CPU | Simulated Fee (stroops) | Actual Fee (stroops) | TX Hash |
|---|---|---:|---:|---:|---:|---|
| 1 | Deploy the STARK pin instance (existing WASM hash) | `6,400,360` | `853,118` | `39,575` | `30,708` | [`e5661f83…3c60`](https://stellar.expert/explorer/testnet/tx/e5661f8388cc27a6ada28ac1a8e61f184fa0b90075a8e8140e7586c832863c60) |
| 2 | `pin` the recorded account (`GA5TNKXP…`) | `6,400,368` | `1,188,976` | `55,670` | `44,741` | [`081a209c…412d`](https://stellar.expert/explorer/testnet/tx/081a209cf521eb36c1f7ceb66794bea27a283acf0e421b4ccf5f6adadad2412d) |
| 3 | Re-bind demo: owner `register_recovery` (nonce `0`) | `6,400,379` | `129,384,723` | `584,543` | `518,767` | [`33e5058f…20b2`](https://stellar.expert/explorer/testnet/tx/33e5058f9203df5f4b82340329e1d5858b64fae7fe359711f5b5fe26d90620b2) |
| 4 | Re-bind demo: `pin` | `6,400,382` | `1,188,976` | `55,670` | `44,741` | [`881637a3…85e9`](https://stellar.expert/explorer/testnet/tx/881637a30ff90a0430cd4aec151d614bfe95c947198fa3a5dafa5635171685e9) |
| 5 | Re-bind demo: second `register_recovery` (nonce `1`) | `6,400,389` | `128,703,884` | `259,832` | `236,292` | [`49a9d1d4…2d6b`](https://stellar.expert/explorer/testnet/tx/49a9d1d403612bd7e37ebf951faa2a4148d62dca0214cd0be3b3bb0f0b6c2d6b) |
| 6 | Extend TTL of the 5 new entries (`liveUntil=7,083,270`) | `6,400,402` | `0` | `2,062,052` | `1,789,208` | [`4f89cd52…248b`](https://stellar.expert/explorer/testnet/tx/4f89cd523c5cd588098b4e08be963dc4fdbe9c2dec36b034db3569922147248b) |

**Recorded account (`GA5TNKXP…HZLQ`), by simulation:** `status` = `Pinned`; `verify_pinned_signature` returns `true` (`2,982,421` CPU) and rejects a signature with 1 changed byte (`Error(Crypto, InvalidInput)`); a second `pin` returns `#3`; `pin` for an account without a STARK binding returns `#2`.

**Live re-bind demo: the seed leaks, and someone binds their own key.** We played both sides with one disposable account, `GAQ5IO2WLHVAJQKUINPYAHFZLFNQOAOLZZWTOXIGCRXVYHYJDILPAJPF`, using one seed and two different ML-DSA-44 keys.

| Step | Transaction | Result |
|---|---|---|
| 1. Owner binds key 1 (nonce `0`) | [`33e5058f…20b2`](https://stellar.expert/explorer/testnet/tx/33e5058f9203df5f4b82340329e1d5858b64fae7fe359711f5b5fe26d90620b2) | Registry holds key hash `fe18630f…3d9e` |
| 2. Account is pinned | [`881637a3…85e9`](https://stellar.expert/explorer/testnet/tx/881637a30ff90a0430cd4aec151d614bfe95c947198fa3a5dafa5635171685e9) | Pin `status` = `Pinned`; the owner's signature returns `true` through the pin |
| 3. Someone with the same seed binds key 2 (nonce `1`) | [`49a9d1d4…2d6b`](https://stellar.expert/explorer/testnet/tx/49a9d1d403612bd7e37ebf951faa2a4148d62dca0214cd0be3b3bb0f0b6c2d6b) | Registry accepts it and now holds key hash `a9730eb8…d6e9` |
| 4. Registry `verify_bound_signature`, key 2 | simulation | `true` |
| 5. Pin `status` | simulation | `Rebound` |
| 6. Pin `verify_pinned_signature`, key 2 | simulation | rejected with `#6` |
| 7. Pin `verify_pinned_signature`, key 1 | simulation | rejected with `#6` |

**Limits:**
- Row 7 is a known limit: after a re-bind the original key is refused too, because the pin requires the original nonce-0 record.
- The pin protects only apps that verify through it. The registry still accepts the new key.
- Anyone who already has the seed can bind first, before the owner. A pin made after that holds their key, not the owner's.

---

## 6. How to Rerun All Tests

```bash
# 1. Contract tests (22 tests: happy path, #6-#13 pre-checks, forged Attack #1 & #12 -> #2,
#    legacy k96_b6_q13_p18 proof -> #2, 200 random 1-byte proof flips seed 0x5eed1b2220260001 -> #2,
#    real 2-contract WASM benchmark and Recovery Pin WASM test when WASMs exist) + 65 stwo tests + 9 doc-tests
cargo test --manifest-path stark/Cargo.toml -- --nocapture

# Optional: build both WASMs, fetch the deployed Recovery Pin WASM, and enforce the real-WASM tests
stellar contract build --manifest-path stark/verifier/Cargo.toml --out-dir stark/target/wasm-out
stellar contract build --manifest-path stark/recovery/Cargo.toml --out-dir stark/target/wasm-out
stellar contract fetch --id CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD --network testnet --out-file stark/target/wasm-out/recovery_pin.wasm
STARK_REQUIRE_WASM=1 cargo test --manifest-path stark/Cargo.toml -- --nocapture

# 2. Prover & seed-hiding tests (B.1 exact Lagrange 260/260, B.2/B.3 full M31 ranks,
#    B.4 exact seed-swap solvability, B.5 distinctness) — uses pinned nightly-2026-01-15
cargo test --release --manifest-path stark/prover/Cargo.toml -- --nocapture

# 3. Generate a disposable Testnet STARK bundle locally (about 1-2 s after the initial nightly build)
node scripts/prove-recovery.mjs --stark --random-demo --out my-stark-bundle.json

# 4. Run full offline suite including STARK contract & prover checks
./check.sh --with-stark

# 5. Verify all 70 live Testnet claims (including STARK contracts, config, tx, nonces, pins, and TTLs)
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
