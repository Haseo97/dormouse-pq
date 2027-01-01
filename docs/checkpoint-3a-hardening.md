# Checkpoint 3a — Hardening, Pre-Check Errors, Client Mapper, Prover CLI & README

Date: 2026-12-17  
Network: Stellar Testnet (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`)

Note: this report describes the state on 2026-12-17, so the test list below is not the current one. The [README](../README.md) has the current contracts and tests.

---

## 1. Complete Test Inventory (37/37 PASS)

| Suite / Crate | Test Name | Result |
|---|---|---|
| `pq-recovery-core` (Rust, 3/3) | `tests::test_sep23_known_vector` | PASS |
| `pq-recovery-core` (Rust) | `tests::test_recovery_journal_determinism_and_binding` | PASS |
| `pq-recovery-core` (Rust) | `tests::test_cli_random_seed_env_parity` | PASS |
| `ml-dsa-spike` (Rust, 4/4) | `test::test_ml_dsa_44_verify_valid_and_budget` | PASS |
| `ml-dsa-spike` (Rust) | `test::test_ml_dsa_44_rejects_tampered_message` *(should panic)* | PASS |
| `ml-dsa-spike` (Rust) | `test::test_ml_dsa_44_rejects_tampered_signature` *(should panic)* | PASS |
| `ml-dsa-spike` (Rust) | `test::test_ml_dsa_44_rejects_wrong_context` *(should panic)* | PASS |
| `recovery-registry` (Rust, 12/12) | `test::test_compute_challenge_matches_pq_recovery_core_exact_bytes` | PASS |
| `recovery-registry` (Rust) | `test::test_happy_path_bind_and_verify_bound_signature` | PASS |
| `recovery-registry` (Rust) | `test::test_precheck_specific_errors_for_mismatched_bundles` *(errors `#7..#13`)* | PASS |
| `recovery-registry` (Rust) | `test::test_attack_front_running_with_forged_journal_and_valid_ml_dsa_sig_rejected_by_zk` | PASS |
| `recovery-registry` (Rust) | `test::test_attack_replay_with_forged_nonce1_journal_rejected_by_zk` | PASS |
| `recovery-registry` (Rust) | `test::test_attack_cross_registry_replay_with_forged_journal_rejected_by_zk` | PASS |
| `recovery-registry` (Rust) | `test::test_attack_cross_network_replay_with_forged_journal_rejected_by_zk` | PASS |
| `recovery-registry` (Rust) | `test::test_attack_wrong_seed_account_spoofing_rejected` | PASS |
| `recovery-registry` (Rust) | `test::test_attack_rogue_ml_dsa_key_invalid_signature_traps` *(should panic)* | PASS |
| `recovery-registry` (Rust) | `test::test_attack_wrong_ml_dsa_context_traps` *(should panic)* | PASS |
| `recovery-registry` (Rust) | `test::test_attack_empty_seal_and_wrong_image_id_rejected` | PASS |
| `recovery-registry` (Rust) | `test::test_legitimate_key_rotation_with_nonce_1` | PASS |
| `zkvm` (`pq-recovery-host` & `pq-recovery-methods` in WSL2) | `cargo test --offline` (0 unit tests defined; verified via real RISC Zero `v3.2.0` proving runs + live Testnet simulation) | exit 0 |
| `client/src/errors.test.ts` (TypeScript, 8/8) | `maps front-running ML-DSA pubkey mismatch (#10)` | PASS |
| `client/src/errors.test.ts` | `maps replayed bundle / stale nonce (#13)` | PASS |
| `client/src/errors.test.ts` | `maps wrong Stellar network (#11)` | PASS |
| `client/src/errors.test.ts` | `maps cross-registry replay (#12)` | PASS |
| `client/src/errors.test.ts` | `maps account spoofing / mismatch (#9)` | PASS |
| `client/src/errors.test.ts` | `maps forged journal / wrong seed ZK proof failure (#2 and verifier #0)` | PASS |
| `client/src/errors.test.ts` | `maps CAP-87 ML-DSA-44 HostError Crypto trap` | PASS |
| `client/src/errors.test.ts` | `maps malformed journal (#7), empty seal (#6), and unbound account (#4)` | PASS |
| `scripts/prove-recovery.test.mjs` (Node, 5/5) | `SEP-0005 official Test Vector 1 (m/44'/148'/0') matches byte-for-byte` | PASS |
| `scripts/prove-recovery.test.mjs` | `assertSafeNetworkPassphrase rejects Mainnet and allows Testnet` | PASS |
| `scripts/prove-recovery.test.mjs` | `assertNotMainnetAccount refuses funded Mainnet account (HTTP 200)` | PASS |
| `scripts/prove-recovery.test.mjs` | `assertNotMainnetAccount allows nonexistent Mainnet account (HTTP 404)` | PASS |
| `scripts/prove-recovery.test.mjs` | `assertNotMainnetAccount refuses offline unless --allow-offline-check is passed` | PASS |
| `scripts/verify-stellar-sdk-parity.mjs` (5/5) | 5 freshly generated random `@stellar/stellar-sdk` v14 keypairs vs `pq-recovery-core` | PASS (5/5) |

---

## 2. Design Decision Recommendation: Nonce vs. Expiring Challenge

- **Recommendation: (a) Keep monotonic per-account `nonce` (`0 -> 1 -> ...`) without `valid_until_ledger`.**
- **Rationale:**
  1. Replay is prevented by the on-chain nonce increment; front-running is prevented by `ml_dsa_pubkey_hash` bound inside the ZK journal and signed by the ML-DSA-44 key.
  2. Local CPU proving takes ~5.5–7 minutes and dormant-account recovery is often run offline/air-gapped before submitting the public bundle online; short ledger deadlines risk invalidating legitimate proofs mid-workflow.
  3. **Documented trade-off (in `README.md`):** an unsubmitted bundle remains valid until `nonce` advances, though even if leaked a third party cannot redirect recovery to their own ML-DSA key.

---

## 3. Readable Errors: Contract Pre-Checks & TypeScript Error Mapper

### Root Cause of Error Difference (v1 Unit Test vs. Testnet)
- In v1, `register_recovery` ran `env.crypto().ml_dsa_44_verify` (CAP-87 host function that traps with `HostError: Error(Crypto, InvalidInput)`) before `verifier.try_verify` (`RegistryError::InvalidZkProof`), without inspecting a claimed `journal`.
- Unit tests simulated a sophisticated attacker who re-signed the modified challenge with their own ML-DSA key (passing Step 1 and hitting `InvalidZkProof`), whereas the v1 Testnet script submitted mismatched pubkey/stale nonce without re-signing (trapping at Step 1 `Error(Crypto, InvalidInput)`).

### Contract Upgrade (`contracts/recovery-registry/src/lib.rs`, `+99 / -30` lines)
- Added `journal: Bytes` argument and `validate_claimed_journal(...)` **before** CAP-87 host verification and Groth16 verification, returning specific typed errors `#7..#13`:
  - `#7 MalformedJournal`, `#8 UnsupportedJournalVersion`, `#9 AccountMismatch`, `#10 MlDsaKeyMismatch`, `#11 NetworkMismatch`, `#12 RegistryMismatch`, `#13 NonceMismatch`.
- Security equivalence is preserved: the contract still verifies `ml_dsa_44_verify` and `verifier.try_verify` against its own freshly built `canonical_journal`.
- Redeployed upgraded `RecoveryRegistryContract` v2 (`15,217 B` WASM) to live Stellar Testnet:
  - Contract ID: `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V`
  - Deploy TX: `851e753175b1ed205d77c4a54d12d77452b835215aacd476c72690e9beaf8389`
  - Live v2 `register_recovery` (`GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW`): TX `2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675` (Ledger `6293375`, `SUCCESS`, `37,154,252` CPU insns, `963,404` stroops)
  - Live v2 `verify_bound_signature`: TX `94860b8515042d8bf8b1330de6e2457859c840d3c751e912be5e4bbf1f80a52b` (Ledger `6293377`, `SUCCESS`, `2,344,885` CPU insns, `8,107` stroops)
  - Live v2 post-bind replay check: rejected with `Error(Contract, #13)` (`NONCE_MISMATCH`)

### TypeScript Error Mapper (`client/src/errors.ts`) — Verified on Live Testnet
- Front-running ML-DSA pubkey swap (`Error(Contract, #10)`): `ML_DSA_KEY_MISMATCH` -> `"Proof does not match this ML-DSA public key (ML-DSA pubkey hash mismatch; key substitution / front-running attempt rejected)."`
- Replayed / stale bundle (`Error(Contract, #13)`): `NONCE_MISMATCH` -> `"This bundle has already been used or the account's on-chain nonce has changed (replay rejected)."`
- Wrong network (`Error(Contract, #11)`): `NETWORK_MISMATCH` -> `"This proof was generated for a different Stellar network (e.g., Mainnet vs Testnet)."`
- Wrong registry (`Error(Contract, #12)`): `REGISTRY_MISMATCH` -> `"This proof was generated for a different RecoveryRegistry contract (cross-registry replay rejected)."`
- Account mismatch (`Error(Contract, #9)`): `ACCOUNT_MISMATCH` -> `"This proof bundle belongs to a different Stellar account, not the target account."`
- Corrupt ML-DSA-44 signature / wrong context (`HostError: Error(Crypto, InvalidInput)`): `ML_DSA_SIGNATURE_INVALID` -> `"ML-DSA-44 signature verification failed (applicant does not control this ML-DSA key, signature bytes were corrupted, or FIPS 204 context mismatch)."`
- Tampered Groth16 seal / wrong seed / forged journal (`Error(Contract, #2)` or verifier `#0`): `INVALID_ZK_PROOF` -> `"The Groth16 proof does not match the canonical journal, uses the wrong seed or image ID, or the seal was tampered with."`

---

## 4. Demo Bundle vs. One-Command Prover CLI

- **Pre-generated unused Testnet demo bundle:** `demo/testnet-demo-bundle.json`
  - Generated via `node scripts/prove-recovery.mjs --random-demo --out demo/testnet-demo-bundle.json` (STARK `291.61 s` + Groth16 `93.11 s` = `384.73 s`), clearly labeled `"demo_only": true`, zero private keys.
  - Disposable Testnet account: `GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB`, `nonce = 0` (verified via `--simulate-only` on live Testnet `CCN7EQRN...` -> `SIMULATION_SUCCESS`, keeping `nonce = 0` unspent for the upcoming UI demo).
- **One-command prover CLI:** `scripts/prove-recovery.mjs` (+ `scripts/sep5.mjs`)
  - Supports `--seed S...`, `--mnemonic "<words>" --account-index 0` (SEP-5 `m/44'/148'/x'` derived locally off-guest), and `--random-demo`.
  - Mainnet safety guard: refuses Mainnet passphrase, queries `https://horizon.stellar.org/accounts/<G>` and hard-refuses HTTP 200 (funded Mainnet accounts), refuses offline unless `--allow-offline-check`, and prints a loud Mainnet warning.

---

## 5. README (`README.md`)

Created comprehensive root `README.md` (152 lines) documenting mandatory Groth16/BN254 non-quantum-safety limitations, Stage 2 disclaimer, Mainnet seed warning, nonce vs. expiration rationale, system requirements and measured proving benchmarks, live Testnet contract IDs & TX hashes table, demo vs. CLI workflows, test commands, and Related Work.
