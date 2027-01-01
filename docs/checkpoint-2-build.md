# Checkpoint 2 — Recovery Registry, ML-DSA Challenge, Attack Tests & Live Testnet E2E

Date: 2026-12-17  
Network: Stellar Testnet (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`)

Note: this report describes the state on 2026-12-17, with the first version of the registry. The [README](../README.md) has the current contracts and tests. The CPU percentages below use a 100M limit. The per-transaction Testnet limit is 400M (checked 2026-12-22), and the [README](../README.md#system-requirements--measured-proving-benchmarks) has the current percentages.

---

## Live Stellar Testnet Deployments (Protocol 30)

| Component | Contract ID | Deploy TX | Details |
|---|---|---|---|
| **Nethermind `RiscZeroGroth16Verifier` (v3.2.0)** | `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM` | `fffc76613ffdaedd39271a232b8bb040d04ba46834267ef571a7071df410e3de` | Selector `2f34b762`, RISC Zero `v3.2.0` (non-yanked patched VK + control root `361e9e5b...`) |
| **`RecoveryRegistryContract`** | `CAJ4YYD3A32FY5MK5YLS2ZIATWOV2RIKI6H3VUJZOZMABFXY4UBGOS4S` | `7fbb57ea8f78352c8f751302797b0958d6a868d633aaa3472c98743666fcbebc` | `13,297 B` WASM (`soroban-sdk 30.0.0`), pinned `IMAGE_ID = 2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8`, `registry_id = 1475b11386d0ea4dd34dcfde9d17baa5d91503eed46c34107e6740ec330ab451` |

---

## Live End-to-End Testnet Execution

- **Dormant classic Stellar account (randomly generated via `@stellar/stellar-sdk`):** `GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS`
- **Bound FIPS 204 ML-DSA-44 pubkey hash:** `d0a98ffc072fb03e741b83a426051f906efe9a2eaf9a568e4a345758476a16b8`
- **Local CPU Prover Bundle (`pq-recovery-host`, RISC Zero `v3.2.0`, WSL2 Ubuntu + Docker Engine):**
  - STARK (succinct): `326.71 s`, `1,091,291` user cycles (`1,310,720` total cycles, 2 segments), `222,668 B` seal
  - Groth16 wrap (Docker `v2026-12-01.1`): `93.90 s` (total `420.63 s`), `260 B` seal, `196 B` canonical journal
- **1. On-chain journal parity (`compute_challenge`):** `196 B` on-chain journal == RISC Zero guest journal (exact match)
- **2. Live `register_recovery` (CAP-87 ML-DSA-44 challenge + RISC Zero `v3.2.0` Groth16 + binding + nonce `0 -> 1` + `RecoveryBound` event):**
  - TX: `0002a12b6378fc27800e77f72abd529f0e4fa723a03997c5f685a39874cec494` (Ledger `6292899`, `SUCCESS`)
  - Metered CPU instructions: **`37,107,074`** (~37.1% of 100M Soroban tx limit)
  - Persistent storage write: `2,328 bytes` (network default persistent TTL ~120,960 ledgers; the contract's `extend_ttl(100_000, 500_000)` tops up only once remaining TTL drops below 100,000 ledgers)
  - Final Fee Charged: **`959,066 stroops`** (`0.0959 XLM`, incl. persistent write + rent for the 1312B ML-DSA-44 public key at the network default TTL; entries are kept alive via `scripts/extend-ttl.mjs`)
- **3. Live post-recovery PQ action authentication (`verify_bound_signature`):**
  - TX: `c657a2e183723c1d3622098b286e74bd8f631a519eea47732af80c7190e93d0f` (Ledger `6292901`, `SUCCESS`, returned `true`)
  - Metered CPU instructions: **`2,344,137`** (~2.3% of 100M limit)
  - Final Fee Charged: **`8,107 stroops`** (`0.0008107 XLM`)
- **4. Live Testnet Attack Rejections:**
  - Front-running ML-DSA pubkey swap (pre-bind): rejected on live Testnet (`HostError: Error(Crypto, InvalidInput)`)
  - Replay of consumed nonce=0 bundle (post-bind): rejected on live Testnet (`HostError: Error(Crypto, InvalidInput)`)

---

## Security & Attack Test Matrix (`cargo test --offline`: 18/18 PASS)

| # | Test Case | Result | Enforcement Layer |
|---|---|---|---|
| 1 | `test_compute_challenge_matches_pq_recovery_core_exact_bytes` | PASS | Shared `pq-recovery-core` (`no_std`) 196B journal layout |
| 2 | `test_happy_path_bind_and_verify_bound_signature` | PASS | ML-DSA-44 challenge + ZK verify + persistent binding + post-recovery auth |
| 3 | `test_attack_front_running_ml_dsa_key_substitution_rejected` | PASS | Attacker swaps own ML-DSA key + valid own ML-DSA sig; ZK verifier rejects (`InvalidZkProof`) because `ml_dsa_pubkey_hash` changed |
| 4 | `test_attack_replay_same_proof_rejected` | PASS | Replayed nonce=0 ZK seal rejected (`InvalidZkProof`) after nonce increments `0 -> 1` |
| 5 | `test_attack_cross_registry_replay_rejected` | PASS | Proof for Registry A rejected on Registry B (`registry_id = SHA-256(current_contract_address)`) |
| 6 | `test_attack_cross_network_replay_rejected` | PASS | Testnet proof rejected on Mainnet-configured registry (`network_id` mismatch) |
| 7 | `test_attack_wrong_seed_account_spoofing_rejected` | PASS | Valid proof for attacker's seed rejected when claiming victim's Ed25519 pubkey (`InvalidZkProof`) |
| 8 | `test_attack_rogue_ml_dsa_key_invalid_signature_traps` | PASS | Traps fail-fast in CAP-87 `ml_dsa_44_verify` before Groth16 verification |
| 9 | `test_attack_wrong_ml_dsa_context_traps` | PASS | Traps in CAP-87 `ml_dsa_44_verify` when FIPS 204 context != `stellar-pq-recovery-v1` |
| 10 | `test_attack_empty_seal_and_wrong_image_id_rejected` | PASS | Returns `EmptySeal` / `InvalidZkProof` |
| 11 | `test_legitimate_key_rotation_with_nonce_1` | PASS | Fresh seed proof at `nonce=1` cleanly rotates ML-DSA-44 key (`nonce -> 2`) |
