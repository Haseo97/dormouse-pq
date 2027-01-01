# Dormouse (`dormouse-pq`)

[![CI](https://github.com/Haseo97/dormouse-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/Haseo97/dormouse-pq/actions/workflows/ci.yml)
[![Rust STARK](https://github.com/Haseo97/dormouse-pq/actions/workflows/stark.yml/badge.svg)](https://github.com/Haseo97/dormouse-pq/actions/workflows/stark.yml)

> **Wake dormant Stellar accounts, quantum-safe.**  
> **Live Web Demo (Stellar Testnet, no Docker, no wallet):** https://dormouse-pq.vercel.app  
> *Honesty note on tagline:* The bound **ML-DSA-44** key (CAP-87 / FIPS 204) and the **SHA-512 seed preimage** ownership model are post-quantum, whereas the current **Groth16/BN254 verification wrapper** on Soroban is **NOT yet quantum-safe** (see [Security & Honesty Limitations](#security--honesty-limitations) below). A second path on Soroban Testnet verifies an S-two STARK without Groth16/BN254 and reveals neither the seed nor the private scalar; it is experimental and has not been independently reviewed (see [Hash-Based Recovery Path](#hash-based-recovery-path-s-two-stark-no-groth16)).

**In plain words:** if you still have the secret key or recovery phrase of an old Stellar account, Dormouse lets you prove it without revealing it, and records a new quantum-resistant key for that account (Testnet prototype).

**Run it locally:** see [How to Run](#how-to-run).

## What Works Today

This runs on Testnet with Stage 1 (Protocol 30) only. It does not wait for Stage 2 or Stage 3.

| Works today | Needs a protocol change |
|---|---|
| Prove that you own an old account without revealing its seed | Sign classic transactions with the new key |
| Record and pin a new ML-DSA-44 key for that account | Move the old account's XLM with the new key |
| Use that key in an app that no longer accepts the old one ([example](#example-app-voting-after-the-old-key-is-retired)) | |
| Do the same with a hash-based proof, without Groth16, that reveals neither the seed nor the private scalar (experimental, [details](#hash-based-recovery-path-s-two-stark-no-groth16)) | |

**Why do it early?** A pin stores the ledger in which it was made, and nobody can backdate it. An app that trusts only pins made by its cutoff will refuse a later one.

## For Judges: Verify in 60 Seconds

- **Try it live in 3 steps** *(verified on Testnet 2026-12-31; the official demo is simulate-only)*:
  1. Click **Simulate on Testnet** → expect `SIMULATION PASSED (READ-ONLY — NONCE UNCHANGED)` and `37,154,252` CPU instructions.
  2. In **Section 02**, click **Run All 7 Live Attack Checks** → expect 7 `BLOCKED` results: `ML_DSA_KEY_MISMATCH (#10)`, `NONCE_MISMATCH (#13)`, `ACCOUNT_MISMATCH (#9)`, `NETWORK_MISMATCH (#11)`, `REGISTRY_MISMATCH (#12)`, `ML_DSA_SIGNATURE_INVALID` (`cap87_host`), `INVALID_ZK_PROOF (#2)`. If the Testnet RPC cannot be reached, a check shows `INCONCLUSIVE` instead.
  3. In **Section 03** (`GDAYWOPT...K3ZOIXAW`) → valid: `SIMULATION PASSED · CAP-87 ML-DSA-44 RETURNED TRUE`; tampered: `BLOCKED ON TESTNET · ML_DSA_SIGNATURE_INVALID (cap87_host)`.
- **Judge bundles (real Testnet submit):** Pick `Judge #1`–`Judge #5` in Section 01. Each works once, then shows `Consumed`.
- **If a demo bundle is already used:** every bundle in this repository is public, so anyone can submit one. The web demo then loads an unspent Judge bundle or STARK spare, and `npm run verify` reports `WARN` while an unspent one is left.
- **Check any address:** The `ⓘ` button looks up Mainnet dormancy (read-only) or Testnet Registry v2 status.
- **Mainnet is blocked by design (unaudited):** the CLI refuses the Mainnet passphrase and any seed or phrase whose account exists on Mainnet ([tests](./scripts/prove-recovery.test.mjs)). Registry v2 rejects proofs for another network with `#11` ([tests](./contracts/recovery-registry/src/test.rs)). The web demo rejects bundles marked for Mainnet ([tests](./web/tests/validateBundle.test.mjs)) and submits to Testnet only.
- **Run the checks:** `./check.sh` (offline, see [Running Tests](#running-tests); add `--with-stark` for STARK tests), `cd scripts && npm ci && npm run verify` (149 on-chain claims, non-mutating, no key), and `cd scripts && npm ci && npm run compare` (before/after scalar-exposure check on Testnet).
- **Hash-based S-two STARK path (no Groth16, no scalar):** In web **Section 04b**, click **Simulate STARK on Testnet** and **Run All 8 STARK Attack Checks**. From the command line, `cd scripts && npm ci && npm run demo:stark` builds the prover if needed, makes a disposable account, and simulates both sides on Testnet: the owner, who has the seed, can recover it, and a thief, who has only the private scalar, is refused with `#10`, `#9`, and `#2` (needs Rust from [rustup](https://rustup.rs), and WSL2 on Windows; submits nothing). To use your own proof, build the prover (`cd stark/hidden/prover && cargo build --release`), run `node scripts/prove-recovery.mjs --stark --random-demo --out my-stark-bundle.json` from the repository root, and load the file with **Upload STARK bundle** (simulate only). On our laptop, a clean release build takes **`~34 s`** (with crates cached; pinned `nightly-2026-01-15` toolchain) and proving takes **median `6.47 s`, maximum `9.61 s` over 20 random seeds** (`~1.28 GiB` peak RAM).
- **Recorded recovery TX:** [`2b7fc90c...`](https://stellar.expert/explorer/testnet/tx/2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675) (Registry v2, Ledger `6293375`, `nonce 0 -> 1`) and [`c1da86ba...`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) (S-two STARK, Ledger `6521328`, `nonce 0 -> 1`).

---

**Dormouse** (from *dormant* + the hibernating mammal that wakes back up) is a prototype post-quantum recovery registry for dormant classic Stellar accounts (`G...`), implementing the **ZK proof-of-seed-ownership** option outlined in the Stellar Development Foundation's *Quantum Preparedness Update* (Dec 4, 2026) on **Stellar Protocol 30 (CAP-87)**.

The legitimate owner proves in zero knowledge that they know the original 32-byte Ed25519 **seed** behind a classic Stellar `G...` address (not merely the Ed25519 private scalar recoverable by Shor's algorithm), proves possession of a new FIPS 204 **ML-DSA-44** keypair via Soroban's native CAP-87 host function, and binds `G-address -> ML-DSA-44 pubkey` in a Soroban Recovery Registry.

---

## How Dormouse Plugs into Stellar's Roadmap

In the Stellar Development Foundation's [Introducing the Quantum Preparedness Plan](https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan) (June 9, 2026) and [Stellar's Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) (December 4, 2026), SDF highlights a structural problem unique to classic Stellar accounts: because a classic `G...` address directly encodes the Ed25519 public key upon creation, **"dormant accounts that have never authorized a transaction"** and **"dormant accounts whose holders are unreachable"** before a migration cutoff remain exposed to Shor's algorithm even if they have never spent funds. (SDF has not published an official count of dormant accounts, so Dormouse measures an upper bound from SDF's public Hubble dataset — see [Market: How Big Is the Problem](#market-how-big-is-the-problem).)

### Adoption Path Across Stage 2 and Stage 3
- **Stage 1 (Live today — Protocol 30 / CAP-87):** Dormouse proves end-to-end feasibility on Soroban today using native `ml_dsa_44_verify` and records `G -> ML-DSA-44` bindings in `RecoveryRegistryContract`.

  **Why bind before Stage 2?** A binding is an early on-chain attestation: `bound_at_ledger` records when it was made, so later systems can choose to trust only bindings made before a cutoff date, ahead of any practical quantum attack on Ed25519 or Groth16. Any Soroban contract can already read it with `get_binding_by_g`, so opt-in pre-registration, claim or vault contracts could use it before native PQ signers exist. One [example app](#example-app-voting-after-the-old-key-is-retired) of our own does this on Testnet, through Recovery Pin. No outside app uses it yet, and Registry v2 still allows re-binding (see Recovery Pin Overlay).

- **Stage 2 (Targeted Q1 2027 — native PQ signers for classic accounts):** Once Stellar Core enables attaching ML-DSA signers directly to classic `G...` accounts, the exact same **196-byte canonical journal layout** (`version | ed25519_pubkey | stellar_g_address | pq_pubkey_hash | network_id | target_id | nonce`) and **ML-DSA proof-of-possession check** can back a protocol operation or host-assisted recovery path that adds the bound PQ signer directly onto the classic account (replacing registry storage with native signer rotation).
- **Stage 3 (Ed25519 deprecation / freeze):** When legacy Ed25519 transaction authorization is retired, the outer BN254 Groth16 verifier is the **only** component that needs to be swapped for a **native post-quantum ZK verifier** (e.g., STARK/FRI host verification in Stellar Core / Soroban); the SHA-512 seed-preimage statement, canonical journal binding, and CAP-87 ML-DSA proof-of-possession remain unchanged. The [hash-based STARK path](#hash-based-recovery-path-s-two-stark-no-groth16) shows one such replacement running today as a Soroban WASM contract (not a native host function), without revealing the scalar. SDF says it would be prepared by Q2 2027 to deprecate Ed25519 and to offer a recovery mechanism for accounts that do not migrate in time, and names a zero-knowledge proof of secret-key ownership as one option ([update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update)). This is a readiness target, not a retirement date.

---

## Market: How Big Is the Problem

Measured directly from SDF's public BigQuery **Hubble** dataset (`` `crypto-stellar.crypto_stellar_dbt.accounts_current` ``, snapshot **`2026-12-17 16:49:58 UTC`** — reproducible via [`scripts/market/dormant_accounts.sql`](./scripts/market/dormant_accounts.sql), raw aggregate export in [`docs/market/dormant-snapshot-2026-12-17.csv`](./docs/market/dormant-snapshot-2026-12-17.csv), methodology & caveats in [`scripts/market/README.md`](./scripts/market/README.md)):

- **Headline upper bound:** **Up to 5.43M accounts** (`5,428,758` — `51.59%` of live `master_weight > 0` accounts) holding **~7.30B XLM** (`7,300,382,444.20` XLM, **~15%** / `15.36%` of XLM held by accounts with `master_weight > 0`) have **not been used as a transaction source since Protocol 19 (`2022-06-08 15:00 UTC`, ≥ 4.5 years)**. Roughly **~588k** (`587,981`) of them hold **`> 100 XLM`** (`7.28B XLM`), suggesting the balance is not concentrated only in dust/spam accounts.
- Another **`1,636,047` accounts** (`2.70B XLM`, `134,746` holding `> 100 XLM`) have had no outgoing transaction as a transaction source for **> 1 year** (`2022-06-08 <= sequence_time < snapshot - 1y`), of which **`470,836` accounts** (`495.01M XLM`) have had none for **> 3 years**.

| Cohort (`master_weight > 0`, live) | Accounts | Total XLM | Accounts `> 100 XLM` | % of Primary XLM |
|---|---:|---:|---:|---:|
| `active_within_1y` | `756,389` | `28,989,074,960.21` | `86,932` | `60.99%` |
| `no_outgoing_gt_1y` *(P19 ≤ `sequence_time` < 1y)* | `1,636,047` | `2,700,524,525.64` | `134,746` | `5.68%` |
| &nbsp;&nbsp;↳ `no_outgoing_gt_3y` *(cumulative subset of >1y)* | `470,836` | `495,008,672.96` | `32,194` | `1.04%` |
| `no_outgoing_since_p19` *(created `< 2022-06-08`, no tx source since P19)* | **`5,428,758`** | **`7,300,382,444.20`** | **`587,981`** | **`15.36%`** |
| `never_sent_created_after_p19` *(separate — NOT counted as dormant)* | `2,701,955` | `8,541,404,199.40` | `393,211` | `17.97%` |
| **Total (`master_weight > 0`, live deduplicated)** | **`10,523,149`** | **`47,531,386,129.45`** | **`1,202,870`** | **`100.00%`** |

### Methodology & Upper-Bound Caveats
- **This is an upper bound, not a count of "lost accounts":** `sequence_time` only shows when an account was last a **transaction source**. An account can still be active as an operation source or as a signer, and many quiet accounts are deliberate **cold storage**.
- **Excluded from the dormant count:** accounts created after Protocol 19 that never sent a transaction (shown separately in the table), and `814,146` accounts with `master_weight = 0`, including SDF's 2019 burn account (**~55.44B XLM**). Only native **XLM** is counted.
- **Check one address:** the `ⓘ` button in the web demo applies the same groups to any Mainnet `G...` address (read-only). The rules are in [`scripts/market/README.md`](./scripts/market/README.md).

---

## Who Adopts This

These are adoption paths for a future audited, production version; the current prototype is Testnet-only and its CLI deliberately refuses seeds of existing Mainnet accounts.

- **Wallets using SEP-5 mnemonics:** Any wallet implementing SEP-0005 (`BIP-39` + `SLIP-10 m/44'/148'/x'`) can embed Dormouse's local **"Generate recovery proof"** workflow so returning users recover classic accounts from their original 12/24-word SEP-5 mnemonic (or `S...` seed) on-device without sending secrets over the network.
- **Holders of raw `S...` secret keys (exchanges, custodians, cold-storage operators, legacy wallets):** Dormouse's CLI (`scripts/prove-recovery.mjs`) accepts `--seed S...` directly — no mnemonic is required because a Stellar SEP-23 `S...` secret key **is** the 32-byte Ed25519 seed whose SHA-512 preimage is proven inside the zkVM. Custodians and cold-storage operators can generate the 196-byte canonical recovery proof inside an **air-gapped signing environment** (no short expiry window needed because anti-replay uses a monotonic on-chain `nonce`), then export only the public JSON bundle for online submission.
- **Heirs holding legacy mnemonics or `S...` backups:** Beneficiaries who inherit an original mnemonic or `S...` key backup for a long-dormant account can generate a recovery bundle offline and bind a fresh ML-DSA-44 key.
- **Stellar Development Foundation (SDF) & protocol community:** Serves as a concrete, measurable Soroban reference artifact and resource profile for the community design discussion on dormant account recovery planned in SDF's [Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update).

### On-Chain Cost
- **Recorded Testnet `register_recovery` fees (Registry v2 / Groth16):** **`963,404` stroops (≈ `0.0963 XLM`)** in TX [`2b7fc90c...`](https://stellar.expert/explorer/testnet/tx/2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675) (Ledger `6293375`) and **`1,818,519` stroops (≈ `0.1819 XLM`)** in TX [`9da37439...`](https://stellar.expert/explorer/testnet/tx/9da374398b6f142bdef391df4d9d007e620d846059d7d5d8922a561ccb5b9a53) (Ledger `6378374`); both executed `37,154,252` CPU instructions and wrote `2,328` persistent bytes for the 1,312-byte ML-DSA-44 public key at the network default TTL (~120,960 ledgers; the contract's `extend_ttl(100_000, 500_000)` tops up only once remaining TTL drops below 100,000 ledgers).
- **Recorded Testnet `register_recovery` fee (S-two STARK path, no Groth16, no scalar):** **`674,361` stroops (≈ `0.0674 XLM`)** in TX [`c1da86ba...`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) (Ledger `6,521,328`, `243,168,614` CPU instructions / `60.8%`, `110,148 B` TX size / `83.4%`).
- **Mainnet note:** Actual Mainnet fees depend on live network fee configuration and state rent parameters.

---

## Security & Honesty Limitations

> **NEVER USE A REAL STELLAR MAINNET SEED OR MNEMONIC WITH THIS PROTOTYPE.**  
> This repository is an unaudited hackathon reference prototype for **Stellar Testnet only**. The local CLI refuses Mainnet passphrases and checks Stellar Mainnet Horizon to reject active Mainnet accounts.

1. **The Groth16 / BN254 proof wrapper is NOT quantum-safe:**  
   - The inner RISC Zero STARK (FRI + Poseidon2) and the bound **ML-DSA-44** signature (NIST FIPS 204 via CAP-87) are post-quantum components.
   - However, wrapping the STARK into a 260-byte **Groth16 SNARK over BN254** for on-chain Soroban verification reintroduces elliptic-curve pairing assumptions vulnerable to **Shor's algorithm**. A cryptographically relevant quantum computer (CRQC) could forge a Groth16 proof.
   - A production protocol upgrade would require a **native post-quantum ZK verifier** (e.g., native STARK/FRI or lattice-based proof verification host functions in Stellar Core / Soroban). See [Hash-Based Recovery Path: S-two STARK, No Groth16](#hash-based-recovery-path-s-two-stark-no-groth16) for our Soroban WASM experiment removing the BN254 step (with unreviewed-blinding and rough security-count caveats).
2. **Reference implementation only — Stage 2 is not live yet:**  
   - Classic Stellar accounts do not yet support native ML-DSA signers (Stage 2 is scheduled for Q1 2027).
   - Bindings recorded in `RecoveryRegistryContract` demonstrate the verification flow and allow post-recovery ML-DSA-44 authentication via `verify_bound_signature`, but **do not yet alter or authorize transactions on classic Stellar accounts natively**.
   - **Stateless post-recovery signature demo (`verify_bound_signature`):** `verify_bound_signature` is a pure post-recovery authentication demo with **no per-action replay protection** (unlike `register_recovery`, which increments an on-chain `nonce`). A production smart-account or Stage 2 authorization path must enforce an incrementing **per-action nonce / sequence number** (and domain/expiry binding) on every signed action.
3. **Never send raw Stellar seeds to an untrusted remote prover:**  
   - Because the private witness is the raw 32-byte Ed25519 seed, STARK proving MUST run locally on the owner's machine. Only the STARK-to-Groth16 wrap (whose input is a zero-knowledge STARK receipt containing no seed) could safely be offloaded.
4. **Unaudited on-chain verifier:**  
   - `NethermindEth/stellar-risc0-verifier` explicitly carries an *unaudited* notice.
5. **SEP-5 mnemonic derivation runs outside the zkVM guest:**  
   - When using `--mnemonic` in `scripts/prove-recovery.mjs`, BIP-39 PBKDF2-HMAC-SHA512 + SLIP-10 (`m/44'/148'/x'`) runs **locally in the CLI outside the RISC Zero guest** to derive the 32-byte SLIP-10 Ed25519 seed.
   - The zkVM proof proves knowledge of that 32-byte SLIP-10 Ed25519 seed (i.e., the **SHA-512 preimage** satisfying `pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])`), not the BIP-39 word list itself. Because a quantum attacker with Shor's algorithm can recover only the clamped Ed25519 scalar and cannot invert SHA-512, proving the SLIP-10 seed preimage preserves the core anti-Shor recovery property without adding 2,048 PBKDF2 rounds inside the zkVM.
6. **Mainnet safety check privacy disclosure:**  
   - Before invoking the local prover, `scripts/prove-recovery.mjs` queries Stellar's **public Mainnet Horizon** (`https://horizon.stellar.org/accounts/<G>`) by sending the derived **public `G...` address** (never the `S...` seed or mnemonic) so active/funded Mainnet accounts are hard-refused.
   - If you require strict zero-network privacy during proving (e.g. air-gapped environment) and are 100% sure the seed is a disposable Testnet key, pass `--allow-offline-check`.
7. **ML-DSA key file custody:**  
   - The saved ML-DSA-44 key file (`*.pq-key.json`) is the only way to sign for the recovered account. A lost key can be replaced in Registry v2 or in the STARK registry with a new seed proof, but apps that verify through Recovery Pin will refuse the replacement.
8. **Classic account signers, thresholds, and `master_weight` are not checked:**  
   - The registry checks Ed25519 seed ownership only. It does not read the classic account's signers, thresholds, or `master_weight`, so for multisig accounts or accounts with a disabled master key, the seed holder alone can create a binding. A protocol version must check these.
9. **The pinned guest binary cannot be reproduced byte for byte yet:**  
   - Registry v2 accepts one `IMAGE_ID`, and a fresh build of `zkvm/methods/guest` in another folder gives a different one. The prover therefore uses the committed `zkvm/artifacts/pq-recovery-guest.bin`.
   - The zkVM tests run that binary and a freshly compiled guest, and check that both journals match `pq_recovery_core`. This tests behavior; it does not prove that the binary matches the source. A production version needs a deterministic Docker build.

### Private Keys in This Repository

- **Demo bundles:** `demo/stark-demo-bundle.json`, `demo/stark-spares/`, `demo/testnet-demo-bundle.json`, and `demo/judge-bundles/` contain no seed and no private scalar. Older versions of the STARK demo files, still in Git history, contain scalars of disposable demo accounts, and some test fixtures in `stark/recovery` contain scalars of made-up test seeds.
- **Tests & your own keys:** Seeds and phrases in tests are public examples or made-up test values (see [Running Tests](#running-tests)). The CLI saves your new ML-DSA-44 key in `*.pq-key.json`, which `.gitignore` keeps out of Git.

### Recovery Pin Overlay (EIP-8425 Seed-Path Closure)

- **What it is:** Recovery Pin (`contracts/recovery-pin/`, `RecoveryPinContract`) closes the seed path after the initial recovery (EIP-8425 rule). It has four Testnet instances of the same WASM: Registry v2, the current STARK registry, the earlier v0002 registry, and the v0001 registry ([earlier links](./docs/stark-path.md#earlier-v0002-deployment-before-the-cpu-optimization)).
- **Why & how it works:** Each registry overwrites an account's binding whenever a valid proof for the next nonce arrives, so the Ed25519 seed stays a permanent master key. On Groth16, an attacker could re-bind with a leaked seed or a forged BN254 proof after Q-Day; on the STARK path, the pin covers a leaked seed or a flaw in the unreviewed verifier. Permissionless `pin(ed25519_pubkey)` accepts **only** the initial `nonce == 0` binding (one-way: no unpin, admin, upgrade, or rotation). `status` returns `Pinned`, `Rebound`, or `Missing`, and `verify_pinned_signature` verifies CAP-87 ML-DSA-44 signatures only while `Pinned`.
- **Testnet deployments & live pins:** Registry v2: [`CCXK2NKJ…WFZD`](https://stellar.expert/explorer/testnet/contract/CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD), `pin(GDAYWOPT...)` TX [`02dd0d95…c73d`](https://stellar.expert/explorer/testnet/tx/02dd0d955b0f126772647844b5db1596e2ce7b5d1501f56299abefc1ddaec73d). Current STARK registry: [`CBZNGOSB…BDDK`](https://stellar.expert/explorer/testnet/contract/CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK), `pin(GBZXMDZ6...)` TX [`f55f3054…5c22`](https://stellar.expert/explorer/testnet/tx/f55f30542ad21c8f9af4203711f036db4ff4f2136307b53b40b3c1461f505c22), and live re-bind demo TX [`846d9d49…5d5f`](https://stellar.expert/explorer/testnet/tx/846d9d497bbcbc18f0fd5669622815060448d19c39df4cb30eab56b3ee3e5d5f) ([details](./docs/stark-path.md)).
- **Honest limits:**
  - All four registries still allow re-binding; protection applies only to apps that verify through the pin.
  - It cannot stop an attacker who binds before the owner (leaked seed on any path, forged BN254 on Groth16, or unreviewed verifier flaw on STARK).
  - Live pins show `Pinned` on all paths; `Rebound` is shown live on the STARK paths with disposable accounts where we played both sides.
  - After a re-bind, the pin blocks both the new key and the original key (`Rebound`), preventing takeover, not lockout.
  - `pin` is permissionless, so an owner who loses their ML-DSA key cannot rotate it in pin-checked apps.
  - `GDAYWOPT...` was bound before key saving, so only its sample signature can be verified.
  - All four instances are independent, so an app must pick which registry it trusts.

### Example App: Voting After the Old Key Is Retired

`contracts/example-vote/` is a small voting contract on Testnet. We wrote it to show how an app can use a Dormouse recovery. No outside app uses it yet. The demo uses disposable Testnet accounts to simulate old accounts.

**How it works:** The app stores a list of members and a cutoff ledger. Up to the cutoff, a member can vote with the old `G...` key. After it, the app refuses that key. An ML-DSA-44 key from a recovery works if Recovery Pin recorded it at or before the cutoff. Each vote signed with the new key is tied to one network, contract, member, proposal, choice, and nonce, so it cannot be changed, reused elsewhere, or sent twice.

**Try it:** open the [live demo](https://dormouse-pq.vercel.app) and choose **Try the example app**. It reads the contract and simulates three refused votes.

| When | Action | Result | Evidence |
|---|---|---|---|
| Before the cutoff | Member A votes with the old key | Accepted, `789,665` CPU insns | [TX](https://stellar.expert/explorer/testnet/tx/3b730b472e3bc75a4ce5befe0eac774180b122079ce1e162da95d7de4520f91e) |
| After the cutoff | Member A votes with the old key | Rejected, `OldKeyDisabled (#2)` | Simulation |
| After the cutoff | Member A votes with the recovered key | Accepted, `3,126,286` CPU insns | [TX](https://stellar.expert/explorer/testnet/tx/9e7d76e672a4daa38359e0c15223b7c34f2063551a5b145269fb32116e562891) |
| After the cutoff | The same signed vote is sent again | Rejected, `NonceMismatch (#6)` | Simulation |
| After the cutoff | The signature has one changed byte | Rejected by the CAP-87 host check | Simulation |
| After the cutoff | Member B recovers and pins too late, then votes | Rejected, `PinnedTooLate (#4)` | [Pin TX](https://stellar.expert/explorer/testnet/tx/8b31c3ff2b7dda586c9c8f1de26779046fe373680bfb9e38a16ed6846f5ddd59), vote simulated |

**Why it reads the pin directly:** The app calls `get_pin` and compares the ledger itself. It does not use `status` or `verify_pinned_signature`, because a later re-bind would lock the real owner out there (limit 4 above).

**Why not register a new key in the app directly?** For a single app, that is simpler. Dormouse helps when one recovery should work in many apps, including apps the owner never contacted before the cutoff.

**Limits:**
- The app must choose a cutoff before quantum attacks are practical, and nobody knows that date.
- If a seed leaks before the cutoff, a thief can still bind first.
- An owner without a pin at the cutoff loses the vote, and a lost ML-DSA key cannot be replaced.
- The contract is unaudited and runs on Testnet only.

---

<a id="stage-3-path-prototype-s-two-stark-no-groth16"></a>
## Hash-Based Recovery Path: S-two STARK, No Groth16

Alongside Registry v2, `stark/hidden/` implements a hash-based recovery path on Stellar Testnet with **no BN254 Groth16 pairing** and **no scalar on-chain** (full design, parameters, earlier v0001 version, and transaction logs in [`docs/stark-path.md`](./docs/stark-path.md)):

- **What it proves:** `encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey` inside a 1,024-row, 592-column S-two Circle STARK AIR (`2,135` constraints, `0` Merkle preprocessed columns); `register_recovery` takes no `scalar` argument.
- **Shared with Registry v2:** The exact 196-byte canonical journal (`crates/pq-recovery-core`) and native CAP-87 ML-DSA-44 ownership check (`ml_dsa_44_verify` under `b"stellar-pq-recovery-v1"`).
- **Three Soroban WASM contracts:** `StarkHiddenTableContract` ([`CBQ3Z4PP…D263`](https://stellar.expert/explorer/testnet/contract/CBQ3Z4PPYK2HLQREVSWGHPNRI6GMURMXVY23EUT2NUWUMXSNW5ISD263), `101,428 B`), `StarkHiddenVerifierContract` ([`CBDFFO64…WD2O`](https://stellar.expert/explorer/testnet/contract/CBDFFO64NIK77M6Z43LCX32ZE42FCQAIBZZ5465IR7HA555AKJRSWD2O), `122,499 B`, Keccak-256 Merkle & channel), and `StarkHiddenRecoveryContract` ([`CBQTJG5C…6SHU`](https://stellar.expert/explorer/testnet/contract/CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU), `17,381 B`).
- **Live on Testnet:** `register_recovery` TX [`c1da86ba…0c16e`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e): `243,168,614` CPU (`60.8%` of 400M), `110,148 B` TX (`83.4%` of `132,096 B`), `674,361` stroops (`0.0674 XLM`), `105,397 B` proof, `6.837 s` proving.
- **CPU optimization:** the current contracts do the same checks with less arithmetic. The local real-WASM benchmark went from `274,546,101` to `231,349,479` CPU (`-15.7%`), with the same proof format and parameters ([details](./docs/stark-path.md#cpu-optimization-of-the-v0002-contracts)).
- **Rough security count (`s2-stark-hidden-b8_q21_p20_f3_l4-v2`):** `99.33` bits for queries (`21`) and grinding (`20` bits), and `96.77` bits for the weakest part (column/DEEP batching) — our own rough count over QM31, not a formal proof and not reviewed.
- **Limitations:**
  - Hiding is tested empirically (`stark/hidden/prover/src/blinding_tests.rs`, B.1–B.5), with **no formal zero-knowledge proof** and **no independent review**.
  - The rank checks cover the 592 trace columns and not the 8 composition columns.
  - S-two is pinned at `d5a6afa9` with [local changes](./docs/stark-path.md#34-vendored-s-two-pin--modified-files).
  - Disposable Testnet accounts only; Recovery Pin instance [`CBZNGOSB…BDDK`](https://stellar.expert/explorer/testnet/contract/CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK) covers bindings.
  - Recovering a real classic account still needs a protocol change.

### The Private Scalar Is No Longer Exposed

Our earlier STARK version (`v0001`, kept in `stark/` for reference) proved only SHA-512 clamping and passed the Ed25519 scalar into `register_recovery` on-chain. Moving the full Ed25519 base-point multiplication into the S-two circuit removes the `scalar` argument completely.

| Path (`GBZXMDZ6…3VNP`) | Transaction | Scalar in arguments | TX size | CPU | Fee |
|---|---|---|---:|---:|---:|
| Earlier (`v0001`) | [`cf8f9792…451e`](https://stellar.expert/explorer/testnet/tx/cf8f979232cee2c174760ec299e65ead69b5db7558db8f44ac2a3f20717f451e) | **YES** (`scalar * B == key`) | `87,884 B` | `130,221,226` | `591,949` stroops |
| Current (`v0002`) | [`c1da86ba…0c16e`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) | **NO** (`0` hits in 18 encodings; control `18/18`) | `110,148 B` | `243,168,614` | `674,361` stroops |

Reproduce live with `cd scripts && npm ci && npm run compare`. That search is empirical evidence and not a zero-knowledge proof (see the blinding tests). The scalar of the disposable comparison account (`GBZXMDZ6…3VNP`) is public because we published it through the earlier contract on purpose. The new contracts in `stark/hidden/` also do not call Soroban's `ed25519_verify`; in an [early sketch](https://github.com/orgs/stellar/discussions/2089#discussioncomment-20525354) (not a protocol decision), an SDF maintainer describes that a disabled signature scheme would also fail in the verify host functions, which our earlier version depends on.

---

## Cryptographic Core & Public Input Binding

Inside the RISC Zero `v3.2.0` guest (`zkvm/methods/guest/src/main.rs`), the prover proves:

```text
ed25519_pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])
```

- **Why this stops a scalar-recovering quantum adversary:** Shor's algorithm can recover the Ed25519 private scalar from an on-chain public key, but that scalar is only the clamped low half of `SHA-512(seed)`. Finding a seed that hashes to it is a preimage search over about 251 bits, or roughly `2^126` evaluations with Grover's quadratic speedup. Accounts derived from a 12-word phrase start from only 128 bits of entropy, so their margin is smaller.
- **196-byte canonical journal (`crates/pq-recovery-core`)** committed by the guest and reconstructed authoritatively on-chain:
  - `version: u32` (4 B) = `1`
  - `ed25519_pubkey: [u8; 32]` (32 B)
  - `stellar_g_address: [u8; 56]` (56 B StrKey derived from `ed25519_pubkey`)
  - `ml_dsa_pubkey_hash: [u8; 32]` (32 B = `SHA-256(ml_dsa_pubkey)`) — prevents front-running key substitution
  - `network_id: [u8; 32]` (32 B = `SHA-256(network_passphrase)`) — prevents cross-network replay
  - `registry_id: [u8; 32]` (32 B = `SHA-256(current_contract_C_address)`) — prevents cross-registry replay
  - `nonce: u64` (8 B big-endian, per-account counter starting at `0`) — prevents same-contract replay
- **Proof-of-Possession (CAP-87):** The applicant must also sign the exact 196-byte canonical journal with their new ML-DSA-44 private key under FIPS 204 context `b"stellar-pq-recovery-v1"`, verified natively on-chain via `env.crypto().ml_dsa_44_verify`.
- **Why a nonce and no expiry date:** Each registration raises the account's on-chain nonce, so a used bundle cannot be replayed. There is no deadline because proving takes minutes and may happen offline. The trade-off is that an unsubmitted bundle stays valid until the nonce advances. Someone who finds it can only submit it for the owner's own ML-DSA key ([details](./docs/checkpoint-3a-hardening.md#2-design-decision-recommendation-nonce-vs-expiring-challenge)).

---

## System Requirements & Measured Proving Benchmarks

| Requirement / Metric | Measured Value |
|---|---|
| **OS for proving** | Linux x86_64 or Windows + **WSL2 Ubuntu** (`rzup` ships prebuilt RISC Zero toolchains only for Linux x86_64 and macOS arm64; Groth16 wrap requires x86_64 Docker) |
| **Benchmark machine** | AMD Ryzen 5 6600H, 12 threads, no discrete GPU (CPU proving), WSL2 12 GB |
| **Container runtime** | Docker Engine (`docker.io` in WSL2 avoids ~2–3 GB Docker Desktop overhead) running `risczero/risc0-groth16-prover:v2026-12-01.1` |
| **RAM** | **16 GB host RAM** (WSL2 `.wslconfig`: `memory=12GB`, `swap=16GB`); measured peak: **`9.18 GiB`** host RSS, **`9.80 GiB`** WSL2 system-wide peak incl. Docker (**`0 MB`** swap used) |
| **STARK proving (12-thread CPU)** | **`251.9 s` – `326.7 s`** (`1,091,291` user cycles, `1,310,720` total cycles, 2 segments, `222,668 B` seal) |
| **Groth16 wrap (x86_64 Docker)** | **`86.9 s` – `93.9 s`** (`260 B` seal = 4B selector `2f34b762` + 256B BN254 proof) |
| **Total local proving time** | **`338.8 s` – `420.6 s`** (~5.6–7.0 min) |
| **On-chain `register_recovery` cost (v2)** | **`37,154,252` CPU insns** (~9.3% of the 400M per-transaction Testnet limit, checked 2026-12-22), `2,328 B` persistent write, `963,404` stroops (incl. persistent write + rent at the network default TTL ~120,960 ledgers; contract `extend_ttl(100_000, 500_000)` tops up only once TTL falls below 100,000 ledgers) |
| **On-chain `verify_bound_signature` cost (v2)** | **`2,344,885` CPU insns** (~0.6% of the 400M limit), `8,107` stroops (`0.00081 XLM`) |

---

## Live Stellar Testnet Deployments & On-Chain Evidence (Protocol 30)

All transactions below are live on **Stellar Testnet** (`Test SDF Network ; September 2015`, Protocol 30 / `stellar-core 30.0.0`):

| Item | Contract ID / TX Hash | Result / Cost |
|---|---|---|
| **Nethermind `RiscZeroGroth16Verifier` (`v3.2.0`, selector `2f34b762`)** | Contract: `CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM` <br> Deploy TX: `fffc76613ffdaedd39271a232b8bb040d04ba46834267ef571a7071df410e3de` (Ledger `6292442`) | Deployed (`843,489` CPU insns, `55,284` stroops; upgraded from yanked `v3.0.x` to patched `v3.2.0`) |
| **`RecoveryRegistryContract` v2 (active, with pre-checks `#7..#13`)** | Contract: `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V` <br> Deploy TX: `851e753175b1ed205d77c4a54d12d77452b835215aacd476c72690e9beaf8389` (Ledger `6293049`) | `15,217 B` WASM (`959,686` CPU insns, `213,997` stroops), pinned `IMAGE_ID = 2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8` |
| **Live v2 `register_recovery` (`GDAYWOPT...K3ZOIXAW`)** | TX: `2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675` (Ledger `6293375`) | `SUCCESS` — `37,154,252` CPU insns, `963,404` stroops (`nonce 0 -> 1`) |
| **Live v2 `verify_bound_signature` (post-recovery ML-DSA-44 auth)** | TX: `94860b8515042d8bf8b1330de6e2457859c840d3c751e912be5e4bbf1f80a52b` (Ledger `6293377`) | `SUCCESS` (`true`) — `2,344,885` CPU insns, `8,107` stroops |
| **Live v2 E2E recovery + saved-key sign (`GCL44XS7...OJ35G63`, disposable Testnet account)** | TX: [`9da374398b6f142bdef391df4d9d007e620d846059d7d5d8922a561ccb5b9a53`](https://stellar.expert/explorer/testnet/tx/9da374398b6f142bdef391df4d9d007e620d846059d7d5d8922a561ccb5b9a53) (Ledger `6378374`) | `SUCCESS` — `37,154,252` CPU insns, `1,818,519` stroops (`nonce 0 -> 1`). Key saved before proving, then a new message signed via `scripts/sign-action.mjs` and checked via **simulated** `verify_bound_signature` (not a submitted tx): valid = `true` (`2,344,885` insns), 1-byte tampered = rejected (`Error(Crypto, InvalidInput)`) |
| **`RecoveryPinContract` (EIP-8425 seed-path overlay)** | Contract: [`CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD`](https://stellar.expert/explorer/testnet/contract/CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD) <br> Deploy TX: [`9a4ee278e90a7f53c9e66aeed3bc94c1a7464676e45e97329b82c5dd154122f0`](https://stellar.expert/explorer/testnet/tx/9a4ee278e90a7f53c9e66aeed3bc94c1a7464676e45e97329b82c5dd154122f0) (Ledger `6369370`) | `8,278 B` optimized WASM (`853,118` CPU insns, `155,909` stroops), pointed at Registry v2 `CCN7...2O4V` |
| **Live `pin` (`GDAYWOPT...K3ZOIXAW`, `nonce = 0`)** | TX: [`02dd0d955b0f126772647844b5db1596e2ce7b5d1501f56299abefc1ddaec73d`](https://stellar.expert/explorer/testnet/tx/02dd0d955b0f126772647844b5db1596e2ce7b5d1501f56299abefc1ddaec73d) (Ledger `6369378`) | `SUCCESS` (`Pinned`) — `1,192,062` CPU insns, `232,563` stroops (≈ `0.0233 XLM`); simulated `verify_pinned_signature` valid = `true` (`2,985,331` insns), tampered = rejected |
| **`StarkHiddenTableContract` (S-two public table)** | Contract: [`CBQ3Z4PPYK2HLQREVSWGHPNRI6GMURMXVY23EUT2NUWUMXSNW5ISD263`](https://stellar.expert/explorer/testnet/contract/CBQ3Z4PPYK2HLQREVSWGHPNRI6GMURMXVY23EUT2NUWUMXSNW5ISD263) <br> Upload TX: [`31a80a5e…60f5`](https://stellar.expert/explorer/testnet/tx/31a80a5e89b3e737264fa962630008e2e0b5a925651327e6a46fe994ffad60f5) · Deploy TX: [`f64d75d5…5710`](https://stellar.expert/explorer/testnet/tx/f64d75d55a61ad5ff64aad3ec72c3834647336e62f8eb07f04289bc1364d5710) | `101,428 B` WASM (`0` FP, SHA-256 `c2267f2e…544c`), evaluates 852 sparse public columns at OODS |
| **`StarkHiddenVerifierContract` (S-two `b8_q21_p20_f3_l4`)** | Contract: [`CBDFFO64NIK77M6Z43LCX32ZE42FCQAIBZZ5465IR7HA555AKJRSWD2O`](https://stellar.expert/explorer/testnet/contract/CBDFFO64NIK77M6Z43LCX32ZE42FCQAIBZZ5465IR7HA555AKJRSWD2O) <br> Upload TX: [`fd50e557…5b5`](https://stellar.expert/explorer/testnet/tx/fd50e5574f9b6708b812f7ad7455fc3eaae3bf6abf0620c9e8c90fdc8efdb5b5) · Deploy TX: [`7ccbb773…c9ad`](https://stellar.expert/explorer/testnet/tx/7ccbb7731314abb375dd445475f240bb45de270b44131f619f3691dd26fac9ad) | `122,499 B` WASM (`0` FP, SHA-256 `aaf86482…db26`), wired to table `CBQ3…D263` |
| **`StarkHiddenRecoveryContract` (STARK registry, no scalar)** | Contract: [`CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU`](https://stellar.expert/explorer/testnet/contract/CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU) <br> Deploy TX: [`4bcee0fe…50b8`](https://stellar.expert/explorer/testnet/tx/4bcee0feba90d0600253aa95d7565d5eca6178d02893c15aaf1d908ccd7f50b8) (existing WASM `abaaa985…f2b9`) | `17,381 B` WASM, wired to `CBDF…WD2O` & Testnet `network_id` |
| **Live STARK `register_recovery` (`GBZXMDZ6…3VNP`, disposable)** | TX: [`c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) (Ledger `6521328`) | `SUCCESS` — `243,168,614` CPU (`60.8%`), `110,148 B` TX (`83.4%`), `674,361` stroops (`0.0674 XLM`), `105,397 B` proof (`nonce 0 -> 1`); simulated `verify_bound_signature` valid = `true` (`2,342,519` insns), tampered = rejected; 5/5 live attack sims blocked |
| **`RecoveryPinContract` for STARK registry** | Contract: [`CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK`](https://stellar.expert/explorer/testnet/contract/CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK) <br> Deploy TX: [`2538475b…dd55`](https://stellar.expert/explorer/testnet/tx/2538475bff90c0bd90fa037175af0a5fd03e4c2ef59553012009d1ced268dd55) (Ledger `6521232`) | Same `8,278 B` WASM (`853,118` CPU, `37,365` stroops), pointed at `CBQT…6SHU` |
| **Live STARK `pin` (`GBZXMDZ6…3VNP`, `nonce = 0`)** | TX: [`f55f3054…5c22`](https://stellar.expert/explorer/testnet/tx/f55f30542ad21c8f9af4203711f036db4ff4f2136307b53b40b3c1461f505c22) (Ledger `6521329`) | `SUCCESS` (`Pinned`) — `1,189,499` CPU, `54,623` stroops; simulated `verify_pinned_signature` valid = `true` (`2,982,965` insns), tampered = rejected |
| **Live STARK re-bind demo (`GBVLTRE3…DPQY`, disposable)** | Owner bind: [`02fb5f62…aba9`](https://stellar.expert/explorer/testnet/tx/02fb5f6220f2894081832a730aa98749c63d9d9e8109ad1e5f1f26016228aba9) · `pin`: [`5271bf6f…6ca8`](https://stellar.expert/explorer/testnet/tx/5271bf6f8ae96aaef328539e6a5b5aa4d138005192f3467cf28df95b3b156ca8) · second bind: [`846d9d49…5d5f`](https://stellar.expert/explorer/testnet/tx/846d9d497bbcbc18f0fd5669622815060448d19c39df4cb30eab56b3ee3e5d5f) | Registry accepts key 2 (`nonce 1 -> 2`); pin status `Rebound`, `verify_pinned_signature` returns `#6` for both keys (simulated; earlier rows in [`docs/stark-path.md`](./docs/stark-path.md#earlier-v0002-deployment-before-the-cpu-optimization)) |
| **`ExampleVoteContract` ([example app](#example-app-voting-after-the-old-key-is-retired))** | Contract: [`CDVMUHGK22DISXDYEIFWMLZGW4CPTXNYN2ZBPNY3P6MW7N7GWETDTID3`](https://stellar.expert/explorer/testnet/contract/CDVMUHGK22DISXDYEIFWMLZGW4CPTXNYN2ZBPNY3P6MW7N7GWETDTID3) <br> Deploy TX: [`f119c7413ff662e7d2f748f7d5698f3c8c2cf55d993bb1ac12626e0cb2a40c05`](https://stellar.expert/explorer/testnet/tx/f119c7413ff662e7d2f748f7d5698f3c8c2cf55d993bb1ac12626e0cb2a40c05) (Ledger `6439452`) | `9,108 B` WASM, SHA-256 `b78d32a831f1197b99ae8a19f66977650145f72858fbb35716b60599587ac8a9`; cutoff ledger `6439690`; reads the Registry v2 pin instance `CCXK2NKJ…WFZD` |
| **Live v2 Attack Checks (on `CCN7EQRN...2O4V`)** | Front-run ML-DSA pubkey swap (`#10 ML_DSA_KEY_MISMATCH`), corrupt ML-DSA sig (`CAP-87 Error(Crypto, InvalidInput)`), tampered Groth16 seal (`#2 INVALID_ZK_PROOF`), and post-bind replay of `GDAYWOPT...` (`#13 NONCE_MISMATCH`) | All 4 rejected on live Stellar Testnet (`scripts/testnet-e2e-verify.mjs`) |
| **`RecoveryRegistryContract` v1 (Checkpoint 2 archive)** | Contract: `CAJ4YYD3A32FY5MK5YLS2ZIATWOV2RIKI6H3VUJZOZMABFXY4UBGOS4S` <br> `register_recovery`: `0002a12b6378fc27800e77f72abd529f0e4fa723a03997c5f685a39874cec494` <br> `verify_bound_signature`: `c657a2e183723c1d3622098b286e74bd8f631a519eea47732af80c7190e93d0f` | `SUCCESS` (`37,107,074` insns / `2,344,137` insns) |
| **Live direct Groth16 seed proof verify (`GAA6NLZC...RE32CTV`)** | TX: `c3898067e2e39a2d00fa1ea15579de536e82824831d1fbcbcf16c88b4e8281c1` (Ledger `6292647`) | `SUCCESS` — `34,302,959` CPU insns, `12,470` stroops |
| **Live CAP-87 ML-DSA-44 spike (`CBMOJOFY...R3H4YVVJ`)** | TX: `9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614` (Ledger `6291979`) | `SUCCESS` (`true`) — `2,057,268` CPU insns, `10,523` stroops |

**Testnet TTL keep-alive:** New persistent entries on Testnet live for about 7 days by default. All 56 entries used here were extended past 31 January 2027. `cd scripts && npm run ttl:check` prints the remaining time from RPC, and `npm run extend-ttl -- --source <identity>` extends them.

Stellar Testnet is reset periodically. If a reset happens during judging, explorer links and live simulations stop working until the contracts are redeployed at the same addresses.

**Key-less claim verification:** Anyone can verify the contracts, WASM hashes, Registry v2 config, recorded transactions, nonces, and TTLs without any wallet or key by running `cd scripts && npm ci && npm run verify`.

---

## How to Run

Path 1 runs the web demo with ready-made bundles. Path 2 makes your own proof.

### Path 1 — Instant Web Demo (No Docker / No 7-Minute Proving Needed)

Open the hosted demo directly at **https://dormouse-pq.vercel.app**, or run the interactive **Dormouse** web demo locally (Theme B: Dark Cryptographic Vault), pre-loaded with the disposable Testnet demo bundle (`demo/testnet-demo-bundle.json`, `G = GD5BDZGASBEOJ2HOZBGGJ2U3GELJ5ORBA427WURFVVN4FNCUCCBVW4YB`, `nonce = 0` unspent on `CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V`). It needs Node.js `>= 22.18.0`. From the repository root:

```bash
cd web
npm install
npm run dev
```

Then open the address it prints (`http://localhost:5173` by default).

You can simulate the official bundle (it stays **simulate-only**, so its nonce stays `0`), submit an **Available** Judge bundle or your own CLI bundle, run the attack checks, test `verify_bound_signature`, and download a proof record (`.json`) after each successful run. Submitting uses a temporary Friendbot account to pay the fee, so no wallet is needed.

Or verify the demo bundle from the CLI without consuming its nonce (judges do **not** need a CLI identity if using the web demo at https://dormouse-pq.vercel.app above; for CLI verification, create a funded Testnet identity via Stellar CLI first):

```bash
# 1. Create and fund a disposable Stellar Testnet identity (replace `demo-judge` with any alias)
stellar keys generate demo-judge --network testnet --fund

# 2. Install script dependencies and run live simulation + attack checks (nonce=0 stays unspent)
npm --prefix scripts install
node scripts/testnet-e2e-verify.mjs demo/testnet-demo-bundle.json demo-judge --simulate-only
```

### Path 2 — Generate Your Own Recovery Proof Locally (One-Command CLI)

This path uses Groth16. The experimental STARK path needs no Docker and, after the build, proves in about 6–10 s on our laptop. Its commands are in the S-two STARK line of [For Judges](#for-judges-verify-in-60-seconds).

Requires Linux x86_64 or Windows + WSL2 Ubuntu with `rzup` (`v3.2.0`), Docker Engine, and built `pq-recovery-host` (`cargo build --release --locked --manifest-path zkvm/Cargo.toml`). Install the script dependencies once with `npm --prefix scripts ci`.

For **bash (Linux/WSL2)**, read the secret silently into a subshell so it never enters shell history (run one block at a time):

From a disposable Testnet Ed25519 secret seed (`S...`):

```bash
( read -rsp 'Testnet seed (S...): ' SECRET && echo && printf '%s\n' "$SECRET" | node scripts/prove-recovery.mjs --seed - --out my-recovery-bundle.json )
```

From a disposable Testnet SEP-5 mnemonic (`m/44'/148'/0'`):

```bash
( read -rsp 'Testnet mnemonic: ' SECRET && echo && printf '%s\n' "$SECRET" | node scripts/prove-recovery.mjs --mnemonic - --account-index 0 --out my-recovery-bundle.json )
```

Disposable random Testnet demo, custom `--pq-key-out` / `--prover-bin`, and post-recovery signing (no proving):

```bash
# Generate a fresh disposable random Testnet demo bundle (writes my-recovery-bundle.pq-key.json alongside)
node scripts/prove-recovery.mjs --random-demo --out my-recovery-bundle.json

# Custom key file path (missing parent directories are created automatically) or custom prover binary path
node scripts/prove-recovery.mjs --random-demo --out my-second-bundle.json --pq-key-out keys/my-second.pq-key.json --prover-bin /path/to/pq-recovery-host

# After registering the bundle on-chain, sign new post-recovery messages with the saved key (no proving)
node scripts/sign-action.mjs --key my-recovery-bundle.pq-key.json --message "authorize-action-1" --out signed-action.json
```

- **Pinned guest binary and pre-proving checks:** The prover embeds `zkvm/artifacts/pq-recovery-guest.bin` (SHA-256 `8592b2b07c0a2702581d79f4f6bdf585cb982c2752d0d1dcea4bb6567904749f`, `IMAGE_ID` `2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8`) and refuses to run if the ID differs. Before proving, the CLI also checks the registry's `IMAGE_ID`, its network, and the account nonce on Testnet, so a mismatch fails in seconds instead of after ~6 minutes. `--allow-offline-check` skips the Testnet lookup only if the RPC is unreachable.
- **Secret ML-DSA-44 key file (`--pq-key-out`):** Before STARK proving starts, `prove-recovery.mjs` writes the newly generated ML-DSA-44 key seed (`format: "dormouse-ml-dsa-44-key-v1"`) to `--pq-key-out` (default: `--out` with `.json` replaced by `.pq-key.json`) using exclusive create-new semantics (never overwrites an existing key) and Unix mode `0600`. On Windows drives mounted under `/mnt/c` in WSL2, `0600` permissions may not apply — move or store key files on an appropriately restricted filesystem. `*.pq-key.json` is listed in `.gitignore`, and the CLI warns if `--pq-key-out` uses a different suffix. Keep this file private and backed up: without it the recovered account cannot sign.
- **Stdin vs. CLI arguments:** Passing `--seed S...` or `--mnemonic "..."` directly as arguments still works for scripting, but emits a warning because command-line arguments can be recorded in shell history; prefer `--seed -` or `--mnemonic -`.
- **Post-recovery signing (`scripts/sign-action.mjs`):** Invokes `pq-recovery-host` in sign mode (no ZK proving), verifies `SHA-256(ml_dsa_pubkey)` against `ml_dsa_pubkey_hash_hex`, signs `--message` (text) or `--message-hex` (raw bytes) under `--context` (default `stellar-pq-action-v1`), self-verifies locally, and outputs public JSON only (`stellar_g_address`, `ed25519_pubkey_hex`, `message_hex`, `context_hex`, `signature_hex`).
- **Prover path & Mainnet guard:** By default, `scripts/prove-recovery.mjs` looks for `<repo>/zkvm/target/release/pq-recovery-host` (converted to a WSL path automatically on Windows) and exits with build instructions if not found; pass `--prover-bin <path>` to override it. The CLI automatically refuses Mainnet passphrases and queries `https://horizon.stellar.org/accounts/<G>` (sending only the public `G...` address, never the seed/mnemonic) to block funded Mainnet accounts before invoking the prover. Pass `--allow-offline-check` only in a strictly offline environment with a known disposable Testnet seed.

---

## Repository Structure

- `crates/pq-recovery-core/` — `no_std` Ed25519 seed-to-G derivation, Stellar StrKey codec, canonical 196-byte journal, and `ML_DSA_44_CONTEXT` shared across guest, host, and Soroban contract.
- `contracts/recovery-registry/` — Protocol 30 Soroban `RecoveryRegistryContract` (pre-checks `#7..#13`, CAP-87 `ml_dsa_44_verify`, Nethermind RISC Zero `v3.2.0` Groth16 verifier call, persistent binding, anti-replay nonce, `verify_bound_signature`, and 12 unit/attack tests).
- `contracts/recovery-pin/` — Companion Protocol 30 Soroban `RecoveryPinContract` overlay closing the seed recovery path after the initial (`nonce == 0`) binding (EIP-8425 rule; 10 unit tests; four Testnet instances: Registry v2, current STARK, earlier v0002 STARK, earlier v0001 STARK).
- `contracts/example-vote/` — Example voting app that accepts a recovered ML-DSA-44 key, before or after its cutoff ledger, if the key was pinned by the cutoff (15 unit tests).
- `contracts/ml-dsa-spike/` — Minimal Checkpoint 1d CAP-87 ML-DSA-44 contract (4 unit tests).
- `zkvm/` — RISC Zero `v3.2.0` guest (`methods/guest`) and prover bundle host (`host`).
- `stark/` — S-two Circle STARK paths: scalar-hiding path in `hidden/` (`air/`, `table/`, `verifier/`, `recovery/` + 20 contract tests, `prover/` + 11 circuit/blinding tests), earlier scalar-revealing path (`verifier/`, `recovery/`, `prover/`), and vendored S-two `d5a6afa9` (`vendor/`).
- `docs/stark-path.md` — Design, parameters, before/after comparison, earlier v0001 version, and full Testnet transaction logs for the S-two STARK paths.
- `client/src/errors.ts` — TypeScript error mapper translating all Soroban contract errors (`#1..#13`), verifier errors (`#0`), and CAP-87 host crypto traps into human-readable messages (11 unit tests).
- `scripts/` — Prover CLI (`prove-recovery.mjs`, Groth16 and scalar-hiding `--stark`), signer CLI (`sign-action.mjs`), scalar-exposure checker (`compare-scalar-exposure.mjs` + 8 offline tests), owner-against-thief STARK demo (`demo-stark.mjs` + 12 offline tests), claim verifier (`verify-claims.mjs`, 149 live checks), TTL keep-alive (`extend-ttl.mjs`, 56 entries), E2E verifier, and SDK parity check.
- `web/` — Interactive Vite + React + TypeScript web demo (Theme B: Dark Cryptographic Vault) talking directly to live Stellar Testnet Soroban RPC, with self-hosted fonts, strict CSP/COOP/CORP/COEP headers, `security.txt`, Judge bundles picker, JSON proof record downloads, and Section `04b` scalar-hiding STARK simulation & 8 live attack checks.
- `check.sh` — One-command runner for all offline verification test groups (1–5 by default, plus optional `--with-zkvm` and `--with-stark` covering both `stark/` and `stark/hidden/`).
- `demo/` — Disposable Testnet official demo bundle (`testnet-demo-bundle.json`, `nonce = 0`), 5 single-use Judge bundles (`judge-bundles/`), unspent scalar-hiding STARK demo bundle (`stark-demo-bundle.json`, `nonce = 0`), and 3 STARK spares (`stark-spares/`) — zero seeds and zero scalars (see [Private Keys in This Repository](#private-keys-in-this-repository)).

---

## Running Tests

Run all non-zkVM verification checks (groups 1–5 below) in one command (about 1 minute on a warm Cargo cache):

```bash
./check.sh               # groups 1–5 (no Stellar identity, no on-chain transactions)
./check.sh --with-stark  # adds STARK contract tests (stable) & prover B.1–B.5 tests (nightly-2026-01-15)
./check.sh --with-zkvm   # adds group 6 (Linux x86_64 or WSL2 Ubuntu with rzup)
```

> *Windows note:* On native Windows, run `./check.sh` in **WSL2** or **Git Bash**.
>
> *Prerequisites:* **Node.js `>= 22.18.0`** (LTS) or **`>= 23.6.0`**, where native [TypeScript type stripping](https://nodejs.org/api/typescript.html) is enabled by default for running `client/src/errors.test.ts` and `scripts/testnet-e2e-verify.mjs` directly (on Node.js `22.6.0–22.17.x`, pass `--experimental-strip-types`).
>
> *Note on test keys:* No real key is used in tests. Every Stellar `S...` seed there is public: **SEP-0005 test vector 1**, or the example key from the [Stellar docs](https://developers.stellar.org/docs/tokens/how-to-issue-an-asset) in `web/tests/dormancyChecker.test.mjs`. Recovery phrases are the SEP-0005 test phrase or a made-up variant of it.

Manual reference commands:

```bash
# 1. Rust workspace (pq-recovery-core + ml-dsa-spike + recovery-registry + recovery-pin + example-vote)
cargo test

# 2. TypeScript client error mapper
node --test client/src/errors.test.ts

# 3. Install CLI script dependencies, then run their 36 tests (seed input and Mainnet guard, scalar exposure, STARK demo)
npm --prefix scripts ci
npm --prefix scripts test

# 4. Web typecheck, unit tests, and production build
cd web && npm ci && npm run typecheck && npm test && npm run build && cd ..

# 5. Random @stellar/stellar-sdk keypair parity check
node scripts/verify-stellar-sdk-parity.mjs

# 6. RISC Zero zkVM host/guest ELF execution tests (Linux x86_64 or WSL2 Ubuntu with rzup; no Docker needed)
cargo test --manifest-path zkvm/Cargo.toml

# 7. S-two STARK contract tests (stable Rust) and prover/blinding tests (pinned nightly-2026-01-15)
cargo test --manifest-path stark/Cargo.toml && cargo test --manifest-path stark/hidden/Cargo.toml
(cd stark/prover && cargo test --release) && (cd stark/hidden/prover && cargo test --release)
```

> *Why `zkvm` is excluded from the root Cargo workspace:* `risc0-build` compiles the RISC-V guest ELF via `rzup` (Linux x86_64 / macOS arm64 only), so the root `Cargo.toml` excludes `zkvm` to keep `cargo test` portable on native Windows. On Linux/WSL2, `cargo test --manifest-path zkvm/Cargo.toml` executes both the pinned guest binary and a freshly compiled guest inside `risc0_zkvm::default_executor()` and verifies byte-for-byte journal parity with `pq_recovery_core::compute_recovery_journal` (full RISC Zero proving with the Groth16 wrap is also checked end to end on Testnet). The `stark/` folder is excluded too and has its own workspaces (group 7).

---

## Related Work

- Baldimtsi, Chalkias, Roy, Sedaghat — “Post-Quantum Readiness in EdDSA Chains” (IACR ePrint 2025/1368, https://eprint.iacr.org/2025/1368): the original proposal to use the EdDSA seed as a ZK witness to authorize a post-quantum key without changing address. Dormouse implements this idea for classic Stellar accounts.
- **Stellar Quantum Preparedness Plan & CAP-0087 (Protocol 30):** [Introducing the Quantum Preparedness Plan](https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan) and [Stellar's Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) — native Soroban host functions for FIPS 204 ML-DSA (`44`/`65`/`87`) signature verification (Stage 1) and the community design discussion on recovering dormant classic accounts.
- **[EIP-8425: secp256k1 Retirement and Account Recovery](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8425.md)** ([Ethereum Magicians discussion](https://ethereum-magicians.org/t/eip-8425-secp256k1-retirement-and-account-recovery/29770), Draft Core EIP by Liyi Guo): Proposes retiring protocol-validated `secp256k1` signatures and removing `ecRecover` at `SECP256K1_RETIREMENT_TIME`, while allowing unmigrated EOAs to install an ECDSA-disabled delegation (EIP-7851) via an EIP-8141 `RECOVER` frame (`0x08`, `222,728`-byte payload) carrying a **hash-based zero-knowledge proof** of the original 16–64 byte BIP-32 seed and derivation path.  
  - *How Dormouse differs:* EIP-8425 is a protocol-level Ethereum Core specification for `secp256k1`/BIP-32 EOAs assuming a native hash-based L1 proof verifier; **Dormouse** targets **Stellar Ed25519 classic accounts** (`pubkey == Ed25519_G * clamp(SHA-512(seed)[0..32])`) as a **deployed Soroban Protocol 30 application-layer reference registry** today (pre-Stage 2), binding FIPS 204 **ML-DSA-44** via CAP-87 (`ml_dsa_44_verify`) with two proof paths: a RISC Zero STARK wrapped into a 260-byte BN254 Groth16 proof, and an experimental S-two STARK that Soroban contracts verify directly.
- **[SoundnessLabs/stellar-pq](https://github.com/SoundnessLabs/stellar-pq):** A Veridise-audited pure-Rust `no_std` Soroban smart account (`CustomAccountInterface`) and standalone verifier implementing **NIST Round-3 Falcon-512** (explicitly noting it is *not* FIPS 206 / FN-DSA yet) with two-step key rotation (`propose_key` / `accept_key` / `cancel_key` with proof-of-possession).  
  - *How Dormouse differs:* `stellar-pq` solves **proactive smart-account authorization** (`C...` contract accounts) using pure-WASM Falcon-512 for users who migrate before Q-Day; **Dormouse** solves **dormant classic account (`G...`) recovery** using a ZK proof of Ed25519 seed ownership (`SHA-512` preimage) paired with **Protocol 30 native CAP-87 ML-DSA-44** host verification. The two approaches are complementary. Their roadmap also plans proof-of-seed “proof-based signatures” for Stellar with a WHIR-based (hash-based, PQ) Soroban verifier; Dormouse is a working Testnet prototype of that direction with two paths: one uses a Groth16/BN254 wrap that is not itself post-quantum, the other verifies an S-two STARK without that wrap (experimental, not independently reviewed).
- **Carlos de la Figuera ([quantumonstellar.aircade.xyz](https://quantumonstellar.aircade.xyz)):**
  - **"Verify a STARK on Stellar"**: a Soroban contract that verifies S-two proofs directly on-chain.
  - **"Recovery in one transaction"**: a STARK proof that the owner knows the Ed25519 seed, recording a new key on-chain, noting that the proof reveals the Ed25519 scalar (intended for after Ed25519 retirement) and that its seed hiding has not been reviewed.
  - *Dormouse STARK path properties:* the proof covers the whole way from the seed to the account key, so the transaction contains neither the seed nor the Ed25519 scalar. It shares the exact 196-byte canonical journal and CAP-87 ML-DSA-44 proof-of-possession check with Registry v2 (one recovery statement across two proof systems). Open code (`stark/hidden/`) with rerunnable blinding tests (`stark/hidden/prover/src/blinding_tests.rs`), forged-witness tests (`stark/hidden/prover/src/circuit_tests.rs`), and forged-proof tests (`stark/hidden/recovery/src/test.rs`). Hiding is tested, with no formal zero-knowledge proof and no independent review.
- **[NethermindEth/stellar-risc0-verifier](https://github.com/NethermindEth/stellar-risc0-verifier):** Reference Soroban BN254 Groth16 verifier and versioned router architecture for RISC Zero receipts.
- **[RISC Zero zkVM](https://github.com/risc0/risc0):** RISC-V STARK zkVM (`v3.2.0`) with Groth16 shrink-wrap prover.

---

## License

Dormouse's own code is released under the [MIT License](./LICENSE). Copyright (c) 2026 Haseo (`Haseo97`).

The vendored S-two code in `stark/vendor/` comes from [StarkWare](https://github.com/starkware-libs/stwo) and stays under the [Apache License 2.0](./stark/vendor/LICENSE). The same license covers `stark/verifier/src/soroban_keccak.rs`, `stark/hidden/verifier/src/soroban_keccak.rs`, and the marked part of `stark/hidden/prover/src/air_component.rs`, which are adapted from S-two. The files changed, added, or adapted for this project are marked and listed in [docs/stark-path.md](./docs/stark-path.md#34-vendored-s-two-pin--modified-files).
