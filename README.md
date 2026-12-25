# Dormouse (`dormouse-pq`)

[![CI](https://github.com/Haseo97/dormouse-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/Haseo97/dormouse-pq/actions/workflows/ci.yml)
[![Rust STARK](https://github.com/Haseo97/dormouse-pq/actions/workflows/stark.yml/badge.svg)](https://github.com/Haseo97/dormouse-pq/actions/workflows/stark.yml)

> **Wake dormant Stellar accounts, quantum-safe.**  
> **Live Web Demo (Stellar Testnet, no Docker, no wallet):** https://dormouse-pq.vercel.app  
> *Honesty note on tagline:* The bound **ML-DSA-44** key (CAP-87 / FIPS 204) and the **SHA-512 seed preimage** ownership model are post-quantum, whereas the current **Groth16/BN254 verification wrapper** on Soroban is **NOT yet quantum-safe** (see [Security & Honesty Limitations](#security--honesty-limitations) below). A second, experimental path that verifies an S-two STARK without Groth16/BN254 also runs on Soroban Testnet. It reveals the Ed25519 private scalar, so it is meant for after Ed25519 is retired (see [Stage 3 Path Prototype](#stage-3-path-prototype-s-two-stark-no-groth16)).

**In plain words:** if you still have the secret key or recovery phrase of an old Stellar account, Dormouse lets you prove it without revealing it, and records a new quantum-resistant key for that account (Testnet prototype).

**Demo video (2:44):** https://x.com/alberngdri/status/2133493208009392283 (recorded Dec 17, before Recovery Pin, ML-DSA key saving, and the Stage 3 STARK path were added; the 7 attack checks are live Testnet simulations)

**Run it locally:** see [How to Run](#how-to-run).

## For Judges: Verify in 60 Seconds

- **Try it live in 3 steps** *(verified on Testnet 2026-12-20; the official demo is simulate-only)*:
  1. Click **Simulate on Testnet** → expect `SIMULATION PASSED (READ-ONLY — NONCE UNCHANGED)` and `37,154,252` CPU instructions.
  2. In **Section 02**, click **Run All 7 Live Attack Checks** → expect 7 `BLOCKED` results: `ML_DSA_KEY_MISMATCH (#10)`, `NONCE_MISMATCH (#13)`, `ACCOUNT_MISMATCH (#9)`, `NETWORK_MISMATCH (#11)`, `REGISTRY_MISMATCH (#12)`, `ML_DSA_SIGNATURE_INVALID` (`cap87_host`), `INVALID_ZK_PROOF (#2)`. If the Testnet RPC cannot be reached, a check shows `INCONCLUSIVE` instead.
  3. In **Section 03** (`GDAYWOPT...K3ZOIXAW`) → valid: `SIMULATION PASSED · CAP-87 ML-DSA-44 RETURNED TRUE`; tampered: `BLOCKED ON TESTNET · ML_DSA_SIGNATURE_INVALID (cap87_host)`.
- **Judge bundles (real Testnet submit):** Pick `Judge #1`–`Judge #5` in Section 01. Each works once, then shows `Consumed`.
- **If a demo bundle is already used:** every bundle in this repository is public, so anyone can submit one. The web demo then loads an unspent Judge bundle or STARK spare, and `npm run verify` reports `WARN` while an unspent one is left.
- **Check any address:** The `ⓘ` button looks up Mainnet dormancy (read-only) or Testnet Registry v2 status.
- **Mainnet is blocked by design (unaudited):** the CLI refuses the Mainnet passphrase and any seed or phrase whose account exists on Mainnet ([tests](./scripts/prove-recovery.test.mjs)). Registry v2 rejects proofs for another network with `#11` ([tests](./contracts/recovery-registry/src/test.rs)). The web demo rejects bundles marked for Mainnet ([tests](./web/tests/validateBundle.test.mjs)) and submits to Testnet only.
- **Run the checks:** `./check.sh` (offline, see [Running Tests](#running-tests); add `--with-stark` for STARK tests) and `cd scripts && npm ci && npm run verify` (51 on-chain claims, non-mutating, no key).
- **Stage 3 STARK prototype (no Groth16):** In web **Section 04b**, click **Simulate STARK on Testnet** (`demo/stark-demo-bundle.json`) and **Run All 8 STARK Attack Checks**, or build `stark/prover` (`cd stark/prover && cargo build --release`) and run `node scripts/prove-recovery.mjs --stark --random-demo --out my-stark-bundle.json` locally, then load the file with **Upload STARK bundle** in Section 04b (simulate only). On the benchmark laptop (WSL2), a clean release build from an empty Cargo cache takes **`~47 s`** (crate downloads + `stwo` git fetch + compile, plus **`~18 s`** if installing `nightly-2026-01-15`; a no-change rebuild takes `0.10 s`), while each proof takes **`~1.1–1.7 s`**.
- **Recorded recovery TX:** [`2b7fc90c...`](https://stellar.expert/explorer/testnet/tx/2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675) (Registry v2, Ledger `6293375`, `nonce 0 -> 1`) and [`ec49c4c0...`](https://stellar.expert/explorer/testnet/tx/ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7) (Stage 3 STARK, Ledger `6399939`, `nonce 0 -> 1`).

---

**Dormouse** (from *dormant* + the hibernating mammal that wakes back up) is a prototype post-quantum recovery registry for dormant classic Stellar accounts (`G...`), implementing the **ZK proof-of-seed-ownership** option outlined in the Stellar Development Foundation's *Quantum Preparedness Update* (Dec 4, 2026) on **Stellar Protocol 30 (CAP-87)**.

The legitimate owner proves in zero knowledge that they know the original 32-byte Ed25519 **seed** behind a classic Stellar `G...` address (not merely the Ed25519 private scalar recoverable by Shor's algorithm), proves possession of a new FIPS 204 **ML-DSA-44** keypair via Soroban's native CAP-87 host function, and binds `G-address -> ML-DSA-44 pubkey` in a Soroban Recovery Registry.

---

## How Dormouse Plugs into Stellar's Roadmap

In the Stellar Development Foundation's [Introducing the Quantum Preparedness Plan](https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan) (June 9, 2026) and [Stellar's Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) (December 4, 2026), SDF highlights a structural problem unique to classic Stellar accounts: because a classic `G...` address directly encodes the Ed25519 public key upon creation, **"dormant accounts that have never authorized a transaction"** and **"dormant accounts whose holders are unreachable"** before a migration cutoff remain exposed to Shor's algorithm even if they have never spent funds. (SDF has not published an official count of dormant accounts, so Dormouse measures an upper bound from SDF's public Hubble dataset — see [Market: How Big Is the Problem](#market-how-big-is-the-problem).)

### Adoption Path Across Stage 2 and Stage 3
- **Stage 1 (Live today — Protocol 30 / CAP-87):** Dormouse proves end-to-end feasibility on Soroban today using native `ml_dsa_44_verify` and records `G -> ML-DSA-44` bindings in `RecoveryRegistryContract`.

  **Why bind before Stage 2?** A binding is an early on-chain attestation: `bound_at_ledger` records when it was made, so later systems can choose to trust only bindings made before a cutoff date, ahead of any practical quantum attack on Ed25519 or Groth16. Any Soroban contract can already read it with `get_binding_by_g`, so opt-in pre-registration, claim or vault contracts could use it before native PQ signers exist. No such integration exists yet, this is Testnet only, and Registry v2 still allows re-binding (see Recovery Pin Overlay).

- **Stage 2 (Targeted Q1 2027 — native PQ signers for classic accounts):** Once Stellar Core enables attaching ML-DSA signers directly to classic `G...` accounts, the exact same **196-byte canonical journal layout** (`version | ed25519_pubkey | stellar_g_address | pq_pubkey_hash | network_id | target_id | nonce`) and **ML-DSA proof-of-possession check** can back a protocol operation or host-assisted recovery path that adds the bound PQ signer directly onto the classic account (replacing registry storage with native signer rotation).
- **Stage 3 (Ed25519 deprecation / freeze):** When legacy Ed25519 transaction authorization is retired, the outer BN254 Groth16 verifier is the **only** component that needs to be swapped for a **native post-quantum ZK verifier** (e.g., STARK/FRI host verification in Stellar Core / Soroban); the SHA-512 seed-preimage statement, canonical journal binding, and CAP-87 ML-DSA proof-of-possession remain unchanged. The [Stage 3 STARK prototype](#stage-3-path-prototype-s-two-stark-no-groth16) demonstrates one such replacement running today as a Soroban WASM contract (not a native host function), while revealing the Ed25519 private scalar and therefore applying after Ed25519 is retired. SDF says it would be prepared by Q2 2027 to deprecate Ed25519 and to offer a recovery mechanism for accounts that do not migrate in time, and names a zero-knowledge proof of secret-key ownership as one option ([update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update)). This is a readiness target, not a retirement date.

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
- **This is an upper bound, not a count of "lost accounts":** `sequence_time` updates only when an account acts as a **transaction source** (or executes `Bump Sequence`). An account can still be active as an **operation source** (for example, submitted through a channel account) or as a **signer** on another account without touching its own `sequence_time`. Moreover, **dormant ≠ lost** — many long-inactive accounts with substantial XLM balances are deliberate **cold storage**, institutional reserves, or long-term holdings.
- **Post-Protocol-19 never-sent accounts are excluded from dormancy:** The `2,701,955` accounts (`8.54B XLM`) in `never_sent_created_after_p19` were created on or after `2022-06-08 15:00 UTC` with `sequence_time = 1970-01-01` (never used as a transaction source) and are reported separately rather than counted as dormant.
- **`master_weight = 0` accounts are excluded:** `814,146` live accounts (`57.06B XLM` total) have `master_weight = 0` and are excluded from the primary counts, including a single locked account holding **~55.44B XLM** (SDF's 2019 burn account).
- **XLM balances only:** `accounts_current.balance` covers native **XLM** only; issued assets (USDC, EURC, RWAs, etc.) live in `trust_lines` and are not included.

### Live Address Dormancy Checker

<details>
<summary>Details: Horizon classification rules, Protocol 19 ledger cutoff, and CSP note</summary>

- The web demo's read-only **Dormancy & Recovery Checker** (FAB ⓘ or `"Check any G-address →"`) applies the same cohort thresholds (`active_within_1y`, `no_outgoing_gt_1y`, `no_outgoing_gt_3y`, `no_outgoing_since_p19`, `never_sent_created_after_p19`, `master_weight = 0` excluded, `> 100 XLM` flag) to any public Mainnet `G...` address via public Horizon (`GET https://horizon.stellar.org/accounts/{G}`), with a separate **Testnet — Registry v2** tab for `get_binding_by_g` / `get_nonce`.
- **Classification rules:** Uses `sequence_time` (never `last_modified_time`, which changes on incoming payments). When `sequence_time` is absent or `"0"`, the approximate creation ledger is decoded via `BigInt(sequence) >> 32n` (caveat: `bump_sequence` can shift `sequence`) and compared against the first Protocol 19 Mainnet ledger **`41232715`** (closed `2022-06-08 15:00:07 UTC`; source: stellar.expert [`41232714`](https://stellar.expert/explorer/public/ledger/41232714) [Protocol 18] and [`41232715`](https://stellar.expert/explorer/public/ledger/41232715) [Protocol 19]) rather than `/operations?order=asc`, because public Horizon does not keep full operation history.
- **Same upper-bound caveats & CSP note:** Results remain an upper-bound transaction-source signal (an account can still act as an operation source or signer elsewhere; dormant ≠ lost; native XLM only). The web CSP `connect-src` includes `https://horizon.stellar.org` solely for this read-only lookup; secret keys (`S...`) and recovery phrases are blocked locally before any request is sent.

</details>

---

## Who Adopts This

These are adoption paths for a future audited, production version; the current prototype is Testnet-only and its CLI deliberately refuses seeds of existing Mainnet accounts.

- **Wallets using SEP-5 mnemonics:** Any wallet implementing SEP-0005 (`BIP-39` + `SLIP-10 m/44'/148'/x'`) can embed Dormouse's local **"Generate recovery proof"** workflow so returning users recover classic accounts from their original 12/24-word SEP-5 mnemonic (or `S...` seed) on-device without sending secrets over the network.
- **Holders of raw `S...` secret keys (exchanges, custodians, cold-storage operators, legacy wallets):** Dormouse's CLI (`scripts/prove-recovery.mjs`) accepts `--seed S...` directly — no mnemonic is required because a Stellar SEP-23 `S...` secret key **is** the 32-byte Ed25519 seed whose SHA-512 preimage is proven inside the zkVM. Custodians and cold-storage operators can generate the 196-byte canonical recovery proof inside an **air-gapped signing environment** (no short expiry window needed because anti-replay uses a monotonic on-chain `nonce`), then export only the public JSON bundle for online submission.
- **Heirs holding legacy mnemonics or `S...` backups:** Beneficiaries who inherit an original mnemonic or `S...` key backup for a long-dormant account can generate a recovery bundle offline and bind a fresh ML-DSA-44 key.
- **Stellar Development Foundation (SDF) & protocol community:** Serves as a concrete, measurable Soroban reference artifact and resource profile for the community design discussion on dormant account recovery planned in SDF's [Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update).

### On-Chain Cost
- **Recorded Testnet `register_recovery` fees (Registry v2 / Groth16):** **`963,404` stroops (≈ `0.0963 XLM`)** in TX [`2b7fc90c...`](https://stellar.expert/explorer/testnet/tx/2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675) (Ledger `6293375`) and **`1,818,519` stroops (≈ `0.1819 XLM`)** in TX [`9da37439...`](https://stellar.expert/explorer/testnet/tx/9da374398b6f142bdef391df4d9d007e620d846059d7d5d8922a561ccb5b9a53) (Ledger `6378374`); both executed `37,154,252` CPU instructions and wrote `2,328` persistent bytes for the 1,312-byte ML-DSA-44 public key at the network default TTL (~120,960 ledgers; the contract's `extend_ttl(100_000, 500_000)` tops up only once remaining TTL drops below 100,000 ledgers).
- **Recorded Testnet `register_recovery` fee (Stage 3 STARK path, no Groth16):** **`510,723` stroops (≈ `0.0511 XLM`)** in TX [`ec49c4c0...`](https://stellar.expert/explorer/testnet/tx/ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7) (Ledger `6,399,939`, `130,601,560` CPU instructions / `32.7%`, `88,292 B` TX size / `66.8%`).
- **Mainnet note:** Actual Mainnet fees depend on live network fee configuration and state rent parameters.

---

## Security & Honesty Limitations

> **NEVER USE A REAL STELLAR MAINNET SEED OR MNEMONIC WITH THIS PROTOTYPE.**  
> This repository is an unaudited hackathon reference prototype for **Stellar Testnet only**. The local CLI refuses Mainnet passphrases and checks Stellar Mainnet Horizon to reject active Mainnet accounts.

1. **The Groth16 / BN254 proof wrapper is NOT quantum-safe:**  
   - The inner RISC Zero STARK (FRI + Poseidon2) and the bound **ML-DSA-44** signature (NIST FIPS 204 via CAP-87) are post-quantum components.
   - However, wrapping the STARK into a 260-byte **Groth16 SNARK over BN254** for on-chain Soroban verification reintroduces elliptic-curve pairing assumptions vulnerable to **Shor's algorithm**. A cryptographically relevant quantum computer (CRQC) could forge a Groth16 proof.
   - A production protocol upgrade would require a **native post-quantum ZK verifier** (e.g., native STARK/FRI or lattice-based proof verification host functions in Stellar Core / Soroban). See [Stage 3 Path Prototype: S-two STARK, No Groth16](#stage-3-path-prototype-s-two-stark-no-groth16) for our Soroban WASM experiment removing the BN254 step (with scalar-disclosure, unreviewed-blinding, and rough Johnson-regime caveats).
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

Some files contain private key data on purpose. Never reuse any of it.

- **STARK bundles:** `demo/stark-demo-bundle.json` and the three files in `demo/stark-spares/` each contain `scalar_hex`, the Ed25519 private scalar of a disposable Testnet account that was generated at random for this demo. The STARK path publishes this value on-chain, so a bundle cannot work without it. The 32-byte seed is not in the file.
- **Groth16 bundles:** `demo/testnet-demo-bundle.json` and `demo/judge-bundles/` contain no private key.
- **Tests:** seeds, scalars, and recovery phrases in tests and fixtures are public examples or made-up test values (see [Running Tests](#running-tests)).
- **Your own keys:** the CLI saves your new ML-DSA-44 key in `*.pq-key.json`. That file is secret, and `.gitignore` keeps it out of Git.

### Recovery Pin Overlay (EIP-8425 Seed-Path Closure)

- **What it is:** Recovery Pin (`contracts/recovery-pin/`, `RecoveryPinContract`) is a companion overlay that closes the seed path after the first recovery, ported from EIP-8425's rule that a recovered account can no longer use seed recovery. It has two Testnet instances of the same WASM, one per registry: Registry v2 and the STARK registry.
- **Why & how it works:** Both registries overwrite an account's binding whenever a valid proof for the next nonce arrives, so the Ed25519 seed stays a permanent master key. On the Groth16 path, an attacker could re-bind with a leaked seed, or with a forged BN254 proof after Q-Day. On the STARK path, re-binding needs a new proof from the seed, and the revealed scalar is not enough; the pin covers a seed that leaks later, or a flaw in the unreviewed verifier. Permissionless `pin(ed25519_pubkey)` accepts **only** the initial `nonce == 0` binding (one-way: no unpin, no admin, no upgrade, no key rotation). `status` returns `Pinned` while that binding holds, `Rebound` after a later overwrite, or `Missing` without a registry record (a defensive fallback; normal expiry does not produce it). `verify_pinned_signature` verifies CAP-87 ML-DSA-44 signatures only when status is `Pinned`.
- **Testnet deployments & live pins:** Registry v2: [`CCXK2NKJ…WFZD`](https://stellar.expert/explorer/testnet/contract/CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD), `pin(GDAYWOPT...)` TX [`02dd0d95…c73d`](https://stellar.expert/explorer/testnet/tx/02dd0d955b0f126772647844b5db1596e2ce7b5d1501f56299abefc1ddaec73d). STARK registry: [`CD4TZC7G…FEJO`](https://stellar.expert/explorer/testnet/contract/CD4TZC7GGGARIY375W26W3HEHRBHZZJU5EYTRZA7MUCPNTIJMKBIFEJO), `pin(GA5TNKXP...)` TX [`081a209c…412d`](https://stellar.expert/explorer/testnet/tx/081a209cf521eb36c1f7ceb66794bea27a283acf0e421b4ccf5f6adadad2412d), and a live re-bind demo TX [`49a9d1d4…2d6b`](https://stellar.expert/explorer/testnet/tx/49a9d1d403612bd7e37ebf951faa2a4148d62dca0214cd0be3b3bb0f0b6c2d6b) ([details](./docs/stark-path.md#54-recovery-pin-on-the-stark-path)).
- **Honest limits:**
  1. Both registries still allow re-binding; protection applies only to apps that verify through the pin contract.
  2. It cannot stop an attacker who makes the **first** binding before the owner. On the Groth16 path, stopping a quantum forger needs a post-quantum ZK verifier. The STARK path has no BN254 step to forge, but its verifier is unreviewed, and anyone who already has the seed can still bind first on either path.
  3. The live pins show `Pinned` on both paths. `Rebound` is shown live on the STARK path, with one disposable account where we played both sides.
  4. If either registry is re-bound after pinning (leaked seed or forged proof), the pin blocks the new key, but the original key is refused too: status stays `Rebound`, because the pin requires the original nonce-0 record. A pin on the owner's own binding prevents later takeover, not lockout.
  5. `pin` is permissionless: anyone can pin an account's first binding without the owner's consent. After that, an owner who loses the ML-DSA key cannot switch to a new one in apps that verify through the pin.
  6. The recorded account `GDAYWOPT...` was bound before the CLI saved keys, so only its recorded sample signature can be verified.
  7. The two instances are independent. A pin for one registry does not affect the other registry, so an app must choose which one it trusts.

---

## Stage 3 Path Prototype: S-two STARK, No Groth16

Alongside Registry v2, `stark/` implements a Stage 3 recovery path on Stellar Testnet with **no BN254 Groth16 pairing step** (full architecture, parameter selection, whitepaper notes, and transaction logs in [`docs/stark-path.md`](./docs/stark-path.md)):

- **What it proves:** `clamp(SHA-512(seed)[0..32]) == scalar` inside a 256-row S-two Circle STARK AIR, paired with on-chain `ed25519_verify` proving `scalar * B == ed25519_pubkey`.
- **Shared with Registry v2:** The exact 196-byte canonical journal (`crates/pq-recovery-core`) and native CAP-87 ML-DSA-44 ownership check (`ml_dsa_44_verify` under `b"stellar-pq-recovery-v1"`).
- **What differs:** `StarkVerifierContract` (`CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53`, `115,020 B` Soroban WASM) checks an S-two hash-based proof directly: circle FRI over `M31` (`QM31` challenges), using **Keccak-256** (`env.crypto().keccak256`) for both Merkle commitments (`SorobanKeccakHasher`) and the Fiat-Shamir channel/grinding (`SorobanKeccakChannel`), with `SHA-256` for the journal context digest.
- **Live Testnet contracts & measurements:** `StarkRecoveryContract` [`CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI`](https://stellar.expert/explorer/testnet/contract/CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI) · live `register_recovery` TX [`ec49c4c0…99d7`](https://stellar.expert/explorer/testnet/tx/ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7) (Ledger `6,399,939`, disposable account `GA5TNKXP…HZLQ`): `130,601,560` CPU (`32.7%` of 400M), `88,292 B` TX size (`66.8%` of 132,096 B), `510,723` stroops (`0.0510723 XLM`), `83,660 B` proof, `1.06 s` proving (`~166 MiB` peak memory; `~47 s` clean release build with crate downloads, plus `~18 s` if installing `nightly-2026-01-15`).
- **Verifier optimization:** The verifier was optimized without changing the proof format, which lowered live CPU from `260,175,069` (`65.0%`) to `130,601,560` (`32.7%`); see [Verifier CPU Optimization](./docs/stark-path.md#35-verifier-cpu-optimization).
- **Query-phase parameter estimate (`j96_b8_q22_p16`):** About 99 bits in the proven Johnson regime, by our own rough count of the query phase: (log_blowup/2 − 0.22) bits per query plus grinding (22 queries, log blowup 8, 16 grinding bits). This is not a formal analysis and has not been reviewed. Error terms that depend on the field size are not computed. S-two's own formula (log_blowup × queries + grinding) relies on an up-to-capacity conjecture that has known counterexamples (ePrint 2025/2046, 2026/782).
- **Limitations:**
  - **Not a drop-in replacement for the Groth16 path:** it reveals the Ed25519 scalar (the Ed25519 private key) on-chain, which is acceptable exclusively after Ed25519 is retired, and here exclusively for disposable Testnet accounts.
  - **Blinding:** uses random padding rows and `rho` columns following the idea of `zk_blinding` in StarkWare's proving repository; tested with rank and seed-swap tests (`stark/prover/src/blinding_tests.rs`), without a formal proof.
  - **Pinned upstream:** S-two is pinned to commit `d5a6afa9`, with 15 changed vendor files and 1 added. Unaudited, Testnet prototype.
  - **Recovery Pin:** STARK bindings are covered by their own pin instance (`CD4TZC7G…FEJO`), with the limits listed in [Recovery Pin Overlay](#recovery-pin-overlay-eip-8425-seed-path-closure).
  - Recovering a real classic account would need a protocol rule. This contract cannot move a classic account's funds; it is a working reference for that design.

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

### Nonce vs. Expiring Challenge Design Decision

<details>
<summary>Details: Why Dormouse uses a monotonic nonce instead of an expiring challenge</summary>

This contract uses a **monotonic per-account `nonce` (`0 -> 1 -> ...`)** without an expiration ledger (`valid_until_ledger`):
- **Why replay & front-running remain closed:** Every successful registration increments `nonce` on-chain, permanently invalidating the consumed bundle; front-running is blocked because `ml_dsa_pubkey_hash` is cryptographically bound inside the ZK journal and signed by the ML-DSA-44 key.
- **Why no expiration fits dormant recovery:** Local CPU proving takes ~5.5–7 minutes (and users may prove offline on an air-gapped machine before moving the public bundle online). Short expiration windows risk expiring proofs mid-workflow.
- **Explicit trade-off:** An unsubmitted bundle remains valid until `nonce` advances. If a public bundle leaks before submission, a third party still **cannot** redirect recovery to their own ML-DSA key — at worst they can submit the victim's own bundle early to bind the victim's own ML-DSA key.

</details>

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
| **`StarkVerifierContract` (Stage 3 S-two `j96_b8_q22_p16`)** | Contract: [`CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53`](https://stellar.expert/explorer/testnet/contract/CDXIXI3DD5D722D3DZTE275J73F5MONCDV5Y6HRISYNQHWVY6RKEYD53) <br> Upload TX: [`6227b6ec…8c9b`](https://stellar.expert/explorer/testnet/tx/6227b6ecc7b4e37cd7806946fb9557b88b69099d5cb2b9fe390319a965918c9b) · Deploy TX: [`88eb7baf…08bd`](https://stellar.expert/explorer/testnet/tx/88eb7baf65ef3651e1acc317b59d33a3944760e64f32042545d91f99c42508bd) | `115,020 B` WASM (`0` FP ops, single export `verify_full`, SHA-256 `215c7ba0…35c473`, `PREPROCESSED_ROOT = 036cd410…0ebc`) |
| **`StarkRecoveryContract` (Stage 3 STARK registry)** | Contract: [`CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI`](https://stellar.expert/explorer/testnet/contract/CCVH7R24JTXYPOYLXK6ZYJ2IPECX53D2LJ3RX3STW7HW7SB5NGPAXPUI) <br> Upload TX: [`8554f16d…f6a9`](https://stellar.expert/explorer/testnet/tx/8554f16d450932437e35e718815c82980583b9f8969169216285f03d327ff6a9) · Deploy TX: [`dea5f78c…5a3b`](https://stellar.expert/explorer/testnet/tx/dea5f78cec4166b7bebe0a22f195e69db78d7fe11ed2153bf6eb210293155a3b) | `15,435 B` WASM (SHA-256 `0fb1db76…4f60`), wired to `CDXI…YD53` & Testnet `network_id` |
| **Live STARK `register_recovery` (`GA5TNKXP…HZLQ`, disposable)** | TX: [`ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7`](https://stellar.expert/explorer/testnet/tx/ec49c4c0ece553edaf6aeab4961c406e04fea9c43dcc49a8a5556fc8ee4c99d7) (Ledger `6399939`) | `SUCCESS` — `130,601,560` CPU insns (`32.7%`), `88,292 B` TX (`66.8%`), `510,723` stroops (`0.0510723 XLM`), `83,660 B` proof (`nonce 0 -> 1`); simulated `verify_bound_signature` valid = `true` (`2,341,976` insns), tampered = rejected; 8/8 live attack simulations blocked |
| **`RecoveryPinContract` for the STARK registry** | Contract: [`CD4TZC7GGGARIY375W26W3HEHRBHZZJU5EYTRZA7MUCPNTIJMKBIFEJO`](https://stellar.expert/explorer/testnet/contract/CD4TZC7GGGARIY375W26W3HEHRBHZZJU5EYTRZA7MUCPNTIJMKBIFEJO) <br> Deploy TX: [`e5661f83…3c60`](https://stellar.expert/explorer/testnet/tx/e5661f8388cc27a6ada28ac1a8e61f184fa0b90075a8e8140e7586c832863c60) (Ledger `6400360`) | Same `8,278 B` WASM as the Registry v2 pin (`853,118` CPU insns, `30,708` stroops), pointed at `CCVH…XPUI` |
| **Live STARK `pin` (`GA5TNKXP…HZLQ`, `nonce = 0`)** | TX: [`081a209c…412d`](https://stellar.expert/explorer/testnet/tx/081a209cf521eb36c1f7ceb66794bea27a283acf0e421b4ccf5f6adadad2412d) (Ledger `6400368`) | `SUCCESS` (`Pinned`) — `1,188,976` CPU insns, `44,741` stroops; simulated `verify_pinned_signature` valid = `true` (`2,982,421` insns), tampered = rejected |
| **Live STARK re-bind demo (`GAQ5IO2W…AJPF`, disposable, we play both sides)** | Owner bind: [`33e5058f…20b2`](https://stellar.expert/explorer/testnet/tx/33e5058f9203df5f4b82340329e1d5858b64fae7fe359711f5b5fe26d90620b2) · `pin`: [`881637a3…85e9`](https://stellar.expert/explorer/testnet/tx/881637a30ff90a0430cd4aec151d614bfe95c947198fa3a5dafa5635171685e9) · second bind from the same seed: [`49a9d1d4…2d6b`](https://stellar.expert/explorer/testnet/tx/49a9d1d403612bd7e37ebf951faa2a4148d62dca0214cd0be3b3bb0f0b6c2d6b) | Registry accepts the second key (`nonce = 1`); pin status `Rebound`, and `verify_pinned_signature` returns `#6` for both keys (simulated) |
| **Live v2 Attack Checks (on `CCN7EQRN...2O4V`)** | Front-run ML-DSA pubkey swap (`#10 ML_DSA_KEY_MISMATCH`), corrupt ML-DSA sig (`CAP-87 Error(Crypto, InvalidInput)`), tampered Groth16 seal (`#2 INVALID_ZK_PROOF`), and post-bind replay of `GDAYWOPT...` (`#13 NONCE_MISMATCH`) | All 4 rejected on live Stellar Testnet (`scripts/testnet-e2e-verify.mjs`) |
| **`RecoveryRegistryContract` v1 (Checkpoint 2 archive)** | Contract: `CAJ4YYD3A32FY5MK5YLS2ZIATWOV2RIKI6H3VUJZOZMABFXY4UBGOS4S` <br> `register_recovery`: `0002a12b6378fc27800e77f72abd529f0e4fa723a03997c5f685a39874cec494` <br> `verify_bound_signature`: `c657a2e183723c1d3622098b286e74bd8f631a519eea47732af80c7190e93d0f` | `SUCCESS` (`37,107,074` insns / `2,344,137` insns) |
| **Live direct Groth16 seed proof verify (`GAA6NLZC...RE32CTV`)** | TX: `c3898067e2e39a2d00fa1ea15579de536e82824831d1fbcbcf16c88b4e8281c1` (Ledger `6292647`) | `SUCCESS` — `34,302,959` CPU insns, `12,470` stroops |
| **Live CAP-87 ML-DSA-44 spike (`CBMOJOFY...R3H4YVVJ`)** | TX: `9dee8081bd9b5f43063a37bf543aa384cbc867cd9cf5f40314f6ea7d8edc2614` (Ledger `6291979`) | `SUCCESS` (`true`) — `2,057,268` CPU insns, `10,523` stroops |

**Testnet TTL keep-alive:** Stellar Testnet defaults new persistent entries to ~7 days (`minPersistentTtl = 120,960` ledgers). All 22 active entries (11 Groth16 / Recovery Pin entries live until Ledgers `9,490,658–9,490,660`, plus 11 Stage 3 STARK entries — verifier code & instance, recovery code & instance, pin instance, and the Binding, Nonce & Pin of `GA5TNKXP…` and `GAQ5IO2W…` — live until Ledgers `7,083,270–7,083,373`, past 31 January 2027, verified via RPC `getLedgerEntries`) are managed via `cd scripts && npm run extend-ttl -- --source <identity>`, and `cd scripts && npm run ttl:check` prints remaining TTLs and targets from RPC. By default, the 11 STARK entries target ledger `7,083,268` (31 January 2027) in separate transactions and are skipped with `0` fee once funded past that ledger (override with `--stark-extend-to <ledger>`).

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

In the web demo you can:
- Click **Simulate on Testnet** (read-only `simulateTransaction` showing live CPU instructions & fee estimate; nonce stays `0` so it can be repeated). The official demo bundle (`GD5BDZ...`) stays **simulate-only** so `nonce = 0` stays unspent.
- **Try a real submit** by selecting an **Available** bundle from the **Judge bundles** picker (`Judge #1`–`Judge #5`, each usable once on Testnet via an ephemeral in-memory Friendbot fee-payer; switches to a live `#13 NONCE_MISMATCH` replay demo once consumed) or by uploading your own CLI-generated bundle.
- **Download proof record (`.json`)** after any successful Simulate, Submit, or `verify_bound_signature` (`schema: "dormouse-proof-record/1"` containing decoded 196-byte journal fields, contract/image IDs, CPU instructions, fee, and tx hash/explorer link when submitted).
- Run all **7 live Testnet attack checks** (front-running `#10`, replay `#13`, account spoofing `#9`, cross-network `#11`, cross-registry `#12`, CAP-87 corrupt ML-DSA sig, tampered Groth16 seal `#2`).
- Test post-recovery **`verify_bound_signature`** (CAP-87 ML-DSA-44) live against recorded Testnet binding `GDAYWOPT...K3ZOIXAW` (or any newly bound uploaded/judge bundle).

Or verify the demo bundle from the CLI without consuming its nonce (judges do **not** need a CLI identity if using the web demo at https://dormouse-pq.vercel.app above; for CLI verification, create a funded Testnet identity via Stellar CLI first):

```bash
# 1. Create and fund a disposable Stellar Testnet identity (replace `demo-judge` with any alias)
stellar keys generate demo-judge --network testnet --fund

# 2. Install script dependencies and run live simulation + attack checks (nonce=0 stays unspent)
npm --prefix scripts install
node scripts/testnet-e2e-verify.mjs demo/testnet-demo-bundle.json demo-judge --simulate-only
```

### Path 2 — Generate Your Own Recovery Proof Locally (One-Command CLI)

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
- **Post-recovery signing (`scripts/sign-action.mjs`):** Invokes `pq-recovery-host` in sign mode (no ZK proving), verifies `SHA-256(ml_dsa_pubkey)` against `ml_dsa_pubkey_hash_hex`, signs `--message` under `--context` (default `stellar-pq-action-v1`), self-verifies locally, and outputs public JSON only (`stellar_g_address`, `ed25519_pubkey_hex`, `message_hex`, `context_hex`, `signature_hex`).
- **Prover path & Mainnet guard:** By default, `scripts/prove-recovery.mjs` looks for `<repo>/zkvm/target/release/pq-recovery-host` (converted to a WSL path automatically on Windows) and exits with build instructions if not found; pass `--prover-bin <path>` to override it. The CLI automatically refuses Mainnet passphrases and queries `https://horizon.stellar.org/accounts/<G>` (sending only the public `G...` address, never the seed/mnemonic) to block funded Mainnet accounts before invoking the prover. Pass `--allow-offline-check` only in a strictly offline environment with a known disposable Testnet seed.

---

## Repository Structure

- `crates/pq-recovery-core/` — `no_std` Ed25519 seed-to-G derivation, Stellar StrKey codec, canonical 196-byte journal, and `ML_DSA_44_CONTEXT` shared across guest, host, and Soroban contract.
- `contracts/recovery-registry/` — Protocol 30 Soroban `RecoveryRegistryContract` (pre-checks `#7..#13`, CAP-87 `ml_dsa_44_verify`, Nethermind RISC Zero `v3.2.0` Groth16 verifier call, persistent binding, anti-replay nonce, `verify_bound_signature`, and 12 unit/attack tests).
- `contracts/recovery-pin/` — Companion Protocol 30 Soroban `RecoveryPinContract` overlay closing the seed recovery path after the first (`nonce == 0`) binding (EIP-8425 rule; 10 unit tests; one Testnet instance per registry).
- `contracts/ml-dsa-spike/` — Minimal Checkpoint 1d CAP-87 ML-DSA-44 contract (4 unit tests).
- `zkvm/` — RISC Zero `v3.2.0` guest (`methods/guest`) and prover bundle host (`host`).
- `stark/` — Stage 3 S-two Circle STARK prototype: Soroban `StarkVerifierContract` (`verifier/`), `StarkRecoveryContract` + 22 contract/WASM/attack/200-flip/pin tests (`recovery/`), pinned-nightly prover with B.1–B.5 seed-hiding tests (`prover/`), and vendored S-two `d5a6afa9` (`vendor/`).
- `docs/stark-path.md` — Detailed design, parameter selection (`j96_b8_q22_p16`), Groth16 vs. STARK comparison, S-two whitepaper notes, and full Testnet transaction log for the Stage 3 STARK path.
- `client/src/errors.ts` — TypeScript error mapper translating all Soroban contract errors (`#1..#13`), verifier errors (`#0`), and CAP-87 host crypto traps into human-readable messages (11 unit tests).
- `scripts/` — One-command prover CLI (`prove-recovery.mjs`, supporting Groth16 and `--stark`), post-recovery signer CLI (`sign-action.mjs`), shared host/WSL runner (`host-runner.mjs`), SEP-5 derivation (`sep5.mjs`), key-less on-chain claim verifier (`verify-claims.mjs`, 51 live checks), Soroban TTL keep-alive (`extend-ttl.mjs`, 22 entries), live Testnet E2E & attack verifier (`testnet-e2e-verify.mjs`), and `@stellar/stellar-sdk` parity verifier (`verify-stellar-sdk-parity.mjs`).
- `web/` — Interactive Vite + React + TypeScript web demo (Theme B: Dark Cryptographic Vault) talking directly to live Stellar Testnet Soroban RPC, with self-hosted fonts, strict CSP headers, Judge bundles picker, JSON proof record downloads, and Section `04b` STARK simulation & 8 live attack checks.
- `check.sh` — One-command runner for all offline verification test groups (1–5 by default, plus optional `--with-zkvm` and `--with-stark`).
- `demo/` — Pre-generated disposable Testnet official demo bundle (`testnet-demo-bundle.json`, `nonce = 0`, simulate-only), 5 single-use Judge bundles (`judge-bundles/judge-1.json`–`judge-5.json`), unspent Stage 3 STARK demo bundle (`stark-demo-bundle.json`, `nonce = 0`, simulation), and 3 STARK spares (`stark-spares/`) used if that demo is submitted by someone. The STARK files contain a private scalar by design (see [Private Keys in This Repository](#private-keys-in-this-repository)).

---

## Running Tests

Run all non-zkVM verification checks (groups 1–5 below) in one command (~54 s on a warm Cargo cache):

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
# 1. Rust workspace (pq-recovery-core + ml-dsa-spike + recovery-registry + recovery-pin)
cargo test

# 2. TypeScript client error mapper
node --test client/src/errors.test.ts

# 3. Install CLI script dependencies, then run SEP-5 & Mainnet safety guard tests
npm --prefix scripts ci
npm --prefix scripts test

# 4. Web typecheck, unit tests, and production build
cd web && npm ci && npm run typecheck && npm test && npm run build && cd ..

# 5. Random @stellar/stellar-sdk keypair parity check
node scripts/verify-stellar-sdk-parity.mjs

# 6. RISC Zero zkVM host/guest ELF execution tests (Linux x86_64 or WSL2 Ubuntu with rzup; no Docker needed)
cargo test --manifest-path zkvm/Cargo.toml

# 7. Stage 3 S-two STARK contract/WASM/attack tests (stable Rust) and prover B.1-B.5 seed-hiding tests (pinned nightly-2026-01-15)
cargo test --manifest-path stark/Cargo.toml
(cd stark/prover && cargo test --release)
```

> *Why `zkvm` is excluded from the root Cargo workspace:* `risc0-build` compiles the RISC-V guest ELF via `rzup` (Linux x86_64 / macOS arm64 only), so the root `Cargo.toml` excludes `zkvm` to keep `cargo test` portable on native Windows. On Linux/WSL2, `cargo test --manifest-path zkvm/Cargo.toml` executes both the pinned guest binary and a freshly compiled guest inside `risc0_zkvm::default_executor()` and verifies byte-for-byte journal parity with `pq_recovery_core::compute_recovery_journal` (while full STARK + Groth16 proving is additionally verified end-to-end on Testnet).

---

## Related Work

- Baldimtsi, Chalkias, Roy, Sedaghat — “Post-Quantum Readiness in EdDSA Chains” (IACR ePrint 2025/1368, https://eprint.iacr.org/2025/1368): the original proposal to use the EdDSA seed as a ZK witness to authorize a post-quantum key without changing address. Dormouse implements this idea for classic Stellar accounts.
- **Stellar Quantum Preparedness Plan & CAP-0087 (Protocol 30):** [Introducing the Quantum Preparedness Plan](https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan) and [Stellar's Quantum Preparedness Update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) — native Soroban host functions for FIPS 204 ML-DSA (`44`/`65`/`87`) signature verification (Stage 1) and the community design discussion on recovering dormant classic accounts.
- **[EIP-8425: secp256k1 Retirement and Account Recovery](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8425.md)** ([Ethereum Magicians discussion](https://ethereum-magicians.org/t/eip-8425-secp256k1-retirement-and-account-recovery/29770), Draft Core EIP by Liyi Guo): Proposes retiring protocol-validated `secp256k1` signatures and removing `ecRecover` at `SECP256K1_RETIREMENT_TIME`, while allowing unmigrated EOAs to install an ECDSA-disabled delegation (EIP-7851) via an EIP-8141 `RECOVER` frame (`0x08`, `222,728`-byte payload) carrying a **hash-based zero-knowledge proof** of the original 16–64 byte BIP-32 seed and derivation path.  
  - *How Dormouse differs:* EIP-8425 is a protocol-level Ethereum Core specification for `secp256k1`/BIP-32 EOAs assuming a native hash-based L1 proof verifier; **Dormouse** targets **Stellar Ed25519 classic accounts** (`pubkey == Ed25519_G * clamp(SHA-512(seed)[0..32])`) as a **deployed Soroban Protocol 30 application-layer reference registry** today (pre-Stage 2), binding FIPS 204 **ML-DSA-44** via CAP-87 (`ml_dsa_44_verify`) and currently wrapping RISC Zero STARK into a 260-byte BN254 Groth16 proof.
- **[SoundnessLabs/stellar-pq](https://github.com/SoundnessLabs/stellar-pq):** A Veridise-audited pure-Rust `no_std` Soroban smart account (`CustomAccountInterface`) and standalone verifier implementing **NIST Round-3 Falcon-512** (explicitly noting it is *not* FIPS 206 / FN-DSA yet) with two-step key rotation (`propose_key` / `accept_key` / `cancel_key` with proof-of-possession).  
  - *How Dormouse differs:* `stellar-pq` solves **proactive smart-account authorization** (`C...` contract accounts) using pure-WASM Falcon-512 for users who migrate before Q-Day; **Dormouse** solves **dormant classic account (`G...`) recovery** using a ZK proof of Ed25519 seed ownership (`SHA-512` preimage) paired with **Protocol 30 native CAP-87 ML-DSA-44** host verification. The two approaches are complementary. Their roadmap also plans proof-of-seed “proof-based signatures” for Stellar with a WHIR-based (hash-based, PQ) Soroban verifier; Dormouse is a working testnet prototype of that direction, but uses a Groth16/BN254 wrap that is not itself post-quantum.
- **Carlos de la Figuera ([quantumonstellar.aircade.xyz](https://quantumonstellar.aircade.xyz)):**
  - **"Verify a STARK on Stellar"**: a Soroban contract that verifies S-two proofs directly on-chain.
  - **"Recovery in one transaction"**: a STARK proof that the owner knows the Ed25519 seed, recording a new key on-chain, noting that the proof reveals the Ed25519 scalar (intended for after Ed25519 retirement) and that its seed hiding has not been reviewed.
  - *Dormouse STARK path properties:* shares the exact 196-byte canonical journal and CAP-87 ML-DSA-44 proof-of-possession check with Registry v2 (one recovery statement across two proof systems), publishes open code (`stark/`), and includes rerunnable seed-hiding (`stark/prover/src/blinding_tests.rs`) and full-AIR forged-proof tests (`stark/recovery/src/test.rs`).
- **[NethermindEth/stellar-risc0-verifier](https://github.com/NethermindEth/stellar-risc0-verifier):** Reference Soroban BN254 Groth16 verifier and versioned router architecture for RISC Zero receipts.
- **[RISC Zero zkVM](https://github.com/risc0/risc0):** RISC-V STARK zkVM (`v3.2.0`) with Groth16 shrink-wrap prover.

---

## License

Released under the [MIT License](./LICENSE). Copyright (c) 2026 Haseo (`Haseo97`).
