# Hash-Based Recovery Path: S-two Circle STARK (No Groth16)

> **Security & Hiding Notice:** The current STARK path (`stark/hidden/`, `v0002`) proves `encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey` inside the S-two Circle STARK circuit and reveals **neither the seed nor the Ed25519 private scalar** on-chain. Hiding is tested empirically (B.1–B.5 across all 592 trace columns), with **no formal zero-knowledge proof** and **no independent cryptographic review**. The security numbers below are our own rough count, not a formal soundness proof. Disposable Stellar Testnet accounts only.

---

## Current Scalar-Hiding Path (`stark/hidden/`, v0002)

### What Changed & Statement Proved

The earlier STARK path (`v0001`, documented below under [Earlier Version](#earlier-version-v0001-publishes-the-scalar)) proved only `clamp(SHA-512(seed)[0..32]) == scalar` inside the circuit and relied on passing `scalar` into `register_recovery` and calling Soroban's `ed25519_verify`. The current path moves the full Ed25519 base-point multiplication into the S-two AIR (`stark/hidden/`):

- **Statement:** `encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey`, bound to `context = SHA-256(canonical 196-byte journal)`.
- **Public inputs:** `ed25519_pubkey` (32 B) and `context` (32 B). `register_recovery` has 5 arguments (`ed25519_pubkey`, `ml_dsa_pubkey`, `ml_dsa_signature`, `journal`, `proof`) — **no `scalar` argument**.
- **No `ed25519_verify` host call:** None of the contracts in `stark/hidden/` call Soroban's `ed25519_verify`. In an [early sketch](https://github.com/orgs/stellar/discussions/2089#discussioncomment-20525354) (not a protocol decision), an SDF maintainer describes that a disabled signature scheme would also fail in the verify host functions, which the earlier version depends on.
- **Circuit summary** (full column layout, constraint degrees, and compile-time M31 bound assertions in [`stark/hidden/DESIGN.md`](../stark/hidden/DESIGN.md)):
  - `1,024` rows (`LOG_N_ROWS = 10`), `592` committed trace columns, `0` Merkle preprocessed columns (`852` sparse-Lagrange public columns evaluated on-chain at the OODS point by `StarkHiddenTableContract`), `2,135` constraints (total degree `<= 3`), `165` unconstrained blinding rows, `8` composition columns.
  - Channel domain tag `dormouse-pq/stark-recovery/v0002` + `CIRCUIT_CONSTANTS_DIGEST = 4130e255c3d229d69bbb3dac7bbfe3bda703a46977455771496c44b37e9565da` mixed before the first challenge.
  - Tested against RFC 8032 vectors, SEP-0005 Vector 1, `1,000` random seeds vs `ed25519-dalek`, `15 / 15` forged witnesses rejected, and a test shows for each of the 18 constraint groups that removing it lets a forged witness through.

### Parameters, Rough Security Count & Shrinkage Results

| Setting / Metric | Initial v0002 (`q=22, pow=16, l=1`) | Earlier v0002 (`s2-stark-hidden-b8_q21_p20_f3_l4-v2`) | Current v0002 (CPU-optimized, same proof system) |
|---|---:|---:|---:|
| PCS / FRI parameters | `log_blowup=8, q=22, pow=16, fold=3, last_deg=1` (`2` coeffs) | `log_blowup=8, q=21, pow=20, fold=3, last_deg=4` (`16` canonical coeffs) | Same (`log_blowup=8, q=21, pow=20, fold=3, last_deg=4`) |
| Proof size (20 random seeds) | `114,041–116,761 B` (med `115,305 B`) | `104,885–107,573 B` (med `106,741 B`) | `104,885–107,445 B` (med `106,421 B`) |
| Local real-WASM CPU (10 proofs) | `284.8M–286.7M` (med `286.1M`) | `273.0M–274.7M` (med `273.6M`; `274.5M` on copied fixtures) | **`230.1M–232.2M` (med `231.3M`)** |
| Local real-WASM memory (10 proofs) | `4.48M–4.50M B` | `4.34M–4.36M B` (med `4.36M B`) | `4.37M–4.39M B` (med `4.39M B`) |
| Proving time (20 seeds, WSL2 release) | med `5.36 s` / max `5.96 s` | med `6.15 s` / max `8.67 s` (grinding med `0.390 s` / max `2.422 s`) | med `6.47 s` / max `9.61 s` (grinding med `0.409 s` / max `3.217 s`) |
| Prover peak RSS | `1,308.3 MiB` | `1,307.1 MiB` | `~1.28 GiB` (unchanged prover) |
| Contract WASM sizes (table / verifier / recovery) | — | `75,974 B` / `116,879 B` / `17,381 B` | `101,428 B` / `122,499 B` / `17,381 B` |
| Rough security count (QM31, not a formal proof) | Query+PoW `99.11` bits; FRI `115.42`; batching `112.94`; min col/DEEP **`96.77` bits** | Query `79.33` + PoW `20.00` = **`99.33` bits**; FRI `116.00`; batching `112.94`; min col/DEEP **`96.77` bits** | Same (`99.33` query+PoW; min col/DEEP **`96.77` bits**) |

### Live Before/After Scalar-Exposure Comparison

Using one fresh disposable account (`GBZXMDZ62BAHRH5RY3ZNOKXMIQRYVO5SU5XK6FDJNI2XM4FOYGGZ3VNP`), we generated both bundles from one in-memory seed, submitted the earlier bundle to `CCVH7R24…XPUI` (publishing its scalar on purpose), submitted the new bundle to `CBQTJG5C…6SHU`, and ran `cd scripts && npm ci && npm run compare`:

```text
Account            GBZXMDZ62BAHRH5RY3ZNOKXMIQRYVO5SU5XK6FDJNI2XM4FOYGGZ3VNP (same in both transactions)
OLD  cf8f979232cee2c174760ec299e65ead69b5db7558db8f44ac2a3f20717f451e  scalar in arguments: YES    scalar * B == account key: YES
NEW  c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e  scalar in arguments: NO     searched 110148 bytes in 18 encodings: not found
     metadata      searched 470716 bytes: not found
Control            planted scalar found in 18/18 encodings
Result             the earlier transaction publishes the private scalar, the new one does not
Limit              this is a search, not a zero-knowledge proof; see the blinding tests
```

### CPU Optimization of the v0002 Contracts

The hidden verifier and table contracts were rewritten to do the same checks with less arithmetic.

| Variant (same 10 `step5-fixtures` proofs, real 3-contract WASM) | Verifier WASM | Table WASM | Min CPU | Median CPU | Max CPU | Change vs Baseline | Median Memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline (`opt-level = "z"`) | `116,879 B` | `75,974 B` | `273,325,199` | `274,546,101` | `275,387,487` | `0.00%` | `4,355,386 B` |
| Verifier only (Variant A, `"z"`) | `122,499 B` | `75,974 B` | `243,609,080` | `244,829,982` | `245,671,368` | **`-10.82%`** | `4,356,413 B` |
| Verifier and table (Variant B, `"z"`, selected) | `122,499 B` | `101,428 B` | `230,128,577` | `231,349,479` | `232,190,865` | **`-15.73%`** | `4,385,141 B` |

| Live Testnet `register_recovery` | Transaction | Declared CPU | TX Bytes | Actual Fee (stroops) |
|---|---|---:|---:|---:|
| Earlier v0002 (`GB6AWADH…`, `106,549 B` proof) | [`f3047125…12ec`](https://stellar.expert/explorer/testnet/tx/f3047125c979fc6060406184ba06e19064a89b8756e6d62d59443d7b943712ec) | `289,143,776` (`72.3%` of 400M) | `111,300` | `689,004` |
| Current v0002 (`GBZXMDZ6…`, `105,397 B` proof) | [`c1da86ba…0c16e`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) | `243,168,614` (`60.8%` of 400M) | `110,148` | `674,361` |

The two live transactions use different disposable accounts and proofs, and CPU varies a little with the proof. `stark_hidden_recovery.opt.wasm` stayed byte-identical (`17,381 B`, SHA-256 `abaaa985…f2b9`).

**What changed:**
- Added `stark/hidden/air/src/qm31_fast.rs` (exported in `stark/hidden/air/src/lib.rs`) with integer-only `QM31` kernels for 51x51 limb products (Karatsuba with late reduction) and table selection.
- Added two `AirField` hooks in `stark/hidden/air/src/constraints.rs` (the prover keeps the default formulas) and simplified `xor`, `ch`, and `maj` to algebraically equivalent polynomials with fewer products.
- Updated `stark/hidden/verifier/src/verifier_air.rs` to call the integer kernels and use a cheaper constraint accumulator.
- Updated `stark/hidden/table/src/lib.rs` to compute base-point limbs at compile time instead of unpacking them on every call.

**What did not change:** the proof format, the circuit, the parameters (`log_blowup=8, q=21, pow=20, fold=3, last_deg=4`), the domain tag (`dormouse-pq/stark-recovery/v0002`), the proof system ID (`s2-stark-hidden-b8_q21_p20_f3_l4-v2`), the prover, `StarkHiddenRecoveryContract`, `RecoveryPinContract`, and the error codes.

**How it was checked:**
- All 20 contract tests in `stark/hidden/` pass with `STARK_REQUIRE_WASM=1`, including `fold_conv51_matches_schoolbook`, `table_select_sums_matches_reference`, `test_biased_limbs_match_air_balanced_all_1536_entries`, 200 random one-byte proof flips, forged-proof and wrong-parameter rejections in real WASM, the 10-proof Gate 3 real-WASM benchmark, and the Recovery Pin WASM test.
- All 11 prover, circuit, and blinding tests in `stark/hidden/prover/` pass (`nightly-2026-01-15`).
- In checks run outside the repository before deployment, all `2,135` constraints at `300` random points and all `852` table columns at `100` random points gave the same values as the old code.
- Live on Testnet: `register_recovery`, re-bind demo, fresh proof simulation, and 5 negative attack simulations (`#2`, `#12`, `#13`) all passed as expected.

**Compiler settings for `stark-hidden-verifier` (`opt-level`):**

| Setting | Verifier WASM | Fits 131,072 B | Local Median CPU |
|---|---:|---|---:|
| `"z"` (selected) | `122,499 B` | yes | `231,349,479` |
| `"s"` | `176,089 B` | no | skipped |
| `2` | `192,591 B` | no | skipped |

**Limit:** this rewrites arithmetic in `stark/hidden/air`, `stark/hidden/verifier`, and `stark/hidden/table` and has not been independently reviewed.

### Current Deployment

Deployed on Stellar Testnet (Protocol 30) from reproducible `R:\` builds (`15` transactions total, real spend `1,091,736,787` stroops = `109.1736787 XLM`):

- `StarkHiddenTableContract`: `CBQ3Z4PPYK2HLQREVSWGHPNRI6GMURMXVY23EUT2NUWUMXSNW5ISD263` (`101,428 B`, `0` FP, SHA-256 `c2267f2e4762749d686fc1db20b9830c2bf784de3bed72214ac216471b9b544c`)
- `StarkHiddenVerifierContract`: `CBDFFO64NIK77M6Z43LCX32ZE42FCQAIBZZ5465IR7HA555AKJRSWD2O` (`122,499 B`, `0` FP, SHA-256 `aaf864820598f28bb2cdb05bdc812d040017544bc730014010211fd760eedb26`, `DataKey::Table = CBQ3Z4PP…D263`)
- `StarkHiddenRecoveryContract`: `CBQTJG5C2FFWKR32GED4TNCKD342VUTNIG5UGS67JKJBAZVC56R46SHU` (`17,381 B`, `0` FP, existing WASM SHA-256 `abaaa985f915c480dc7e1f5e13609c04f55f022371f74f988c9c28d6646bf2b9`, `get_config()`: `verifier = CBDFFO64…WD2O`, `network_id = cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472`, `registry_id = a0c95c617123278ea1f96aae6c7d699a10799eddce9f77facdf6f9a2eb093329`)
- `RecoveryPinContract` (for current v0002): `CBZNGOSBY4HWAPTZ37W62ZRLTSHQIPE6ZKQAC5E7ZPLCVHVIV3IKBDDK` (existing `8,278 B` WASM `d125fbad6ad779c3f5fadc01726b20c13d8140f131cc09d4b54d70acfa8d1a63`, `get_registry() = CBQTJG5C…6SHU`)
- Unspent demo bundle (`demo/stark-demo-bundle.json`, nonce `0`): `GALJO5VNDBTVMMCG7EIGVXOQ3AMRQOORLMYRBTPHHB7OWFWQW33CVIE7` (+ 3 spares in `demo/stark-spares/`, all `0` `scalar_hex`)

| # | Operation | Ledger | Declared CPU | TX Bytes | Max Fee (stroops) | Actual Fee (stroops) | TX Hash |
|---|---|---:|---:|---:|---:|---:|---|
| 1 | Upload `stark_hidden_table.opt.wasm` | `6,521,224` | `86,381,900` | `101,676` | `51,802,881` | `45,061,352` | [`31a80a5e…60f5`](https://stellar.expert/explorer/testnet/tx/31a80a5e89b3e737264fa962630008e2e0b5a925651327e6a46fe994ffad60f5) |
| 2 | Deploy `StarkHiddenTableContract` | `6,521,228` | `626,994` | `536` | `31,726` | `23,848` | [`f64d75d5…5710`](https://stellar.expert/explorer/testnet/tx/f64d75d55a61ad5ff64aad3ec72c3834647336e62f8eb07f04289bc1364d5710) |
| 3 | Upload `stark_hidden_verifier.opt.wasm` | `6,521,229` | `104,087,386` | `122,748` | `217,427,645` | `189,086,749` | [`fd50e557…5b5`](https://stellar.expert/explorer/testnet/tx/fd50e5574f9b6708b812f7ad7455fc3eaae3bf6abf0620c9e8c90fdc8efdb5b5) |
| 4 | Deploy `StarkHiddenVerifierContract` | `6,521,230` | `754,151` | `616` | `47,201` | `37,336` | [`7ccbb773…c9ad`](https://stellar.expert/explorer/testnet/tx/7ccbb7731314abb375dd445475f240bb45de270b44131f619f3691dd26fac9ad) |
| 5 | Deploy `StarkHiddenRecoveryContract` (existing WASM) | `6,521,231` | `951,692` | `696` | `88,977` | `73,704` | [`4bcee0fe…50b8`](https://stellar.expert/explorer/testnet/tx/4bcee0feba90d0600253aa95d7565d5eca6178d02893c15aaf1d908ccd7f50b8) |
| 6 | Deploy `RecoveryPinContract` (existing WASM) | `6,521,232` | `853,118` | `616` | `47,230` | `37,365` | [`2538475b…dd55`](https://stellar.expert/explorer/testnet/tx/2538475bff90c0bd90fa037175af0a5fd03e4c2ef59553012009d1ced268dd55) |
| 7 | Extend TTL: 6 deploy entries (`liveUntil=7,083,329`) | `6,521,249` | `0` | `472` | `979,962,320` | `852,139,129` | [`593bf84e…b24b0`](https://stellar.expert/explorer/testnet/tx/593bf84e49c6a56bdf2cee995b3af2cb135a6c7689ec210dde2184f0d20b24b0) |
| 8 | Comparison OLD `register_recovery` (`GBZXMDZ6…` on `CCVH…`) | `6,521,326` | `130,221,226` | `87,884` | `668,574` | `591,949` | [`cf8f9792…451e`](https://stellar.expert/explorer/testnet/tx/cf8f979232cee2c174760ec299e65ead69b5db7558db8f44ac2a3f20717f451e) |
| 9 | Live v0002 `register_recovery` (`GBZXMDZ6…`, `105,397 B` proof) | `6,521,328` | `243,168,614` | `110,148` | `755,842` | `674,361` | [`c1da86ba…0c16e`](https://stellar.expert/explorer/testnet/tx/c1da86ba8992f7c948c25eee4f866532030d0a4284a47c1197620c57e130c16e) |
| 10 | `pin` recorded account (`GBZXMDZ6…`) | `6,521,329` | `1,189,499` | `684` | `67,034` | `54,623` | [`f55f3054…5c22`](https://stellar.expert/explorer/testnet/tx/f55f30542ad21c8f9af4203711f036db4ff4f2136307b53b40b3c1461f505c22) |
| 11 | Extend TTL: `Binding`, `Nonce`, `Pin` (`GBZXMDZ6…`, `7,083,329`) | `6,521,330` | `0` | `540` | `1,676,619` | `1,454,001` | [`d74ec1cb…387a`](https://stellar.expert/explorer/testnet/tx/d74ec1cba83d897b180c9fed808adde81cdaef9d7250a5786a8ab0795867387a) |
| 12 | Re-bind demo: owner `register_recovery` nonce `0` (`GBVLTRE3…`) | `6,521,357` | `242,384,539` | `109,380` | `753,127` | `671,898` | [`02fb5f62…aba9`](https://stellar.expert/explorer/testnet/tx/02fb5f6220f2894081832a730aa98749c63d9d9e8109ad1e5f1f26016228aba9) |
| 13 | Re-bind demo: `pin` (`GBVLTRE3…`) | `6,521,358` | `1,189,499` | `684` | `66,945` | `54,546` | [`5271bf6f…6ca8`](https://stellar.expert/explorer/testnet/tx/5271bf6f8ae96aaef328539e6a5b5aa4d138005192f3467cf28df95b3b156ca8) |
| 14 | Re-bind demo: second `register_recovery` nonce `1` (`GBVLTRE3…`) | `6,521,359` | `243,625,430` | `110,660` | `353,214` | `324,318` | [`846d9d49…5d5f`](https://stellar.expert/explorer/testnet/tx/846d9d497bbcbc18f0fd5669622815060448d19c39df4cb30eab56b3ee3e5d5f) |
| 15 | Re-bind demo: extend TTL (`GBVLTRE3…`, `liveUntil=7,083,330`) | `6,521,361` | `0` | `540` | `1,673,862` | `1,451,608` | [`fb293a2b…69c8`](https://stellar.expert/explorer/testnet/tx/fb293a2b61737b91ae671b70c72a804e62dc132df6dd92d8dcbf43a7e98069c8) |

- **Live simulations (`GBZXMDZ6…` & `GBVLTRE3…`):**
  - Fresh random proof read-only simulation on `CBQTJG5C…6SHU` (`108,085 B` proof): PASS, `245,609,395` CPU (`61.4%`), `112,764 B` before signing.
  - Recorded account (`GBZXMDZ6…3VNP`, `ml_dsa_pk_hash = 28b96cee…c4d8`): `verify_bound_signature` valid `true` (`2,342,519` CPU) / tampered CAP-87 trap; pin `status = Pinned`; `verify_pinned_signature` valid `true` (`2,982,965` CPU) / tampered CAP-87 trap.
  - Attack simulations on `CBQTJG5C…6SHU`: v0001 proof -> `#2`, 1-byte changed proof -> `#2`, proof for another account -> `#2`, repeated nonce `0` -> `#13`, bundle made for `CDXCOYVI…PNFP` -> `#12`.
  - Re-bind demo (`GBVLTRE3G3B6MSGDT5BYJMUMZQWIM2XK5XTZFCMGFHHWFG3JIDN5DPQY`): key 1 (`fcd3c676…3ac6`) pinned at nonce `0`, replaced by key 2 (`a264aea2…f389`) at nonce `1`; `verify_bound_signature` key 2 -> `true` (`2,342,519` CPU); pin `status = Rebound`; `verify_pinned_signature` returns `#6` for both key 1 and key 2.
- **Known limits (v0002):** No formal ZK proof and no independent review; B.2/B.3 rank checks cover all `592` committed trace columns (`+65` minimum free-cell margin at `q = 21`) and do not cover the `8` composition columns; rough security count inherits S-two commit `d5a6afa9`'s whitepaper caveat on non-squaring-consistent query sampling; `stark/hidden/verifier/src/soroban_keccak.rs` is adapted from S-two under Apache-2.0; disposable Testnet accounts only; recovering a real classic account requires a protocol change.

### Earlier v0002 Deployment (before the CPU optimization)

These contracts remain live on Testnet with TTL extended past `7,083,268`.

- `StarkHiddenTableContract`: `CAYYLAL6NEO2FBYJSOD3G5KJS74MNBHHHE4N4GSQLSONZYFJ6U3ZNIQN` (`75,974 B`, `0` FP, SHA-256 `e0c45dbf803d7651a929578bc3d2875ef92cfbd13bc007b4042b6ebe9abb1bec`)
- `StarkHiddenVerifierContract`: `CC7ZV4OAZNH623VN3OVXZBKSX4YILSYUTHOQIQEDOTRAGOUTON7ZP2BV` (`116,879 B`, `0` FP, SHA-256 `415ecb8d58eb35a4066ef7fdf78ab245c0d8f3fe1ebae40d5f6820b515d3f1f9`, `DataKey::Table = CAYYLAL6…NIQN`)
- `StarkHiddenRecoveryContract`: `CDXCOYVIDJQ3NG32XINMOGKZHR2ORFYCGBATFBXLCHVDJRYTV34TPNFP` (`17,381 B`, `0` FP, SHA-256 `abaaa985f915c480dc7e1f5e13609c04f55f022371f74f988c9c28d6646bf2b9`, `verifier = CC7ZV4OA…P2BV`, `network_id = cee0302d…cd472`, `registry_id = c6fca04a33b93ca34f43ded69fdf67f5821ec6495cb1312a8254adcc972c6049`)
- `RecoveryPinContract` (for earlier v0002): `CABNVYSURDGENYXGCTCW5VUPYI67LHHJNXF3FNCEBXMC3ZVIZC5QJO26` (existing `8,278 B` WASM `d125fbad6ad779c3f5fadc01726b20c13d8140f131cc09d4b54d70acfa8d1a63`, `get_registry() = CDXCOYVI…PNFP`)
- Earlier before/after comparison account (`GB6AWADHOGNVWOI3JFDDVASFUUKMUT4TI5OAKP7MCZZG7GJBYCOUODNQ`): OLD `974c0c790843abc41edba5bc6065b12bbe43ad9a0210edca3226500c0ee79ddf` (`scalar` in arguments: YES, `scalar * B == account key`: YES) vs NEW `f3047125c979fc6060406184ba06e19064a89b8756e6d62d59443d7b943712ec` (`scalar` in arguments: NO; searched `111,300` envelope bytes in 18 encodings and `475,324` metadata bytes: not found; control `18/18`). Its comparison can be repeated with `npm run compare` at commit `1b4bc16`.
- Earlier re-bind demo account: `GAORTQWA4DCBFAGCKEPFHHQDHST5SX43FEOFYI4PHM67DCXFP4VJ24J5` (recorded on `CDXCOYVI…PNFP` / `CABNVYSU…JO26`, rows 13–16 below).
- Earlier unspent demo bundle (`GDLDELPGFEH73PGCDYQK3VY6JD3FXN2KYUJCKV6RYGUTK45ZQ2CKRLDY`) and 3 spares were replaced in `demo/` by bundles for `CBQTJG5C…6SHU`; the earlier files remain in Git history at commit `1b4bc16`.

| # | Operation | Ledger | Declared CPU | TX Bytes | Proposed Fee (stroops) | Actual Fee (stroops) | TX Hash |
|---|---|---:|---:|---:|---:|---:|---|
| 1 | Upload `stark_hidden_table.opt.wasm` | `6,519,013` | `64,975,490` | `76,208` | `52,460,059` | `45,628,112` | [`dfb7f41c…476f`](https://stellar.expert/explorer/testnet/tx/dfb7f41c6987e35460cec8483e3d1f5dcaa113ffa4f9765524bf320188ec476f) |
| 2 | Deploy `StarkHiddenTableContract` | `6,519,040` | `597,203` | `516` | `31,511` | `23,623` | [`8697cc5b…c867`](https://stellar.expert/explorer/testnet/tx/8697cc5be48dd8ab9b6a9daf5b1908a929b39b38a2a68a5b05fb3ef6870dc867) |
| 3 | Upload `stark_hidden_verifier.opt.wasm` | `6,519,042` | `99,362,869` | `117,112` | `206,149,287` | `179,278,416` | [`af1977c3…fc7f`](https://stellar.expert/explorer/testnet/tx/af1977c3d582755455271bd29afbd68504e307ce4ae171dc7046c51422edfc7f) |
| 4 | Deploy `StarkHiddenVerifierContract` | `6,519,044` | `751,681` | `600` | `46,905` | `37,042` | [`8d61c4eb…f2b8`](https://stellar.expert/explorer/testnet/tx/8d61c4eb2f263082bf3a6e0923f258a4e8e6a0e1c5e9c214502f69d6e255f2b8) |
| 5 | Upload `stark_hidden_recovery.opt.wasm` | `6,519,046` | `15,719,076` | `17,616` | `22,089,980` | `19,208,606` | [`e1b4cd79…eba4`](https://stellar.expert/explorer/testnet/tx/e1b4cd79b90be7ef0d85fd2cb59a397bb8d85a73cabbf558c6b6c2d4e415eba4) |
| 6 | Deploy `StarkHiddenRecoveryContract` | `6,519,048` | `951,692` | `680` | `88,353` | `73,126` | [`af9b336e…571b`](https://stellar.expert/explorer/testnet/tx/af9b336e3c252daf6214188c42cd7e5d0f5ecc2564c649c6b641a0351143571b) |
| 7 | Deploy `RecoveryPinContract` (v0002) | `6,519,050` | `853,118` | `600` | `46,935` | `37,072` | [`07fdfc2c…1e48`](https://stellar.expert/explorer/testnet/tx/07fdfc2c76c0a95deae72462797f89f4561029ce292cf0deb4ae3c59c4f71e48) |
| 8 | Extend TTL: 7 deploy entries (`liveUntil=7,083,322`) | `6,519,067` | `0` | `508` | `1,027,171,459` | `893,190,646` | [`45a2b862…8b7c`](https://stellar.expert/explorer/testnet/tx/45a2b8623ee51c0210241e0f857a7fd5d6f1b23388a9d34023fdeda5da988b7c) |
| 9 | Comparison OLD `register_recovery` (`GB6AWADH…` on `CCVH…`) | `6,519,108` | `130,329,615` | `87,884` | `666,694` | `590,319` | [`974c0c79…9ddf`](https://stellar.expert/explorer/testnet/tx/974c0c790843abc41edba5bc6065b12bbe43ad9a0210edca3226500c0ee79ddf) |
| 10 | Live v0002 `register_recovery` (`GB6AWADH…`, `106,549 B` proof) | `6,519,110` | `289,143,776` | `111,300` | `770,485` | `689,004` | [`f3047125…12ec`](https://stellar.expert/explorer/testnet/tx/f3047125c979fc6060406184ba06e19064a89b8756e6d62d59443d7b943712ec) |
| 11 | `pin` recorded account (`GB6AWADH…`) | `6,519,124` | `1,189,349` | `684` | `66,768` | `54,392` | [`b783b9e3…9f8`](https://stellar.expert/explorer/testnet/tx/b783b9e36f29480dc9d58226973a1761c84aa507a31807601e2b685c9cdff9f8) |
| 12 | Extend TTL: `Binding`, `Nonce`, `Pin` (`GB6AWADH…`, `7,083,321`) | `6,519,126` | `0` | `540` | `1,676,979` | `1,454,314` | [`0af5b854…22a9`](https://stellar.expert/explorer/testnet/tx/0af5b85408fdbc1b71761329e4cf44d3152caba014fe4171816c08a94c1a22a9) |
| 13 | Re-bind demo: owner `register_recovery` nonce `0` (`GAORTQWA…`) | `6,519,421` | `289,516,225` | `111,812` | `774,158` | `692,261` | [`44b3c0f6…5686`](https://stellar.expert/explorer/testnet/tx/44b3c0f61d10fe14d4b9236375c8ae5cc35e0bb41da7c1d15841ee5c39135686) |
| 14 | Re-bind demo: `pin` (`GAORTQWA…`) | `6,519,424` | `1,189,349` | `684` | `67,093` | `54,674` | [`a598b388…9cf0cd`](https://stellar.expert/explorer/testnet/tx/a598b3889c52d955152a009181ba6503219d4c80337f2d020d7cfc43429cf0cd) |
| 15 | Re-bind demo: second `register_recovery` nonce `1` (`GAORTQWA…`) | `6,519,426` | `289,999,357` | `112,196` | `370,809` | `341,577` | [`620be75d…36b0`](https://stellar.expert/explorer/testnet/tx/620be75dbb73ad5b1cbc24eb2dba88bab6040219b95e7e01720116ae6de836b0) |
| 16 | Re-bind demo: extend TTL (`GAORTQWA…`, `liveUntil=7,083,321`) | `6,519,429` | `0` | `540` | `1,688,219` | `1,464,088` | [`14233577…320`](https://stellar.expert/explorer/testnet/tx/14233577b7ad19feb7935fd6fb1f8fce97df0a44be6a8a9272a53ef0f0c3d320) |

- **Live simulations (`GB6AWADH…` & `GAORTQWA…`):** `verify_bound_signature` valid `true` (`2,342,519` CPU) / tampered CAP-87 trap; `GB6AWADH…` pin `status = Pinned`, `verify_pinned_signature` valid `true` (`2,982,237` CPU) / tampered CAP-87 trap; `GAORTQWA…` pin `status = Rebound`, `verify_pinned_signature` returns `#6` for both key 1 (`98e1f229…`) and key 2 (`1b779489…`); live attack simulations on `CDXCOYVI…PNFP`: old v0001 proof -> `#2`, 1-byte changed proof -> `#2`, foreign account proof -> `#2`, repeated nonce `0` -> `#13`.

---

## Earlier Version (v0001, publishes the scalar)

> **Scalar Disclosure Warning (Earlier v0001 Version):** The earlier STARK recovery path below (`stark/`, `CCVH7R24…XPUI`) reveals the Ed25519 `scalar` (the clamped Ed25519 private key) on-chain. It is kept in the repository for reference and for the before/after comparison only; new bundles use `stark/hidden/` (`v0002`) above.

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

Outside `stark/vendor/`, `stark/verifier/src/soroban_keccak.rs` and `stark/hidden/verifier/src/soroban_keccak.rs` are adapted from `core/channel/keccak256.rs` and `core/vcs_lifted/keccak256_merkle.rs` of the same commit, and use the Soroban host function for Keccak-256. In `stark/hidden/prover/src/air_component.rs`, `subdomain_eval_domain` and the `ComponentProver` impl are adapted from `crates/constraint-framework/src/prover/component_prover.rs` of the same commit. All three stay under the Apache License 2.0.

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
- Earlier unspent demo bundle (`GARSZPKGGWLLCSBEG3XV5J3MY5DTVCNZZGIJS2WTFA7OXI36Z5S33GUX`, nonce `0`) and 3 earlier spares: replaced in `demo/stark-demo-bundle.json` and `demo/stark-spares/` by `v0002` bundles; the earlier files remain in Git history at commit `5669c5e`.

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

Without the built WASMs, the fetched Recovery Pin WASM, and (for `stark/hidden`) the generated `step5-fixtures`, the two real-WASM tests in each workspace are skipped, and this is also the case in GitHub CI.

```bash
# 1. Scalar-hiding STARK contract tests (20 tests: 4 air, 2 table, 14 recovery incl. 200 1-byte flips,
#    v0001/prev-params/pow16/15-17-coeff/mutated-coeff rejections, Gate 3 real-WASM, Recovery Pin WASM)
cargo test --manifest-path stark/hidden/Cargo.toml -- --nocapture

# Optional: build and optimize all three hidden contracts, fetch the Recovery Pin WASM,
# generate the step5 fixtures, and enforce the two real-WASM tests
stellar contract build --manifest-path stark/hidden/table/Cargo.toml
stellar contract build --manifest-path stark/hidden/verifier/Cargo.toml
stellar contract build --manifest-path stark/hidden/recovery/Cargo.toml
stellar contract optimize --wasm stark/hidden/target/wasm32v1-none/release/stark_hidden_table.wasm --wasm-out stark/hidden/target/wasm32v1-none/release/stark_hidden_table.opt.wasm
stellar contract optimize --wasm stark/hidden/target/wasm32v1-none/release/stark_hidden_verifier.wasm --wasm-out stark/hidden/target/wasm32v1-none/release/stark_hidden_verifier.opt.wasm
stellar contract optimize --wasm stark/hidden/target/wasm32v1-none/release/stark_hidden_recovery.wasm --wasm-out stark/hidden/target/wasm32v1-none/release/stark_hidden_recovery.opt.wasm
stellar contract fetch --id CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD --network testnet --out-file stark/hidden/target/wasm32v1-none/release/recovery_pin.wasm
(cd stark/hidden/prover && cargo run --release -- --gen-step5-fixtures ../target/step5-fixtures CBNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFU7WI)
STARK_REQUIRE_WASM=1 cargo test --manifest-path stark/hidden/Cargo.toml -- --nocapture

# 2. Scalar-hiding prover, circuit & blinding tests (11 tests: RFC 8032 + SEP-0005 + 1,000 seeds,
#    15 forged witnesses, 18-group constraint removal, B.1-B.5 across 592 cols, 20-proof Gate 2) — nightly-2026-01-15
(cd stark/hidden/prover && cargo test --release -- --nocapture)

# 3. Earlier v0001 STARK contract tests (22 recovery + 1 verifier + 65 stwo + 9 doc-tests) & prover B.1-B.5 (4 tests)
cargo test --manifest-path stark/Cargo.toml -- --nocapture
(cd stark/prover && cargo test --release -- --nocapture)

# Optional: build both earlier WASMs, fetch the deployed Recovery Pin WASM, and enforce the two real-WASM tests
stellar contract build --manifest-path stark/verifier/Cargo.toml --out-dir stark/target/wasm-out
stellar contract build --manifest-path stark/recovery/Cargo.toml --out-dir stark/target/wasm-out
stellar contract fetch --id CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD --network testnet --out-file stark/target/wasm-out/recovery_pin.wasm
STARK_REQUIRE_WASM=1 cargo test --manifest-path stark/Cargo.toml -- --nocapture

# 4. Generate a disposable Testnet scalar-hiding STARK bundle locally (~6-10 s after initial build)
node scripts/prove-recovery.mjs --stark --random-demo --out my-stark-bundle.json

# 5. Run full offline suite including both STARK paths (9 groups)
./check.sh --with-stark

# 6. Verify all 149 live Testnet claims (current STARK, earlier v0002 STARK, earlier v0001 STARK, Registry v2, pins, example app, 56 TTLs)
cd scripts && npm ci && npm run verify

# 7. Run the live before/after scalar-exposure comparison on Testnet (plus 8 offline tests in npm test)
cd scripts && npm ci && npm run compare

# 8. Run the owner-against-thief demo on Testnet (builds the prover if needed, simulation only, plus 12 offline tests in npm test)
cd scripts && npm ci && npm run demo:stark
```

### Reproducing the deployed v0002 WASM hashes

The optional commands above are for tests. They produce smaller files with other hashes, because `stellar contract build` uses other build settings. The deployed files were built on Windows with the commands below, Rust stable `1.100.1` (`rustc 1.100.1 (20ddd0171 2026-11-25)`), and Stellar CLI `30.1.0`. The verifier WASM hash depends on the folder path of the repository clone, so mapping the repository root to a fixed drive letter (`R:`) is needed to reproduce the exact bytes from any folder. For the same reason, building the earlier v0002 verifier in another folder gave the same size (`116,879 B`) with another hash (`1fe62020d56e89e3d057c8d2678c43a326e474c4630fe305acfad08e4136b5f7` instead of `415ecb8d58eb35a4066ef7fdf78ab245c0d8f3fe1ebae40d5f6820b515d3f1f9`). We have not checked whether another operating system gives the same bytes.

```powershell
subst R: (Get-Location).Path
Push-Location R:\
$env:CARGO_BUILD_RUSTFLAGS="--remap-path-prefix=$HOME\.cargo\registry\src="
$env:STELLAR_CLI_VERSION='30.1.0'
$env:SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2='1'
cargo rustc --manifest-path stark\hidden\table\Cargo.toml --crate-type=cdylib --target=wasm32v1-none --release
cargo rustc --manifest-path stark\hidden\verifier\Cargo.toml --crate-type=cdylib --target=wasm32v1-none --release
cargo rustc --manifest-path stark\hidden\recovery\Cargo.toml --crate-type=cdylib --target=wasm32v1-none --release
$w='stark\hidden\target\wasm32v1-none\release'
stellar contract optimize --wasm "$w\stark_hidden_table.wasm" --wasm-out "$w\stark_hidden_table.opt.wasm"
stellar contract optimize --wasm "$w\stark_hidden_verifier.wasm" --wasm-out "$w\stark_hidden_verifier.opt.wasm"
stellar contract optimize --wasm "$w\stark_hidden_recovery.wasm" --wasm-out "$w\stark_hidden_recovery.opt.wasm"
Get-FileHash "$w\stark_hidden_table.opt.wasm", "$w\stark_hidden_verifier.opt.wasm", "$w\stark_hidden_recovery.opt.wasm" -Algorithm SHA256
Pop-Location
subst R: /D
```

Expected SHA-256 values (matching the current deployed Testnet WASMs):
- `stark_hidden_table.opt.wasm` (`101,428 B`): `c2267f2e4762749d686fc1db20b9830c2bf784de3bed72214ac216471b9b544c`
- `stark_hidden_verifier.opt.wasm` (`122,499 B`): `aaf864820598f28bb2cdb05bdc812d040017544bc730014010211fd760eedb26`
- `stark_hidden_recovery.opt.wasm` (`17,381 B`): `abaaa985f915c480dc7e1f5e13609c04f55f022371f74f988c9c28d6646bf2b9`

---

## 7. Prior Art

Carlos de la Figuera built and deployed a similar S-two STARK recovery path on Stellar Testnet, documented on https://quantumonstellar.aircade.xyz:
- **"Verify a STARK on Stellar"**: a Soroban contract verifying S-two proofs directly on-chain.
- **"Recovery in one transaction"**: a STARK proof of Ed25519 seed knowledge that binds a new key on-chain, noting that the proof reveals the scalar (for after Ed25519 is retired) and that its seed hiding has not been reviewed.

Factual properties of Dormouse's STARK path:
- The proof covers the whole way from the seed to the account key, so the transaction contains neither the seed nor the Ed25519 private scalar.
- Shares the exact 196-byte canonical journal and CAP-87 ML-DSA-44 proof-of-possession check with Registry v2, so one recovery statement can be proven with either proof system.
- Open code in this repository (`stark/hidden/`, with the earlier v0001 prototype kept in `stark/`).
- Rerunnable blinding tests (`stark/hidden/prover/src/blinding_tests.rs`), forged-witness tests (`stark/hidden/prover/src/circuit_tests.rs`), and forged-proof tests (`stark/hidden/recovery/src/test.rs`). Hiding is tested, with no formal zero-knowledge proof and no independent review.
