# Dormouse Scalar-Hiding Circle STARK Circuit Design (`v0002`)

## 1. Statement & Public Inputs

The circuit proves knowledge of a private 32-byte Ed25519 seed `seed` such that:

```
encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey
```

- **Public inputs:**
  - `ed25519_pubkey` (32 bytes; verifier rejects non-canonical `y >= q = 2^255 - 19` up front)
  - `context = SHA-256(canonical 196-byte journal)` (32 bytes)
- **Private witnesses (never published on-chain):**
  - `seed` (32 bytes), SHA-512 intermediate state, clamped `scalar` (255 bits), signed base-16 digits, table selections, all intermediate curve coordinates, and canonical `x`.
- **Transcript domain separation:**
  Before the first commitment challenge, the Fiat-Shamir channel absorbs:
  1. `DOMAIN_TAG_V2 = b"dormouse-pq/stark-recovery/v0002"` (32 bytes)
  2. `CIRCUIT_CONSTANTS_DIGEST` (32-byte SHA-256 of `ed25519_table.bin`, SHA-512 IV/K, and layout constants)
  3. `ed25519_pubkey` (32 bytes)
  4. `context` (32 bytes)
  5. `PcsConfig::mix_into(channel)` (`pow_bits = 20`, `log_blowup = 8`, `n_queries = 21`, `fold_step = 3`, `log_last_layer_degree_bound = 4`, `min_lifting_log_size = 0`; FRI folds `10 -> 7 -> 4`, 1 first layer + 1 inner layer + 16 canonical last-layer QM31 coefficients).

## 2. Trace Geometry (`N = 1,024` rows, `592` committed columns, `0` preprocessed Merkle columns)

- **Domain:** `CanonicCoset::new(10)` (`N_ROWS = 1024`).
- **Max constraint degree:** **3** (including public selector/table polynomials, each degree 1). `COMPOSITION_LOG_SPLIT = 1`, so `max_constraint_log_degree_bound = 11` and composition polynomial splits into 8 base columns of log-size 10.
- **Public columns (852 total, evaluated on-chain by `stark-hidden-table` via sparse Lagrange sum — no preprocessed Merkle tree):**
  - `0..16`: SHA-512 selectors and constants (`is_init`, `is_round`, `is_sched`, `is_pad`, `fin0..3`, `k0..3`, `m0..3`).
  - `16..36`: Ed25519 schedule selectors (20 cols): `is_win0_start`, `is_win_last`, `is_nibble_unpack`, `is_mul_phase[0..12]`, `is_sc_hold`, `is_nib_shift`, `is_final_x_lo`, `is_final_x_hi`, `is_final_y`.
  - `36..444`: `T_a[0..8][0..51]` (408 cols): balanced 5-bit limbs of `t2d` on phase 0, `ymx` on phase 2, `ypx` on phase 4.
  - `444..852`: `T_b[0..8][0..51]` (408 cols): `0` on phase 0, `ypx` on phase 2, `ymx` on phase 4.

### Row Allocation (`859` active rows, `165` free blinding rows)

| Rows | Count | Purpose |
|---|---:|---|
| `0..=3` | 4 | SHA-512 initial IV (`a = IV[3..0]`, `e = IV[7..4]`) |
| `4..=83` | 80 | SHA-512 compression rounds `t = 0..79` (`is_pad` on `8..=19`, `is_sched` on `20..=83`) |
| `84..=87` | 4 | SHA-512 final additions (`H3, H2, H1, H0`), capture clamped `sc[0..16]`, unpack initial `sc[0]` into `nib[0..4]` on row `87` |
| `88..=855` | 768 | Ed25519 scalar multiplication: 64 windows (`k = 0..63`) × 12 rows/window (6 affine complete twisted Edwards field multiplications × 2 rows/mul) |
| `856` | 1 | `is_final_x_lo`: canonical `x` low 27 limbs (`0..27`), parity bit `== pk_sign`, `xc[0] >= 13` flag `b0`, integer carry check `x + q_neg_x * q == x_canon` (triplets `0..8`) |
| `857` | 1 | `is_final_x_hi`: canonical `x` high 24 limbs (`27..51`), carry check (triplets `9..16`, `c_16 == 0`), strict `< q` non-zero gap inverse check |
| `858` | 1 | `is_final_y`: integer carry check `y + q_neg_y * q == pk_y` across all 17 triplets (`c_16 == 0`) |
| `859..=1023` | 165 | Pure random blinding rows (no active constraints; `rho` blinds SHA-512 aux columns) |

### Committed Trace Columns (`592` columns total)

| Cols | Count | Mask offsets | SHA-512 role (`0..=87`) | Ed25519 role (`88..=858`) |
|---|---:|---|---|---|
| `0..64` | 64 | `[0, -1, -2, -3]` | `a_bits[0..64]` | `out_bits[0..64]` (reused) |
| `64..128` | 64 | `[0, -1, -2, -3]` | `e_bits[0..64]` | `out_bits[64..128]` (reused) |
| `128..192` | 64 | `[0, -2, -15]` | `w_bits[0..64]` | `out_bits[128..135]`, `carry_bits[0..57]` (reused) |
| `192..196` | 4 | `[0, -4]` | `al[0..4]` | `carry_bits[57..61]` (reused) |
| `196..200` | 4 | `[0, -4]` | `el[0..4]` | `carry_bits[61..65]` (reused) |
| `200..204` | 4 | `[0, -7, -16]` | `wl[0..4]` | `carry_bits[65..69]` (reused) |
| `204..236` | 32 | `[0]` | `ca[12], ce[12], cw[8]` | `carry_bits[69..101]` (reused) |
| `236..248` | 12 | `[0]` | `s0a_maj[4], s1e[4], ss_w[4]` | blinded via `(1 - gate) * rho` |
| `248..260` | 12 | `[0]` | `rho_s0a[4], rho_s1e[4], rho_ssw[4]` | free random blinding |
| `260..295` | 35 | `[0]` | free (`279..295` unpack `sc[0]` on row 87) | `carry_bits[101..135]` on `lo`; `279..295` unpack `sc[0]` on `is_nibble_unpack` (`hi` rows) |
| `295..346` | 51 | `[0, -1]` | free | `x[0..51]` (balanced signed 5-bit limbs in `[-16, +15]`) |
| `346..397` | 51 | `[0, -1]` | free | `y[0..51]` (balanced signed 5-bit limbs in `[-16, +15]`) |
| `397..448` | 51 | `[0, -1]` | free | `t[0..51]` (balanced signed 5-bit limbs in `[-16, +15]`) |
| `448..499` | 51 | `[0, -1]` | free | `U[0..51]` (selected table operand / `y_new` temp) |
| `499..550` | 51 | `[0, -1]` | free | `V[0..51]` (`C` / `A` temp / `x_canon` on rows `856..=857`) |
| `550..566` | 16 | `[0, -1]` | `sc[0..16]` captured on `84..=87` | shifted left by 1 limb every 4 windows (`is_nibble_unpack` on `r > 87`) |
| `566..570` | 4 | `[0, -1]` | `nib[0..4]` loaded on `87` | shifted right by 1 nibble each window (`u_k = nib[0]`) |
| `570..586` | 16 | `[0, -1]` | free | `pos[0..8], neg[0..8]` signed-digit one-hot selectors (held phases `0..=5`) |
| `586..592` | 6 | `[0, -1]` (`dc` `[0]`) | free | `dc`, `dc_next`, `c_link`, `c_wrap`, `s_gap_lo`, `b0_hold` |

## 3. Windowed Ed25519 Scalar Multiplication & Complete Twisted Edwards Law

### Clamped Scalar Recoding (`w = 4`, 64 windows, zero 65th window)
Clamping forces `b_0 = b_1 = b_2 = 0`, `b_254 = 1`, `b_255 = 0`. Thus the 64 unsigned 4-bit nibbles `u_0..u_63` satisfy `u_0 in {0, 8}` and `u_63 in {4, 5, 6, 7}`. With carries `c_0 = 0`, `c_k in {0, 1}`, and `c_64 = 0`:
```
u_k + c_k == d_k + 16 * c_{k+1},   d_k = sum_{j=1..8} j * (pos_j - neg_j) in [-8, +8]
```
Since `u_63 + c_63 in {4, 5, 6, 7, 8}`, `c_64 = 0` always holds. Summing `d_k * 16^k` telescopes identically to `sum u_k * 16^k = s`.

### Complete Affine Twisted Edwards Addition (`a = -1`, 6 field multiplications per window)
Starting from the neutral element `(x, y, t) = (0, 1, 0)` (enforced at `is_win0_start`, row 88), each window adds `Q = d_k * 16^k * B` (`(0, 1, 0)` when `d_k = 0`) using the complete affine law over `F_q`:
1. **Phases `0..=1` (`mul 1`):** `U = t_2` (`±2*d*x_2*y_2`, `0` if `d_k = 0`), `V = t * U` (`C`).
2. **Phases `2..=3` (`mul 2`):** `t <- V` (`C`), `U = y_2 - x_2` (`y_2 + x_2` if `d_k < 0`, `1` if `d_k = 0`), `V = (y - x) * U` (`A`).
3. **Phases `4..=5` (`mul 3`):** `x <- x + y`, `U = y_2 + x_2` (`y_2 - x_2` if `d_k < 0`, `1` if `d_k = 0`), `y = x * U` (`B`).
4. **Phases `6..=7` (`mul 4`):** witness `x` (`x_new`), prove `x * (2 + t) == y - V` (`x_new * (2 + C) = B - A`).
5. **Phases `8..=9` (`mul 5`):** witness `U` (`y_new`), prove `U * (2 - t) == y + V` (`y_new * (2 - C) = B + A`).
6. **Phases `10..=11` (`mul 6`):** `y <- U` (`y_new`), prove `t = x * y` (`t_new = x_new * y_new`).

Because `d = -121665/121666` is non-square in `F_q`, `2 ± C = 2*(1 ± d*x_1*x_2*y_1*y_2) != 0` holds unconditionally for all points on Ed25519 (including neutral element, doubling, and negation).

## 4. Field Arithmetic Modulo `q = 2^255 - 19` and M31 Non-Wrap Bounds

Every register holds 51 balanced signed 5-bit limbs `l_i in [-16, +15]` (`u5 - 16`, range-checked via 5 boolean bits). Every residue class in `F_q` has a 51-limb balanced representation because `[-16*(2^255-1)/31, +15*(2^255-1)/31]` spans `2^255 > q`.

For `P * Q ≡ R (mod q)` using `2^255 ≡ 19 (mod q)`:
- Limb convolution: `S_k = sum_{i+j=k} P_i Q_j + 19 * sum_{i+j=k+51} P_i Q_j` (`0 <= k < 51`).
- Triplet grouping (17 triplets of 3 limbs, base `32^3 = 32,768`):
  `T_m = S_{3m} + 32*S_{3m+1} + 1024*S_{3m+2}` (`0 <= m < 17`).
- Carry equation (checked over `Z`, embedded in M31 `P = 2^31 - 1 = 2,147,483,647`):
  - `m = 0`: `T_0 + 19 * c_16 - R_triplet_0 - 32768 * c_0 == 0`
  - `m > 0`: `T_m + c_{m-1} - R_triplet_m - 32768 * c_m == 0`
  Each `c_m` is range-checked as a 15-bit signed integer `c_m = u15 - 16384 in [-16384, +16383]`.

### Worst-Case Adversarial M31 Non-Wrap Proof (enforced by compile-time `const` assertions in `air/src/bounds.rs`)

Across all 6 multiplications, the maximum operand limb magnitudes are:
- `mul 3`: `|P_i| = |x_old + y_old| <= 32`, `|Q_j| <= 16` -> `|P_i * Q_j| <= 512`.
- `mul 4`: `|P_i| <= 16`, `|Q_0| = |2 + t_0| <= 17`, `|Q_{j>0}| <= 16` -> `|P_i * Q_j| <= 272`.
- `mul 5`: `|P_i| <= 16`, `|Q_0| = |2 - t_0| <= 18`, `|Q_{j>0}| <= 16` -> `|P_i * Q_j| <= 288`.
- `mul 1, 2, 6`: `|P_i| <= 31`, `|Q_j| <= 16` -> `|P_i * Q_j| <= 496`.

Worst-case triplet (`m = 0`, `mul 3`):
- `|S_0| <= (1 + 19*50) * 512 = 951 * 512 = 486,912`
- `|S_1| <= (2 + 19*49) * 512 = 933 * 512 = 477,696`
- `|S_2| <= (3 + 19*48) * 512 = 915 * 512 = 468,480`
- `|T_0| <= 486,912 + 32*477,696 + 1024*468,480 = 495,496,704`
- Honest carry bound: `|c_0| <= floor((495,496,704 + 19*16,384 + 32*1,057) / 32,768) = 15,131 < 16,384` (always fits in signed 15-bit `[-16384, +16383]`!).
- **Adversarial worst-case magnitude** (even if a cheating prover sets `c_0 = ±16384`, `c_16 = ±16384`, `R_triplet = ±32*1057`):
  ```
  |LHS| <= 495,496,704 + 19*16,384 + 32*1,057 + 32,768*16,384
         = 495,496,704 + 311,296 + 33,824 + 536,870,912
         = 1,032,712,736 < 2,147,483,647 (M31 P)
  ```
  Strict margin: more than **1.11 billion** below `P` (`|LHS| < 0.481 * P`), so `LHS == 0 (mod P)` implies `LHS == 0` **over the integers `Z`**.

Canonical final reduction (`is_final_x_lo/hi`, `is_final_y`):
- `x_val in [-0.517*q, +0.484*q]`, `xc_val in [0, q-1]` -> `q_neg in {0, 1}`.
- Per triplet: `|x_triplet + q_neg*q_triplet - xc_triplet + c_{m-1}| <= 47*1057 + 1 = 49,680 < 2 * 32,768`, so every carry `c_m in {-1, 0, +1}`, and `|LHS| <= 49,680 + 32,768 = 82,448 << P`.
- Strict `< q`: `u_cmp = 12 - xc[0] + 32*b_0 in [0, 31]` forces `b_0 == 1 <=> xc[0] >= 13`; `nz_val = sum_{l=1..50}(31 - xc[l]) + (1 - b_0) in [0, 1551] << P`; `nz_val * gap_inv == 1` forces `nz_val != 0`, i.e., `xc < 2^255 - 19`.

## 5. Constraint Groups & Degrees

| # | Group | Selector(s) | Max Degree | Purpose |
|---|---|---|---:|---|
| 1 | `sha_bool` | `act, act_e, is_round` | 3 | SHA-512 `a, e, w` bit booleanness |
| 2 | `sha_carrybool` | `act` | 3 | SHA-512 `ca, ce, cw` carry bit booleanness |
| 3 | `sha_link` | `act, act_e, is_round` | 2 | SHA-512 16-bit limb packing |
| 4 | `sha_init` | `is_init` | 2 | SHA-512 initial IV enforcement |
| 5 | `sha_pad` | `is_pad` | 2 | SHA-512 fixed padding & length words |
| 6 | `sha_aux` | `1 - is_round, 1 - is_sched` | 3 | SHA-512 degree-3 aux defs with `rho` blinding |
| 7 | `sha_sched` | `is_sched` | 2 | SHA-512 message schedule |
| 8 | `sha_rounda` | `is_round` | 3 | SHA-512 round `a` update |
| 9 | `sha_rounde` | `is_round` | 3 | SHA-512 round `e` update |
| 10 | `sha_final` | `fin` | 2 | SHA-512 final IV addition (`H3..H0`) |
| 11 | `clamp_capture` | `fin0..fin3` | 2 | Capture clamped `H0..H3` into `sc[0..16]` |
| 12 | `scalar_shift` | `is_sc_hold, is_nibble_unpack, is_nib_shift, is_mul_phase` | 3 | Shift `sc`, bit-unpack `sc[0]` into `nib[0..4]`, shift `nib` |
| 13 | `digit_recode` | `is_mul_phase[0], is_win0_start, is_win_last` | 3 | `pos/neg` booleans, `any_nz` one-hot, `dc/dc_next`, `u_k + dc == d_k + 16*dc_next`, `dc_0 = dc_64 = 0` |
| 14 | `table_select` | `is_mul_phase[0, 2, 4]` | 3 | Select `U` from `T_a, T_b` using `pos, neg` (neutral `(0, 1, 0)` when `d_k = 0`) |
| 15 | `ed_bit_range` | `is_mul_phase[0..12]` | 3 | Boolean range checks on `out_bits` & `carry_bits` + balanced limb packing into target register |
| 16 | `ed_mul` | `is_mul_phase[0..12]` | 3 | All 6 `mod q` multiplications (`lo` triplets `0..8`, `hi` triplets `9..16`) |
| 17 | `ed_state_flow` | `is_win0_start, is_mul_phase[0..12]` | 2 | Initial `(0, 1, 0)`, register holds/copies, `x <- x + y` on phase 4, `c_link/c_wrap` links |
| 18 | `final_canon` | `is_final_x_lo, is_final_x_hi, is_final_y` | 3 | `x_canon < q`, `x_canon[0]&1 == pk_sign`, `x ≡ x_canon (mod q)`, `y ≡ pk_y (mod q)` |
