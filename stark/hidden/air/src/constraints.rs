//! Shared generic AIR constraint evaluator for the Dormouse scalar-hiding Circle STARK (v0002).
//!
//! Used identically by:
//! 1. Direct row-by-row M31 trace tests (Step 3),
//! 2. S-two SIMD domain prover (Step 4), and
//! 3. Native + Soroban WASM out-of-domain verifier (Steps 4 & 5).
//!
//! Every constraint has total degree <= 3 (counting public selector/table polynomials as degree 1).

use core::ops::{Add, Mul, Neg, Sub};

use crate::bounds::CARRY_BIAS;
use crate::params::*;
use crate::table_data::unpack_fq_51x5;

/// Minimal field abstraction implemented for `BaseField`, `SecureField`, and `VeryPackedBaseField`.
pub trait AirField:
    Copy + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self> + Neg<Output = Self>
{
    fn zero() -> Self;
    fn one() -> Self;
    fn from_u32(v: u32) -> Self;
    fn mul_m31(self, c: u32) -> Self;

    /// Folded mod (2^255 - 19) convolution
    /// `S_k = sum_{i+j=k} P_i Q_j + 19 * sum_{i+j=k+51} P_i Q_j` for all `k in 0..51`.
    /// An override must return exactly the same field elements.
    #[inline(never)]
    fn fold_conv51(p: &[Self; 51], q: &[Self; 51]) -> [Self; 51] {
        core::array::from_fn(|k| {
            let mut lo_sum = Self::zero();
            for i in 0..=k {
                lo_sum = lo_sum + p[i] * q[k - i];
            }
            let mut hi_sum = Self::zero();
            for i in (k + 1)..51 {
                hi_sum = hi_sum + p[i] * q[k + 51 - i];
            }
            lo_sum + hi_sum.mul_m31(19)
        })
    }

    /// For every limb `l`: `sum_j (pos_j - neg_j) * T_a[j][l]` and
    /// `sum_j (pos_j * T_a[j][l] + neg_j * T_b[j][l])`.
    /// An override must return exactly the same field elements.
    #[inline(never)]
    fn table_select_sums<V: TraceView<Self>>(
        view: &V,
        pos: &[Self; 8],
        neg: &[Self; 8],
    ) -> ([Self; 51], [Self; 51]) {
        let mut sel_t = [Self::zero(); 51];
        let mut sel_xy = [Self::zero(); 51];
        for l in 0..51 {
            for j in 0..8 {
                let ta = view.pub_col(PUB_TA_BASE + j * 51 + l);
                let tb = view.pub_col(PUB_TB_BASE + j * 51 + l);
                sel_t[l] = sel_t[l] + (pos[j] - neg[j]) * ta;
                sel_xy[l] = sel_xy[l] + pos[j] * ta + neg[j] * tb;
            }
        }
        (sel_t, sel_xy)
    }
}

/// Sink receiving evaluated constraints in a fixed canonical order.
pub trait ConstraintSink<F: AirField> {
    /// Emit an already-gated constraint `val == 0`.
    fn add(&mut self, val: F);

    /// Emit `sel * inner == 0`. Implementors (e.g. verifier) can pre-multiply `sel` by `denom_inv`.
    #[inline]
    fn add_gated(&mut self, sel: F, inner: F) {
        self.add(sel * inner);
    }
}

/// Bitmask for disabling a single constraint group ONLY in Step 3 constraint-removal tests.
/// Production / full AIR always uses `ConstraintMask::ALL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstraintMask {
    pub sha_bool: bool,
    pub sha_carrybool: bool,
    pub sha_link: bool,
    pub sha_init: bool,
    pub sha_pad: bool,
    pub sha_aux: bool,
    pub sha_sched: bool,
    pub sha_rounda: bool,
    pub sha_rounde: bool,
    pub sha_final: bool,
    pub clamp_capture: bool,
    pub scalar_shift: bool,
    pub digit_recode: bool,
    pub table_select: bool,
    pub ed_bit_range: bool,
    pub ed_mul: bool,
    pub ed_state_flow: bool,
    pub final_canon: bool,
}

impl ConstraintMask {
    pub const ALL: Self = Self {
        sha_bool: true,
        sha_carrybool: true,
        sha_link: true,
        sha_init: true,
        sha_pad: true,
        sha_aux: true,
        sha_sched: true,
        sha_rounda: true,
        sha_rounde: true,
        sha_final: true,
        clamp_capture: true,
        scalar_shift: true,
        digit_recode: true,
        table_select: true,
        ed_bit_range: true,
        ed_mul: true,
        ed_state_flow: true,
        final_canon: true,
    };

    pub const GROUP_NAMES: [&'static str; 18] = [
        "sha_bool",
        "sha_carrybool",
        "sha_link",
        "sha_init",
        "sha_pad",
        "sha_aux",
        "sha_sched",
        "sha_rounda",
        "sha_rounde",
        "sha_final",
        "clamp_capture",
        "scalar_shift",
        "digit_recode",
        "table_select",
        "ed_bit_range",
        "ed_mul",
        "ed_state_flow",
        "final_canon",
    ];

    pub fn without(name: &str) -> Self {
        let mut m = Self::ALL;
        match name {
            "sha_bool" => m.sha_bool = false,
            "sha_carrybool" => m.sha_carrybool = false,
            "sha_link" => m.sha_link = false,
            "sha_init" => m.sha_init = false,
            "sha_pad" => m.sha_pad = false,
            "sha_aux" => m.sha_aux = false,
            "sha_sched" => m.sha_sched = false,
            "sha_rounda" => m.sha_rounda = false,
            "sha_rounde" => m.sha_rounde = false,
            "sha_final" => m.sha_final = false,
            "clamp_capture" => m.clamp_capture = false,
            "scalar_shift" => m.scalar_shift = false,
            "digit_recode" => m.digit_recode = false,
            "table_select" => m.table_select = false,
            "ed_bit_range" => m.ed_bit_range = false,
            "ed_mul" => m.ed_mul = false,
            "ed_state_flow" => m.ed_state_flow = false,
            "final_canon" => m.final_canon = false,
            other => panic!("unknown constraint group: {other}"),
        }
        m
    }
}

/// Exact total number of constraints emitted when `ConstraintMask::ALL` is active.
pub const N_CONSTRAINTS: usize = 276 + 40 + 59 + 39 + 102 + 525 + 105 + 561 + 428; // 2135

/// Public inputs unpacked from the 32-byte `ed25519_pubkey`.
#[derive(Clone, Copy, Debug)]
pub struct PublicKeyUnpacked {
    pub pk_y_limbs: [u8; 51],
    pub pk_y_triplets: [u32; 17],
    pub pk_sign_bit: u32,
}

impl PublicKeyUnpacked {
    /// Returns `None` if the embedded 255-bit `y` coordinate is `>= q = 2^255 - 19`.
    pub fn from_pubkey(ed25519_pubkey: &[u8; 32]) -> Option<Self> {
        let pk_sign_bit = ((ed25519_pubkey[31] >> 7) & 1) as u32;
        let mut y_bytes = *ed25519_pubkey;
        y_bytes[31] &= 0x7F;
        // Canonical check: y < 2^255 - 19
        let limbs = unpack_fq_51x5(&y_bytes);
        let all_hi_31 = limbs[1..].iter().all(|&l| l == 31);
        if all_hi_31 && limbs[0] >= 13 {
            return None;
        }
        let mut pk_y_triplets = [0u32; 17];
        for m in 0..17 {
            pk_y_triplets[m] = (limbs[3 * m] as u32)
                + 32 * (limbs[3 * m + 1] as u32)
                + 1024 * (limbs[3 * m + 2] as u32);
        }
        Some(Self { pk_y_limbs: limbs, pk_y_triplets, pk_sign_bit })
    }
}

/// Accessor to current and shifted trace column values at one row/point.
pub trait TraceView<F: AirField> {
    /// Column value at offset 0.
    fn cur(&self, col: usize) -> F;
    /// Column value at offset `-1` (valid for cols with `-1` in their mask).
    fn prev1(&self, col: usize) -> F;
    /// Column value at offset `-2` (valid for `a, e, w`).
    fn prev2(&self, col: usize) -> F;
    /// Column value at offset `-3` (valid for `a, e`).
    fn prev3(&self, col: usize) -> F;
    /// Column value at offset `-4` (valid for `al, el`).
    fn prev4(&self, col: usize) -> F;
    /// Column value at offset `-7` (valid for `wl`).
    fn prev7(&self, col: usize) -> F;
    /// Column value at offset `-15` (valid for `w`).
    fn prev15(&self, col: usize) -> F;
    /// Column value at offset `-16` (valid for `wl`).
    fn prev16(&self, col: usize) -> F;
    /// Public column `idx in 0..N_PUBLIC_COLS` at offset 0.
    fn pub_col(&self, idx: usize) -> F;
}

#[inline(always)]
fn xor3<F: AirField>(x: F, y: F, z: F) -> F {
    // Same polynomial as x + y + z - 2(xy + yz + xz) + 4xyz, with two products.
    xor2(xor2(x, y), z)
}

#[inline(always)]
fn xor2<F: AirField>(x: F, y: F) -> F {
    let xy = x * y;
    (x + y) - (xy + xy)
}

#[inline(always)]
fn ch_bit<F: AirField>(e: F, f: F, g: F) -> F {
    // Same polynomial as e*f + (1 - e)*g.
    g + e * (f - g)
}

#[inline(always)]
fn maj_bit<F: AirField>(a: F, b: F, c: F) -> F {
    // Same polynomial as ab + ac + bc - 2abc.
    let ab = a * b;
    ab + c * (a + b - (ab + ab))
}

#[inline(always)]
fn pack_16_bits<F: AirField>(bits: &[F; 16]) -> F {
    let mut acc = bits[15];
    let mut j = 15;
    while j > 0 {
        j -= 1;
        acc = acc + acc + bits[j];
    }
    acc
}

#[inline(always)]
fn pack_5_bits<F: AirField>(b0: F, b1: F, b2: F, b3: F, b4: F) -> F {
    b0 + b1.mul_m31(2) + b2.mul_m31(4) + b3.mul_m31(8) + b4.mul_m31(16)
}

#[inline(always)]
fn pack_15_bits_signed<F: AirField, V: TraceView<F>>(view: &V, carry_idx: usize) -> F {
    let base = carry_idx * 15;
    let mut acc = view.cur(carry_bit_col(base + 14));
    let mut j = 14;
    while j > 0 {
        j -= 1;
        acc = acc + acc + view.cur(carry_bit_col(base + j));
    }
    acc - F::from_u32(CARRY_BIAS as u32)
}

#[inline(always)]
fn pack_triplet<F: AirField>(l0: F, l1: F, l2: F) -> F {
    l0 + l1.mul_m31(32) + l2.mul_m31(1024)
}

/// Carry equations of one half (`lo`: triplets 0..9, `hi`: triplets 9..17) of a field
/// multiplication. `s_vals` is `F::fold_conv51(P, Q)`.
#[inline(never)]
fn eval_mul_half<F: AirField, S: ConstraintSink<F>>(
    sink: &mut S,
    sel: F,
    s_vals: &[F; 51],
    r_target: &[F; 51],
    carries: &[F],
    c_in: F,
    is_lo: bool,
) {
    let n_triplets = if is_lo { 9 } else { 8 };
    let m_base = if is_lo { 0 } else { 9 };
    for idx in 0..n_triplets {
        let m = m_base + idx;
        let t_m = pack_triplet(s_vals[3 * m], s_vals[3 * m + 1], s_vals[3 * m + 2]);
        let r_m = pack_triplet(r_target[3 * m], r_target[3 * m + 1], r_target[3 * m + 2]);
        let cin_term = if m == 0 {
            c_in.mul_m31(19)
        } else if idx == 0 {
            c_in
        } else {
            carries[idx - 1]
        };
        let eq = t_m + cin_term - r_m - carries[idx].mul_m31(32768);
        sink.add_gated(sel, eq);
    }
}

/// Evaluate ALL 2,135 constraints in exact canonical order.
pub fn evaluate_all_constraints<F: AirField, V: TraceView<F>, S: ConstraintSink<F>>(
    view: &V,
    pk: &PublicKeyUnpacked,
    mask: &ConstraintMask,
    sink: &mut S,
) {
    let one = F::one();
    let two_16 = 65536u32;

    // --- Public selectors & constants ---
    let is_init = view.pub_col(0);
    let is_round = view.pub_col(1);
    let is_sched = view.pub_col(2);
    let is_pad = view.pub_col(3);
    let fin0 = view.pub_col(4);
    let fin1 = view.pub_col(5);
    let fin2 = view.pub_col(6);
    let fin3 = view.pub_col(7);
    let k_pub = [view.pub_col(8), view.pub_col(9), view.pub_col(10), view.pub_col(11)];
    let m_pub = [view.pub_col(12), view.pub_col(13), view.pub_col(14), view.pub_col(15)];

    let fin = fin0 + fin1 + fin2 + fin3;
    let act_e = is_init + is_round;
    let act = act_e + fin;
    let not_round = one - is_round;
    let not_sched = one - is_sched;

    let is_win0_start = view.pub_col(PUB_IS_WIN0_START);
    let is_win_last = view.pub_col(PUB_IS_WIN_LAST);
    let is_sc_shift = view.pub_col(PUB_IS_SC_SHIFT);
    let ph: [F; 12] = core::array::from_fn(|p| view.pub_col(PUB_IS_MUL_PHASE_BASE + p));
    let is_sc_hold = view.pub_col(PUB_IS_SC_HOLD);
    let is_nib_shift = view.pub_col(PUB_IS_NIB_SHIFT);
    let is_final_x_lo = view.pub_col(PUB_IS_FINAL_X_LO);
    let is_final_x_hi = view.pub_col(PUB_IS_FINAL_X_HI);
    let is_final_y = view.pub_col(PUB_IS_FINAL_Y);

    let is_mul_lo = ph[0] + ph[2] + ph[4] + ph[6] + ph[8] + ph[10];
    let is_mul_hi = ph[1] + ph[3] + ph[5] + ph[7] + ph[9] + ph[11];
    let is_ed_mul = is_mul_lo + is_mul_hi;
    let is_nibble_unpack = fin3 + is_sc_shift;
    let is_nib_hold = is_ed_mul - is_nib_shift - is_sc_shift;
    let is_win_gt0_start = ph[0] - is_win0_start;

    // =========================================================================
    // GROUPS 1-10: SHA-512 ONE-BLOCK (276 constraints, identical to v0001)
    // =========================================================================

    // 1. sha_bool (192)
    if mask.sha_bool {
        for i in 0..64 {
            let x = view.cur(COL_A_BITS + i);
            sink.add_gated(act, x * x - x);
        }
        for i in 0..64 {
            let x = view.cur(COL_E_BITS + i);
            sink.add_gated(act_e, x * x - x);
        }
        for i in 0..64 {
            let x = view.cur(COL_W_BITS + i);
            sink.add_gated(is_round, x * x - x);
        }
    }

    // 2. sha_carrybool (32)
    if mask.sha_carrybool {
        for c in COL_CA..COL_CW + 8 {
            let x = view.cur(c);
            sink.add_gated(act, x * x - x);
        }
    }

    // 3. sha_link (12)
    if mask.sha_link {
        for l in 0..4 {
            let bits: [F; 16] = core::array::from_fn(|j| view.cur(COL_A_BITS + l * 16 + j));
            sink.add_gated(act, view.cur(COL_AL + l) - pack_16_bits(&bits));
        }
        for l in 0..4 {
            let bits: [F; 16] = core::array::from_fn(|j| view.cur(COL_E_BITS + l * 16 + j));
            sink.add_gated(act_e, view.cur(COL_EL + l) - pack_16_bits(&bits));
        }
        for l in 0..4 {
            let bits: [F; 16] = core::array::from_fn(|j| view.cur(COL_W_BITS + l * 16 + j));
            sink.add_gated(is_round, view.cur(COL_WL + l) - pack_16_bits(&bits));
        }
    }

    // 4. sha_init (8)
    if mask.sha_init {
        for l in 0..4 {
            sink.add_gated(is_init, view.cur(COL_AL + l) - k_pub[l]);
        }
        for l in 0..4 {
            sink.add_gated(is_init, view.cur(COL_EL + l) - m_pub[l]);
        }
    }

    // 5. sha_pad (4)
    if mask.sha_pad {
        for l in 0..4 {
            sink.add_gated(is_pad, view.cur(COL_WL + l) - m_pub[l]);
        }
    }

    let ca: [F; 4] = core::array::from_fn(|l| {
        let base = COL_CA + l * 3;
        view.cur(base) + view.cur(base + 1).mul_m31(2) + view.cur(base + 2).mul_m31(4)
    });
    let ce: [F; 4] = core::array::from_fn(|l| {
        let base = COL_CE + l * 3;
        view.cur(base) + view.cur(base + 1).mul_m31(2) + view.cur(base + 2).mul_m31(4)
    });
    let cw: [F; 4] = core::array::from_fn(|l| {
        let base = COL_CW + l * 2;
        view.cur(base) + view.cur(base + 1).mul_m31(2)
    });

    // 6. sha_aux (12)
    if mask.sha_aux {
        let mut s0_bits = [F::zero(); 64];
        let mut s1_bits = [F::zero(); 64];
        for i in 0..64 {
            let w15_a = view.prev15(COL_W_BITS + (i + 1) % 64);
            let w15_b = view.prev15(COL_W_BITS + (i + 8) % 64);
            s0_bits[i] = if i + 7 < 64 {
                xor3(w15_a, w15_b, view.prev15(COL_W_BITS + i + 7))
            } else {
                xor2(w15_a, w15_b)
            };

            let w2_a = view.prev2(COL_W_BITS + (i + 19) % 64);
            let w2_b = view.prev2(COL_W_BITS + (i + 61) % 64);
            s1_bits[i] = if i + 6 < 64 {
                xor3(w2_a, w2_b, view.prev2(COL_W_BITS + i + 6))
            } else {
                xor2(w2_a, w2_b)
            };
        }
        for l in 0..4 {
            let b0: [F; 16] = core::array::from_fn(|j| s0_bits[l * 16 + j]);
            let b1: [F; 16] = core::array::from_fn(|j| s1_bits[l * 16 + j]);
            let val = view.cur(COL_SS_W + l)
                - pack_16_bits(&b1)
                - pack_16_bits(&b0)
                - not_sched * view.cur(COL_RHO_SSW + l);
            sink.add(val);
        }

        let mut big_s1_bits = [F::zero(); 64];
        for i in 0..64 {
            big_s1_bits[i] = xor3(
                view.prev1(COL_E_BITS + (i + 14) % 64),
                view.prev1(COL_E_BITS + (i + 18) % 64),
                view.prev1(COL_E_BITS + (i + 41) % 64),
            );
        }
        for l in 0..4 {
            let b: [F; 16] = core::array::from_fn(|j| big_s1_bits[l * 16 + j]);
            let val = view.cur(COL_S1E + l) - pack_16_bits(&b) - not_round * view.cur(COL_RHO_S1E + l);
            sink.add(val);
        }

        let mut big_s0_bits = [F::zero(); 64];
        let mut maj_bits = [F::zero(); 64];
        for i in 0..64 {
            big_s0_bits[i] = xor3(
                view.prev1(COL_A_BITS + (i + 28) % 64),
                view.prev1(COL_A_BITS + (i + 34) % 64),
                view.prev1(COL_A_BITS + (i + 39) % 64),
            );
            maj_bits[i] = maj_bit(
                view.prev1(COL_A_BITS + i),
                view.prev2(COL_A_BITS + i),
                view.prev3(COL_A_BITS + i),
            );
        }
        for l in 0..4 {
            let bs: [F; 16] = core::array::from_fn(|j| big_s0_bits[l * 16 + j]);
            let bm: [F; 16] = core::array::from_fn(|j| maj_bits[l * 16 + j]);
            let val = view.cur(COL_S0A_MAJ + l)
                - pack_16_bits(&bs)
                - pack_16_bits(&bm)
                - not_round * view.cur(COL_RHO_S0A + l);
            sink.add(val);
        }
    }

    // 7. sha_sched (4)
    if mask.sha_sched {
        for l in 0..4 {
            let mut sum = view.cur(COL_SS_W + l) + view.prev7(COL_WL + l) + view.prev16(COL_WL + l);
            if l > 0 {
                sum = sum + cw[l - 1];
            }
            sink.add_gated(is_sched, sum - view.cur(COL_WL + l) - cw[l].mul_m31(two_16));
        }
    }

    // 8 & 9. sha_rounda (4) & sha_rounde (4)
    if mask.sha_rounda || mask.sha_rounde {
        let mut ch_bits = [F::zero(); 64];
        for i in 0..64 {
            ch_bits[i] = ch_bit(
                view.prev1(COL_E_BITS + i),
                view.prev2(COL_E_BITS + i),
                view.prev3(COL_E_BITS + i),
            );
        }
        let t1: [F; 4] = core::array::from_fn(|l| {
            let bc: [F; 16] = core::array::from_fn(|j| ch_bits[l * 16 + j]);
            view.prev4(COL_EL + l)
                + view.cur(COL_S1E + l)
                + pack_16_bits(&bc)
                + k_pub[l]
                + view.cur(COL_WL + l)
        });
        if mask.sha_rounda {
            for l in 0..4 {
                let mut sum = t1[l] + view.cur(COL_S0A_MAJ + l);
                if l > 0 {
                    sum = sum + ca[l - 1];
                }
                sink.add_gated(is_round, sum - view.cur(COL_AL + l) - ca[l].mul_m31(two_16));
            }
        }
        if mask.sha_rounde {
            for l in 0..4 {
                let mut sum = view.prev4(COL_AL + l) + t1[l];
                if l > 0 {
                    sum = sum + ce[l - 1];
                }
                sink.add_gated(is_round, sum - view.cur(COL_EL + l) - ce[l].mul_m31(two_16));
            }
        }
    }

    // 10. sha_final (4)
    if mask.sha_final {
        for l in 0..4 {
            let mut sum = view.prev4(COL_AL + l) + k_pub[l];
            if l > 0 {
                sum = sum + ca[l - 1];
            }
            sink.add_gated(fin, sum - view.cur(COL_AL + l) - ca[l].mul_m31(two_16));
        }
    }

    // =========================================================================
    // GROUP 11: CLAMP CAPTURE FROM SHA-512 FINAL ROWS 84..=87 INTO sc[0..16] (40)
    // =========================================================================
    if mask.clamp_capture {
        // fin0 (row 84, H3): capture clamped H3 into sc[12..16]
        // s[31] &= 127; s[31] |= 64 => al0_clamped = al0 - 128*a0[7] + 64*(1 - a0[6])
        let h3_al0_clamped = view.cur(COL_AL)
            - view.cur(COL_A_BITS + 7).mul_m31(128)
            + (one - view.cur(COL_A_BITS + 6)).mul_m31(64);
        sink.add_gated(fin0, view.cur(COL_SC + 12) - view.cur(COL_AL + 3));
        sink.add_gated(fin0, view.cur(COL_SC + 13) - view.cur(COL_AL + 2));
        sink.add_gated(fin0, view.cur(COL_SC + 14) - view.cur(COL_AL + 1));
        sink.add_gated(fin0, view.cur(COL_SC + 15) - h3_al0_clamped);

        // fin1 (row 85, H2): copy sc[12..16], capture H2 into sc[8..12]
        for i in 12..16 {
            sink.add_gated(fin1, view.cur(COL_SC + i) - view.prev1(COL_SC + i));
        }
        for l in 0..4 {
            sink.add_gated(fin1, view.cur(COL_SC + 8 + l) - view.cur(COL_AL + (3 - l)));
        }

        // fin2 (row 86, H1): copy sc[8..16], capture H1 into sc[4..8]
        for i in 8..16 {
            sink.add_gated(fin2, view.cur(COL_SC + i) - view.prev1(COL_SC + i));
        }
        for l in 0..4 {
            sink.add_gated(fin2, view.cur(COL_SC + 4 + l) - view.cur(COL_AL + (3 - l)));
        }

        // fin3 (row 87, H0): copy sc[4..16], capture clamped H0 into sc[0..4]
        // s[0] &= 248 => al3_clamped = al3 - 256*a0[56] - 512*a0[57] - 1024*a0[58]
        for i in 4..16 {
            sink.add_gated(fin3, view.cur(COL_SC + i) - view.prev1(COL_SC + i));
        }
        let h0_al3_clamped = view.cur(COL_AL + 3)
            - view.cur(COL_A_BITS + 56).mul_m31(256)
            - view.cur(COL_A_BITS + 57).mul_m31(512)
            - view.cur(COL_A_BITS + 58).mul_m31(1024);
        sink.add_gated(fin3, view.cur(COL_SC) - h0_al3_clamped);
        sink.add_gated(fin3, view.cur(COL_SC + 1) - view.cur(COL_AL + 2));
        sink.add_gated(fin3, view.cur(COL_SC + 2) - view.cur(COL_AL + 1));
        sink.add_gated(fin3, view.cur(COL_SC + 3) - view.cur(COL_AL));
    }

    // =========================================================================
    // GROUP 12: SCALAR SHIFT & NIBBLE UNPACK (59)
    // =========================================================================
    if mask.scalar_shift {
        // Hold sc[0..16] on non-shift Ed25519 rows
        for i in 0..16 {
            sink.add_gated(is_sc_hold, view.cur(COL_SC + i) - view.prev1(COL_SC + i));
        }
        // Shift sc[0..15] <- sc_prev[1..16] on is_sc_shift rows
        for i in 0..15 {
            sink.add_gated(is_sc_shift, view.cur(COL_SC + i) - view.prev1(COL_SC + i + 1));
        }
        // On is_nibble_unpack (row 87 and is_sc_shift rows): unpack sc[0] via 16 bits in COL_NIB_BITS
        for b in 0..16 {
            let x = view.cur(COL_NIB_BITS + b);
            sink.add_gated(is_nibble_unpack, x * x - x);
        }
        for n in 0..4 {
            let base = COL_NIB_BITS + n * 4;
            let packed = view.cur(base)
                + view.cur(base + 1).mul_m31(2)
                + view.cur(base + 2).mul_m31(4)
                + view.cur(base + 3).mul_m31(8);
            sink.add_gated(is_nibble_unpack, view.cur(COL_NIB + n) - packed);
        }
        // Exact BE-u16 to LE-nibble mapping: sc[0] = (byte_lo << 8) | byte_hi
        //   byte_lo = nib[0] + 16*nib[1], byte_hi = nib[2] + 16*nib[3]
        let sc0_rebuilt = view.cur(COL_NIB).mul_m31(256)
            + view.cur(COL_NIB + 1).mul_m31(4096)
            + view.cur(COL_NIB + 2)
            + view.cur(COL_NIB + 3).mul_m31(16);
        sink.add_gated(is_nibble_unpack, view.cur(COL_SC) - sc0_rebuilt);

        // Shift nib[0..3] <- nib_prev[1..4] on is_nib_shift rows (k % 4 != 0, phase 0)
        for n in 0..3 {
            sink.add_gated(is_nib_shift, view.cur(COL_NIB + n) - view.prev1(COL_NIB + n + 1));
        }
        // Hold nib[0..4] on all other Ed25519 rows
        for n in 0..4 {
            sink.add_gated(is_nib_hold, view.cur(COL_NIB + n) - view.prev1(COL_NIB + n));
        }
    }

    // =========================================================================
    // GROUP 13: SIGNED DIGIT RECODING & CARRY PROPAGATION (39)
    // =========================================================================
    let pos: [F; 8] = core::array::from_fn(|j| view.cur(COL_POS + j));
    let neg: [F; 8] = core::array::from_fn(|j| view.cur(COL_NEG + j));
    let mut any_nz = F::zero();
    for j in 0..8 {
        any_nz = any_nz + pos[j] + neg[j];
    }

    if mask.digit_recode {
        for j in 0..8 {
            sink.add_gated(ph[0], pos[j] * pos[j] - pos[j]);
            sink.add_gated(ph[0], neg[j] * neg[j] - neg[j]);
        }
        sink.add_gated(ph[0], any_nz * (any_nz - one));

        let dc = view.cur(COL_DC);
        let dc_next = view.cur(COL_DC_NEXT);
        sink.add_gated(ph[0], dc_next * dc_next - dc_next);

        let mut d_k = F::zero();
        for j in 0..8 {
            d_k = d_k + (pos[j] - neg[j]).mul_m31((j + 1) as u32);
        }
        sink.add_gated(ph[0], view.cur(COL_NIB) + dc - d_k - dc_next.mul_m31(16));

        // Initial carry dc_0 == 0, window-to-window dc == dc_next_prev, final carry dc_64 == 0
        sink.add_gated(is_win0_start, dc);
        sink.add_gated(is_win_gt0_start, dc - view.prev1(COL_DC_NEXT));
        sink.add_gated(is_win_last, dc_next);

        // Hold pos, neg across phases 1..=5
        let hold_pos_neg = ph[1] + ph[2] + ph[3] + ph[4] + ph[5];
        for j in 0..8 {
            sink.add_gated(hold_pos_neg, pos[j] - view.prev1(COL_POS + j));
            sink.add_gated(hold_pos_neg, neg[j] - view.prev1(COL_NEG + j));
        }

        // Hold dc_next across phases 1..=11
        let hold_dc_next =
            ph[1] + ph[2] + ph[3] + ph[4] + ph[5] + ph[6] + ph[7] + ph[8] + ph[9] + ph[10] + ph[11];
        sink.add_gated(hold_dc_next, dc_next - view.prev1(COL_DC_NEXT));
    }

    // =========================================================================
    // GROUP 14: BASE-POINT TABLE SELECTION INTO REGISTER U (102)
    // =========================================================================
    if mask.table_select {
        let ph24 = ph[2] + ph[4];
        let (sel_t, mut sel_xy) = F::table_select_sums(view, &pos, &neg);
        sel_xy[0] = sel_xy[0] + (one - any_nz);
        for l in 0..51 {
            sink.add_gated(ph[0], view.cur(COL_REG_U + l) - sel_t[l]);
            sink.add_gated(ph24, view.cur(COL_REG_U + l) - sel_xy[l]);
        }
    }

    // =========================================================================
    // GROUP 15: ED25519 BIT RANGE CHECKS & BALANCED LIMB PACKING (525)
    // =========================================================================
    if mask.ed_bit_range {
        // Common 120 out_bits (0..120) and 120 carry_bits (0..120) on all 12 mul phases
        for b in 0..120 {
            let x = view.cur(b);
            sink.add_gated(is_ed_mul, x * x - x);
        }
        for c in 0..120 {
            let x = view.cur(carry_bit_col(c));
            sink.add_gated(is_ed_mul, x * x - x);
        }
        // Remaining 15 out_bits (120..135) and 15 carry_bits (120..135) on lo phases only
        for b in 120..135 {
            let x = view.cur(b);
            sink.add_gated(is_mul_lo, x * x - x);
        }
        for c in 120..135 {
            let x = view.cur(carry_bit_col(c));
            sink.add_gated(is_mul_lo, x * x - x);
        }

        // Pack 27 balanced limbs (u5 - 16) on lo rows, 24 balanced limbs on hi rows
        let sixteen = F::from_u32(16);
        let packed_lo: [F; 27] = core::array::from_fn(|l| {
            let b = l * 5;
            pack_5_bits(
                view.cur(b),
                view.cur(b + 1),
                view.cur(b + 2),
                view.cur(b + 3),
                view.cur(b + 4),
            ) - sixteen
        });
        let packed_hi: [F; 24] = core::array::from_fn(|l| {
            let b = l * 5;
            pack_5_bits(
                view.cur(b),
                view.cur(b + 1),
                view.cur(b + 2),
                view.cur(b + 3),
                view.cur(b + 4),
            ) - sixteen
        });

        let ph02 = ph[0] + ph[2];
        let ph13 = ph[1] + ph[3];
        for l in 0..27 {
            sink.add_gated(ph02, view.cur(COL_REG_V + l) - packed_lo[l]);
            sink.add_gated(ph[4], view.cur(COL_REG_Y + l) - packed_lo[l]);
            sink.add_gated(ph[6], view.cur(COL_REG_X + l) - packed_lo[l]);
            sink.add_gated(ph[8], view.cur(COL_REG_U + l) - packed_lo[l]);
            sink.add_gated(ph[10], view.cur(COL_REG_T + l) - packed_lo[l]);
        }
        for l in 0..24 {
            sink.add_gated(ph13, view.cur(COL_REG_V + 27 + l) - packed_hi[l]);
            sink.add_gated(ph[5], view.cur(COL_REG_Y + 27 + l) - packed_hi[l]);
            sink.add_gated(ph[7], view.cur(COL_REG_X + 27 + l) - packed_hi[l]);
            sink.add_gated(ph[9], view.cur(COL_REG_U + 27 + l) - packed_hi[l]);
            sink.add_gated(ph[11], view.cur(COL_REG_T + 27 + l) - packed_hi[l]);
        }
    }

    // =========================================================================
    // GROUP 16: COMPLETE AFFINE TWISTED EDWARDS 6 FIELD MULTIPLICATIONS (105)
    // =========================================================================
    let rx: [F; 51] = core::array::from_fn(|l| view.cur(COL_REG_X + l));
    let ry: [F; 51] = core::array::from_fn(|l| view.cur(COL_REG_Y + l));
    let rt: [F; 51] = core::array::from_fn(|l| view.cur(COL_REG_T + l));
    let ru: [F; 51] = core::array::from_fn(|l| view.cur(COL_REG_U + l));
    let rv: [F; 51] = core::array::from_fn(|l| view.cur(COL_REG_V + l));

    if mask.ed_mul {
        let carries_lo: [F; 9] = core::array::from_fn(|i| pack_15_bits_signed(view, i));
        let carries_hi: [F; 8] = core::array::from_fn(|i| pack_15_bits_signed(view, i));
        let c_wrap = view.cur(COL_C_WRAP);
        let c_link_prev = view.prev1(COL_C_LINK);

        // Link c_8 (lo -> hi) and c_16 (hi -> lo via constant c_wrap across lo & hi)
        sink.add_gated(is_mul_lo, view.cur(COL_C_LINK) - carries_lo[8]);
        sink.add_gated(is_mul_hi, c_wrap - carries_hi[7]);
        sink.add_gated(is_mul_hi, c_wrap - view.prev1(COL_C_WRAP));

        let two = F::from_u32(2);
        let y_minus_x: [F; 51] = core::array::from_fn(|l| ry[l] - rx[l]);
        let two_plus_t: [F; 51] = core::array::from_fn(|l| if l == 0 { two + rt[0] } else { rt[l] });
        let two_minus_t: [F; 51] = core::array::from_fn(|l| if l == 0 { two - rt[0] } else { -rt[l] });
        let y_minus_v: [F; 51] = core::array::from_fn(|l| ry[l] - rv[l]);
        let y_plus_v: [F; 51] = core::array::from_fn(|l| ry[l] + rv[l]);

        // mul 1 (ph 0, 1): t * U == V
        let s_vals = F::fold_conv51(&rt, &ru);
        eval_mul_half(sink, ph[0], &s_vals, &rv, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[1], &s_vals, &rv, &carries_hi, c_link_prev, false);

        // mul 2 (ph 2, 3): (y - x) * U == V
        let s_vals = F::fold_conv51(&y_minus_x, &ru);
        eval_mul_half(sink, ph[2], &s_vals, &rv, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[3], &s_vals, &rv, &carries_hi, c_link_prev, false);

        // mul 3 (ph 4, 5): x (= x_old + y_old) * U == y
        let s_vals = F::fold_conv51(&rx, &ru);
        eval_mul_half(sink, ph[4], &s_vals, &ry, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[5], &s_vals, &ry, &carries_hi, c_link_prev, false);

        // mul 4 (ph 6, 7): x (= x_new) * (2 + t) == y - V
        let s_vals = F::fold_conv51(&rx, &two_plus_t);
        eval_mul_half(sink, ph[6], &s_vals, &y_minus_v, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[7], &s_vals, &y_minus_v, &carries_hi, c_link_prev, false);

        // mul 5 (ph 8, 9): U (= y_new) * (2 - t) == y + V
        let s_vals = F::fold_conv51(&ru, &two_minus_t);
        eval_mul_half(sink, ph[8], &s_vals, &y_plus_v, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[9], &s_vals, &y_plus_v, &carries_hi, c_link_prev, false);

        // mul 6 (ph 10, 11): x * y == t
        let s_vals = F::fold_conv51(&rx, &ry);
        eval_mul_half(sink, ph[10], &s_vals, &rt, &carries_lo, c_wrap, true);
        eval_mul_half(sink, ph[11], &s_vals, &rt, &carries_hi, c_link_prev, false);
    }

    // =========================================================================
    // GROUP 17: CURVE STATE FLOW & NEUTRAL INITIALIZATION (561)
    // =========================================================================
    if mask.ed_state_flow {
        // Initial neutral element (x, y, t) = (0, 1, 0) on is_win0_start (row 88)
        for l in 0..51 {
            sink.add_gated(is_win0_start, rx[l]);
            sink.add_gated(is_win0_start, if l == 0 { ry[0] - one } else { ry[l] });
            sink.add_gated(is_win0_start, rt[l]);
        }

        let x_hold = is_win_gt0_start
            + ph[1]
            + ph[2]
            + ph[3]
            + ph[5]
            + ph[7]
            + ph[8]
            + ph[9]
            + ph[10]
            + ph[11]
            + is_final_x_lo
            + is_final_x_hi;
        let y_hold_hi = is_win_gt0_start
            + ph[1]
            + ph[2]
            + ph[3]
            + ph[6]
            + ph[7]
            + ph[8]
            + ph[9]
            + ph[11]
            + is_final_x_lo
            + is_final_x_hi
            + is_final_y;
        let y_hold_lo = y_hold_hi + ph[5];
        let t_hold_hi =
            is_win_gt0_start + ph[1] + ph[3] + ph[4] + ph[5] + ph[6] + ph[7] + ph[8] + ph[9];
        let t_hold_lo = t_hold_hi + ph[11];
        let u_hold = ph[1] + ph[3] + ph[5] + ph[9];
        let v_hold_hi = ph[4] + ph[5] + ph[6] + ph[7] + ph[8] + ph[9];
        let v_hold_lo = v_hold_hi + ph[1] + ph[3];

        for l in 0..51 {
            // x hold & phase 4 sum (x <- x_prev + y_prev)
            sink.add_gated(x_hold, rx[l] - view.prev1(COL_REG_X + l));
            sink.add_gated(ph[4], rx[l] - view.prev1(COL_REG_X + l) - view.prev1(COL_REG_Y + l));

            // y hold & phase 10 copy (y <- U_prev)
            let yh = if l < 27 { y_hold_lo } else { y_hold_hi };
            sink.add_gated(yh, ry[l] - view.prev1(COL_REG_Y + l));
            sink.add_gated(ph[10], ry[l] - view.prev1(COL_REG_U + l));

            // t hold & phase 2 copy (t <- V_prev)
            let th = if l < 27 { t_hold_lo } else { t_hold_hi };
            sink.add_gated(th, rt[l] - view.prev1(COL_REG_T + l));
            sink.add_gated(ph[2], rt[l] - view.prev1(COL_REG_V + l));

            // U hold
            sink.add_gated(u_hold, ru[l] - view.prev1(COL_REG_U + l));

            // V hold
            let vh = if l < 27 { v_hold_lo } else { v_hold_hi };
            sink.add_gated(vh, rv[l] - view.prev1(COL_REG_V + l));
        }
    }

    // =========================================================================
    // GROUP 18: FINAL CANONICAL REDUCTION & PUBLIC KEY CHECK (428)
    // =========================================================================
    // q = 2^255 - 19 has triplet 0 = 13 + 31*32 + 31*1024 = 32749, triplets 1..16 = 32767.
    if mask.final_canon {
        let q_trip0 = 32749u32;
        let q_trip_hi = 32767u32;
        let thirty_one = F::from_u32(31);

        // --- Row 856: is_final_x_lo (202 constraints) ---
        for b in 0..135 {
            let x = view.cur(b);
            sink.add_gated(is_final_x_lo, x * x - x);
        }
        for l in 0..27 {
            let b = l * 5;
            let val = pack_5_bits(
                view.cur(b),
                view.cur(b + 1),
                view.cur(b + 2),
                view.cur(b + 3),
                view.cur(b + 4),
            );
            sink.add_gated(is_final_x_lo, rv[l] - val);
        }
        // Parity of canonical x equals top bit of ed25519_pubkey
        sink.add_gated(is_final_x_lo, view.cur(0) - F::from_u32(pk.pk_sign_bit));

        // u_cmp = 12 - xc[0] + 32*b0 in [0, 31] (5 bits at 135..140, b0 at 140, q_neg_x at 141)
        for b in 135..140 {
            let x = view.cur(b);
            sink.add_gated(is_final_x_lo, x * x - x);
        }
        let b0 = view.cur(140);
        let q_neg_x = view.cur(141);
        sink.add_gated(is_final_x_lo, b0 * b0 - b0);
        sink.add_gated(is_final_x_lo, q_neg_x * q_neg_x - q_neg_x);
        let u_cmp = pack_5_bits(
            view.cur(135),
            view.cur(136),
            view.cur(137),
            view.cur(138),
            view.cur(139),
        );
        sink.add_gated(is_final_x_lo, F::from_u32(12) - rv[0] + b0.mul_m31(32) - u_cmp);

        // 9 signed carries c_0..c_8 in {-1, 0, +1} from 18 bits at 142..160
        let mut cx_lo = [F::zero(); 9];
        for m in 0..9 {
            let cp = view.cur(142 + 2 * m);
            let cn = view.cur(142 + 2 * m + 1);
            sink.add_gated(is_final_x_lo, cp * cp - cp);
            sink.add_gated(is_final_x_lo, cn * cn - cn);
            cx_lo[m] = cp - cn;
        }
        for m in 0..9 {
            let x_t = pack_triplet(rx[3 * m], rx[3 * m + 1], rx[3 * m + 2]);
            let xc_t = pack_triplet(rv[3 * m], rv[3 * m + 1], rv[3 * m + 2]);
            let q_t = q_neg_x.mul_m31(if m == 0 { q_trip0 } else { q_trip_hi });
            let cin = if m == 0 { F::zero() } else { cx_lo[m - 1] };
            sink.add_gated(is_final_x_lo, x_t + q_t - xc_t + cin - cx_lo[m].mul_m31(32768));
        }
        sink.add_gated(is_final_x_lo, view.cur(COL_C_LINK) - cx_lo[8]);
        sink.add_gated(is_final_x_lo, view.cur(COL_DC_NEXT) - q_neg_x);
        sink.add_gated(is_final_x_lo, view.cur(COL_B0_HOLD) - b0);
        let mut gap_lo = F::zero();
        for l in 1..27 {
            gap_lo = gap_lo + (thirty_one - rv[l]);
        }
        sink.add_gated(is_final_x_lo, view.cur(COL_S_GAP_LO) - gap_lo);

        // --- Row 857: is_final_x_hi (173 constraints) ---
        for b in 0..120 {
            let x = view.cur(b);
            sink.add_gated(is_final_x_hi, x * x - x);
        }
        for l in 0..24 {
            let b = l * 5;
            let val = pack_5_bits(
                view.cur(b),
                view.cur(b + 1),
                view.cur(b + 2),
                view.cur(b + 3),
                view.cur(b + 4),
            );
            sink.add_gated(is_final_x_hi, rv[27 + l] - val);
        }
        let mut cx_hi = [F::zero(); 8];
        for idx in 0..8 {
            let cp = view.cur(120 + 2 * idx);
            let cn = view.cur(120 + 2 * idx + 1);
            sink.add_gated(is_final_x_hi, cp * cp - cp);
            sink.add_gated(is_final_x_hi, cn * cn - cn);
            cx_hi[idx] = cp - cn;
        }
        let q_neg_x_hi = view.cur(COL_DC_NEXT);
        let cx8_prev = view.prev1(COL_C_LINK);
        for idx in 0..8 {
            let m = 9 + idx;
            let x_t = pack_triplet(rx[3 * m], rx[3 * m + 1], rx[3 * m + 2]);
            let xc_t = pack_triplet(rv[3 * m], rv[3 * m + 1], rv[3 * m + 2]);
            let q_t = q_neg_x_hi.mul_m31(q_trip_hi);
            let cin = if idx == 0 { cx8_prev } else { cx_hi[idx - 1] };
            sink.add_gated(is_final_x_hi, x_t + q_t - xc_t + cin - cx_hi[idx].mul_m31(32768));
        }
        // Final carry c_16 == 0
        sink.add_gated(is_final_x_hi, cx_hi[7]);
        // Hold q_neg_x, b0, s_gap_lo from row 856
        sink.add_gated(is_final_x_hi, q_neg_x_hi - view.prev1(COL_DC_NEXT));
        let b0_h = view.cur(COL_B0_HOLD);
        sink.add_gated(is_final_x_hi, b0_h - view.prev1(COL_B0_HOLD));
        let s_gap_lo_h = view.cur(COL_S_GAP_LO);
        sink.add_gated(is_final_x_hi, s_gap_lo_h - view.prev1(COL_S_GAP_LO));
        // Strict x_canon < q: (s_gap_lo + sum_{l=27..50}(31 - xc[l]) + (1 - b0)) * gap_inv == 1
        let mut gap_total = s_gap_lo_h + (one - b0_h);
        for l in 27..51 {
            gap_total = gap_total + (thirty_one - rv[l]);
        }
        let gap_inv = view.cur(136);
        sink.add_gated(is_final_x_hi, gap_total * gap_inv - one);

        // --- Row 858: is_final_y (53 constraints) ---
        let mut cy = [F::zero(); 17];
        for m in 0..17 {
            let cp = view.cur(2 * m);
            let cn = view.cur(2 * m + 1);
            sink.add_gated(is_final_y, cp * cp - cp);
            sink.add_gated(is_final_y, cn * cn - cn);
            cy[m] = cp - cn;
        }
        let q_neg_y = view.cur(34);
        sink.add_gated(is_final_y, q_neg_y * q_neg_y - q_neg_y);
        for m in 0..17 {
            let y_t = pack_triplet(ry[3 * m], ry[3 * m + 1], ry[3 * m + 2]);
            let q_t = q_neg_y.mul_m31(if m == 0 { q_trip0 } else { q_trip_hi });
            let pky_t = F::from_u32(pk.pk_y_triplets[m]);
            let cin = if m == 0 { F::zero() } else { cy[m - 1] };
            sink.add_gated(is_final_y, y_t + q_t - pky_t + cin - cy[m].mul_m31(32768));
        }
        // Final carry c_16 == 0
        sink.add_gated(is_final_y, cy[16]);
    }
}
