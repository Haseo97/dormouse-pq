//! S-two Component + SIMD ComponentProver + fixed-shape compact codec + v0002 transcript
//! for the Dormouse scalar-hiding Circle STARK (592 trace cols, 1,024 rows, 0 preprocessed Merkle cols,
//! 852 sparse-Lagrange public columns, 2,135 degree-<=3 constraints).

#![allow(dead_code)]

use std::borrow::Cow;
use std::time::Instant;

use anyhow::{Result, anyhow};
use num_traits::Zero;
use stark_hidden_air::constraints::{
    AirField, ConstraintMask, ConstraintSink, N_CONSTRAINTS, PublicKeyUnpacked, TraceView,
    evaluate_all_constraints,
};
use stark_hidden_air::generate_public_columns_natural;
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use stark_hidden_air::table_data::{
    BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5_balanced,
};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::{Channel, Keccak256Channel};
use stwo::core::circle::{CirclePoint, CirclePointIndex};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::{FieldExpOps, batch_inverse};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriConfig, FriLayerProof, FriProof};
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig, TreeVec};
use stwo::core::poly::circle::{CanonicCoset, CircleDomain};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::utils::{
    bit_reverse, bit_reverse_coset_to_circle_domain_order, offset_bit_reversed_circle_domain_index,
};
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;
use stwo::core::verifier::verify as stwo_verify;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::{
    BaseColumn, VeryPackedBaseColumn, VeryPackedSecureColumnByCoords,
};
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo::prover::backend::simd::very_packed_m31::{
    LOG_N_VERY_PACKED_ELEMS, VeryPackedBaseField, VeryPackedSecureField,
};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation, PolyOps};
use stwo::prover::{
    CommitmentSchemeProver, ComponentProver, DomainEvaluationAccumulator, EvaluationMode, Trace,
    prove,
};

/// Empty preprocessed tree root: `keccak256(&[])`.
pub const EMPTY_PP_ROOT: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
    0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
    0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Pinned production PCS configuration (`b8_q22_f3`, pow_bits=16, last_layer_deg_bound=1).
pub fn pinned_pcs_config_v2() -> PcsConfig {
    PcsConfig {
        pow_bits: DEFAULT_POW_BITS,
        fri_config: FriConfig::new(
            DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND,
            DEFAULT_LOG_BLOWUP,
            DEFAULT_N_QUERIES,
            DEFAULT_FOLD_STEP,
        ),
        min_lifting_log_size: DEFAULT_MIN_LIFTING_LOG_SIZE,
    }
}

/// Mix ALL public inputs and constants into the Fiat-Shamir transcript BEFORE the first commitment:
/// 1. `DOMAIN_TAG_V2` ("dormouse-pq/stark-recovery/v0002", 32B)
/// 2. `CIRCUIT_CONSTANTS_DIGEST` (SHA-256 of basepoint table, SHA-512 IV/K, layout constants, 32B)
/// 3. `public_key` (32B Ed25519 public key)
/// 4. `context` (32B canonical journal digest)
/// 5. `PcsConfig::mix_into`
/// Notice: NO secret scalar is mixed into the channel.
pub fn init_channel_v2(
    channel: &mut impl Channel,
    public_key: &[u8; 32],
    context: &[u8; 32],
    config: &PcsConfig,
) {
    let mut words = [0u32; 32];
    for (block_idx, block) in
        [DOMAIN_TAG_V2, CIRCUIT_CONSTANTS_DIGEST, *public_key, *context].iter().enumerate()
    {
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            words[block_idx * 8 + i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
    }
    channel.mix_u32s(&words);
    config.mix_into(channel);
}

pub fn trace_mask_lens_vec() -> Vec<usize> {
    (0..N_TRACE_COLS).map(trace_mask_len).collect()
}

pub fn col_offsets(col: usize) -> &'static [isize] {
    if col < 128 {
        &[0, -1, -2, -3]
    } else if col < 192 {
        &[0, -2, -15]
    } else if col < 200 {
        &[0, -4]
    } else if col < 204 {
        &[0, -7, -16]
    } else if col < 295 || col == COL_DC {
        &[0]
    } else {
        &[0, -1]
    }
}

pub fn natural_cols_to_circle_evals(
    cols: &[Vec<u32>],
) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
    let domain = CanonicCoset::new(LOG_N_ROWS).circle_domain();
    cols.iter()
        .map(|col| {
            assert_eq!(col.len(), N_ROWS);
            let mut felts: Vec<BaseField> =
                col.iter().map(|&v| BaseField::from_u32_unchecked(v)).collect();
            bit_reverse_coset_to_circle_domain_order(&mut felts);
            CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                domain,
                BaseColumn::from_iter(felts),
            )
        })
        .collect()
}

pub fn precompute_public_polys() -> Vec<CircleCoefficients<SimdBackend>> {
    let pub_nat = generate_public_columns_natural();
    natural_cols_to_circle_evals(&pub_nat)
        .into_iter()
        .map(|ev| ev.interpolate())
        .collect()
}

/// Exact sparse circle-domain Lagrange evaluator for all 852 public columns (mirrors `stark-hidden-table`).
pub fn eval_public_columns_sparse(z: CirclePoint<SecureField>) -> Vec<SecureField> {
    let canonic = CanonicCoset::new(LOG_N_ROWS);
    let coset = canonic.coset();
    let v_d = coset_vanishing(coset, z);
    let g4_y = CirclePointIndex::subgroup_gen(2).to_point().y;
    let denom_const = -(g4_y * BaseField::from_u32_unchecked(N_ROWS as u32));
    let scale_even = v_d * denom_const.inverse();
    let scale_odd = -scale_even;

    let step = coset.step;
    let mut p = coset.initial_index.to_point();
    let one = SecureField::from(BaseField::from_u32_unchecked(1));
    let mut denoms = Vec::with_capacity(N_ACTIVE_ROWS);
    let mut h_ys = Vec::with_capacity(N_ACTIVE_ROWS);
    for _ in 0..N_ACTIVE_ROWS {
        let hx = z.x * p.x + z.y * p.y;
        let hy = z.y * p.x - z.x * p.y;
        denoms.push(one - hx);
        h_ys.push(hy);
        p = p + step;
    }
    let invs = batch_inverse(&denoms);
    let mut w = Vec::with_capacity(N_ACTIVE_ROWS);
    for r in 0..N_ACTIVE_ROWS {
        let sc = if (r & 1) == 0 { scale_even } else { scale_odd };
        w.push(sc * h_ys[r] * invs[r]);
    }
    let w4: Vec<[u32; 4]> = w
        .iter()
        .map(|&v| {
            let a = v.to_m31_array();
            [a[0].0, a[1].0, a[2].0, a[3].0]
        })
        .collect();
    let reduce = |x: u64| -> BaseField {
        let s1 = (x & (P as u64)) + (x >> 31);
        let s2 = (s1 & (P as u64)) + (s1 >> 31);
        let v = s2 as u32;
        BaseField::from_u32_unchecked(if v >= P { v - P } else { v })
    };
    let finish = |acc: [u64; 4]| -> SecureField {
        SecureField::from_m31_array([
            reduce(acc[0]),
            reduce(acc[1]),
            reduce(acc[2]),
            reduce(acc[3]),
        ])
    };
    let mut out = vec![SecureField::zero(); N_PUBLIC_COLS];
    let sum_range = |start: usize, end_incl: usize| -> SecureField {
        let mut acc = [0u64; 4];
        for r in start..=end_incl {
            for c in 0..4 {
                acc[c] += w4[r][c] as u64;
            }
        }
        finish(acc)
    };
    out[0] = sum_range(0, 3);
    out[1] = sum_range(4, 83);
    out[2] = sum_range(20, 83);
    out[3] = sum_range(8, 19);
    out[4] = w[84];
    out[5] = w[85];
    out[6] = w[86];
    out[7] = w[87];

    let mut k_acc = [[0u64; 4]; 4];
    let mut m_acc = [[0u64; 4]; 4];
    let add_scaled = |acc: &mut [u64; 4], val: u32, wr: [u32; 4]| {
        if val != 0 {
            let v = val as u64;
            for c in 0..4 {
                acc[c] += v * wr[c] as u64;
            }
        }
    };
    for r in 0..=3 {
        let a_iv = word_limbs_16(SHA512_IV[3 - r]);
        let e_iv = word_limbs_16(SHA512_IV[7 - r]);
        for l in 0..4 {
            add_scaled(&mut k_acc[l], a_iv[l], w4[r]);
            add_scaled(&mut m_acc[l], e_iv[l], w4[r]);
        }
    }
    for t in 0..80 {
        let kl = word_limbs_16(SHA512_K[t]);
        for l in 0..4 {
            add_scaled(&mut k_acc[l], kl[l], w4[4 + t]);
        }
    }
    let pad_w4 = word_limbs_16(0x8000_0000_0000_0000u64);
    let pad_w15 = word_limbs_16(256u64);
    for l in 0..4 {
        add_scaled(&mut m_acc[l], pad_w4[l], w4[8]);
        add_scaled(&mut m_acc[l], pad_w15[l], w4[19]);
    }
    for idx in 0..4 {
        let ivl = word_limbs_16(SHA512_IV[3 - idx]);
        for l in 0..4 {
            add_scaled(&mut k_acc[l], ivl[l], w4[84 + idx]);
        }
    }
    for l in 0..4 {
        out[8 + l] = finish(k_acc[l]);
        out[12 + l] = finish(m_acc[l]);
    }

    out[PUB_IS_WIN0_START] = w[ED_START_ROW];
    out[PUB_IS_WIN_LAST] = w[ED_START_ROW + (ED_N_WINDOWS - 1) * ED_ROWS_PER_WINDOW];

    let mut sc_shift_acc = [0u64; 4];
    for m in 1..16 {
        let r = SHA512_END_ROW + m * 4 * ED_ROWS_PER_WINDOW;
        for c in 0..4 {
            sc_shift_acc[c] += w4[r][c] as u64;
        }
    }
    let sc_shift_sf = finish(sc_shift_acc);
    out[PUB_IS_SC_SHIFT] = sc_shift_sf;

    for p_idx in 0..ED_ROWS_PER_WINDOW {
        let mut acc = [0u64; 4];
        for k in 0..ED_N_WINDOWS {
            let r = ED_START_ROW + k * ED_ROWS_PER_WINDOW + p_idx;
            for c in 0..4 {
                acc[c] += w4[r][c] as u64;
            }
        }
        out[PUB_IS_MUL_PHASE_BASE + p_idx] = finish(acc);
    }

    let ed_all = sum_range(ED_START_ROW, ED_END_ROW);
    out[PUB_IS_SC_HOLD] = ed_all - sc_shift_sf;

    let mut nib_shift_acc = [0u64; 4];
    for k in 0..ED_N_WINDOWS {
        if k % 4 != 0 {
            let r = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
            for c in 0..4 {
                nib_shift_acc[c] += w4[r][c] as u64;
            }
        }
    }
    out[PUB_IS_NIB_SHIFT] = finish(nib_shift_acc);
    out[PUB_IS_FINAL_X_LO] = w[ROW_FINAL_X_LO];
    out[PUB_IS_FINAL_X_HI] = w[ROW_FINAL_X_HI];
    out[PUB_IS_FINAL_Y] = w[ROW_FINAL_Y];

    let bias_ta = (out[PUB_IS_MUL_PHASE_BASE]
        + out[PUB_IS_MUL_PHASE_BASE + 2]
        + out[PUB_IS_MUL_PHASE_BASE + 4])
        * BaseField::from_u32_unchecked(16);
    let bias_tb = (out[PUB_IS_MUL_PHASE_BASE + 2] + out[PUB_IS_MUL_PHASE_BASE + 4])
        * BaseField::from_u32_unchecked(16);

    let mut ta_acc = [[[0u64; 4]; N_LIMBS_FQ]; TABLE_N_MULTIPLES];
    let mut tb_acc = [[[0u64; 4]; N_LIMBS_FQ]; TABLE_N_MULTIPLES];
    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        let w_r0 = w4[base];
        let w_r2 = w4[base + 2];
        let w_r4 = w4[base + 4];
        for j in 0..TABLE_N_MULTIPLES {
            let pt_off = (k * TABLE_N_MULTIPLES + j) * TABLE_POINT_BYTES;
            let ymx = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off..pt_off + 32]);
            let ypx = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off + 32..pt_off + 64]);
            let t2d = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off + 64..pt_off + 96]);
            for l in 0..N_LIMBS_FQ {
                let c_t2d = (t2d[l] as i32 + 16) as u64;
                let c_ymx = (ymx[l] as i32 + 16) as u64;
                let c_ypx = (ypx[l] as i32 + 16) as u64;
                let a = &mut ta_acc[j][l];
                let b = &mut tb_acc[j][l];
                for c in 0..4 {
                    a[c] += c_t2d * w_r0[c] as u64
                        + c_ymx * w_r2[c] as u64
                        + c_ypx * w_r4[c] as u64;
                    b[c] += c_ypx * w_r2[c] as u64 + c_ymx * w_r4[c] as u64;
                }
            }
        }
    }
    for j in 0..TABLE_N_MULTIPLES {
        for l in 0..N_LIMBS_FQ {
            out[PUB_TA_BASE + j * N_LIMBS_FQ + l] = finish(ta_acc[j][l]) - bias_ta;
            out[PUB_TB_BASE + j * N_LIMBS_FQ + l] = finish(tb_acc[j][l]) - bias_tb;
        }
    }
    out
}

// ============================================================================
// AirField implementations for SecureField (verifier) and VeryPackedBaseField (SIMD prover)
// ============================================================================

#[derive(Copy, Clone)]
struct SfAir(SecureField);

impl core::ops::Add for SfAir {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}
impl core::ops::Sub for SfAir {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}
impl core::ops::Mul for SfAir {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}
impl core::ops::Neg for SfAir {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}
impl AirField for SfAir {
    #[inline(always)]
    fn zero() -> Self {
        Self(SecureField::zero())
    }
    #[inline(always)]
    fn one() -> Self {
        Self(SecureField::from(BaseField::from_u32_unchecked(1)))
    }
    #[inline(always)]
    fn from_u32(v: u32) -> Self {
        Self(SecureField::from(BaseField::from_u32_unchecked(v)))
    }
    #[inline(always)]
    fn mul_m31(self, c: u32) -> Self {
        Self(self.0 * BaseField::from_u32_unchecked(c))
    }
}

#[derive(Copy, Clone)]
struct SimdAir(VeryPackedBaseField);

impl core::ops::Add for SimdAir {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}
impl core::ops::Sub for SimdAir {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}
impl core::ops::Mul for SimdAir {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}
impl core::ops::Neg for SimdAir {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}
impl AirField for SimdAir {
    #[inline(always)]
    fn zero() -> Self {
        Self(VeryPackedBaseField::zero())
    }
    #[inline(always)]
    fn one() -> Self {
        Self(VeryPackedBaseField::broadcast(BaseField::from_u32_unchecked(1)))
    }
    #[inline(always)]
    fn from_u32(v: u32) -> Self {
        Self(VeryPackedBaseField::broadcast(BaseField::from_u32_unchecked(v)))
    }
    #[inline(always)]
    fn mul_m31(self, c: u32) -> Self {
        Self(self.0 * VeryPackedBaseField::broadcast(BaseField::from_u32_unchecked(c)))
    }
}

// ============================================================================
// Counting helper (verifies exact constraint count for any ConstraintMask)
// ============================================================================

struct CountingView;
impl TraceView<SfAir> for CountingView {
    fn cur(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev1(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev2(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev3(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev4(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev7(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev15(&self, _: usize) -> SfAir { SfAir::zero() }
    fn prev16(&self, _: usize) -> SfAir { SfAir::zero() }
    fn pub_col(&self, _: usize) -> SfAir { SfAir::zero() }
}

struct CountingSink(usize);
impl ConstraintSink<SfAir> for CountingSink {
    fn add(&mut self, _: SfAir) {
        self.0 += 1;
    }
    fn add_gated(&mut self, _: SfAir, _: SfAir) {
        self.0 += 1;
    }
}

pub fn count_constraints_for_mask(mask: &ConstraintMask) -> usize {
    if *mask == ConstraintMask::ALL {
        return N_CONSTRAINTS;
    }
    let pk = PublicKeyUnpacked { pk_y_limbs: [0; 51], pk_y_triplets: [0; 17], pk_sign_bit: 0 };
    let mut sink = CountingSink(0);
    evaluate_all_constraints(&CountingView, &pk, mask, &mut sink);
    sink.0
}

// ============================================================================
// OODS Point View & Grouped-Selector Sink (Verifier)
// ============================================================================

struct OodsTraceView<'a> {
    trace_mask: &'a [Vec<SecureField>],
    pub_vals: &'a [SecureField],
}

impl TraceView<SfAir> for OodsTraceView<'_> {
    #[inline(always)]
    fn cur(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][0])
    }
    #[inline(always)]
    fn prev1(&self, col: usize) -> SfAir {
        // Both col < 128 ([0,-1,-2,-3]) and col >= 295 ([0,-1]) store -1 at index 1.
        SfAir(self.trace_mask[col][1])
    }
    #[inline(always)]
    fn prev2(&self, col: usize) -> SfAir {
        // col < 128: [0,-1,-2,-3] -> index 2; col in 128..192: [0,-2,-15] -> index 1.
        let idx = if col < 128 { 2 } else { 1 };
        SfAir(self.trace_mask[col][idx])
    }
    #[inline(always)]
    fn prev3(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][3])
    }
    #[inline(always)]
    fn prev4(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][1])
    }
    #[inline(always)]
    fn prev7(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][1])
    }
    #[inline(always)]
    fn prev15(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][2])
    }
    #[inline(always)]
    fn prev16(&self, col: usize) -> SfAir {
        SfAir(self.trace_mask[col][2])
    }
    #[inline(always)]
    fn pub_col(&self, idx: usize) -> SfAir {
        SfAir(self.pub_vals[idx])
    }
}

struct OodsPointSink<'a> {
    acc: &'a mut PointEvaluationAccumulator,
    denom_inv: SecureField,
}

impl<'a> OodsPointSink<'a> {
    fn new(acc: &'a mut PointEvaluationAccumulator, denom_inv: SecureField) -> Self {
        Self { acc, denom_inv }
    }

    fn flush(&mut self) {}
}

impl ConstraintSink<SfAir> for OodsPointSink<'_> {
    #[inline]
    fn add(&mut self, val: SfAir) {
        self.acc.accumulate(self.denom_inv * val.0);
    }

    #[inline]
    fn add_gated(&mut self, sel: SfAir, inner: SfAir) {
        self.acc.accumulate(self.denom_inv * sel.0 * inner.0);
    }
}

// ============================================================================
// SIMD Domain View & Sink (Prover)
// ============================================================================

const SHIFT_OFFSETS: [isize; 7] = [-1, -2, -3, -4, -7, -15, -16];
const N_PACKED_ELEMS: usize = 1 << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS); // 32

struct SimdTraceView<'a> {
    trace_cols: &'a [&'a CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
    pub_cols: &'a [CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
    vec_row: usize,
    shift_indices: [[usize; N_PACKED_ELEMS]; 7],
    // Pre-cached shifted values for heavily reused SHA-512 bit columns (prev1/2/3 on a,e; prev2/15 on w)
    a_prev1: [VeryPackedBaseField; 64],
    a_prev2: [VeryPackedBaseField; 64],
    a_prev3: [VeryPackedBaseField; 64],
    e_prev1: [VeryPackedBaseField; 64],
    e_prev2: [VeryPackedBaseField; 64],
    e_prev3: [VeryPackedBaseField; 64],
    w_prev2: [VeryPackedBaseField; 64],
    w_prev15: [VeryPackedBaseField; 64],
}

impl<'a> SimdTraceView<'a> {
    #[inline(always)]
    fn load_shifted(
        col: &CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>,
        indices: &[usize; N_PACKED_ELEMS],
    ) -> VeryPackedBaseField {
        VeryPackedBaseField::from_array(std::array::from_fn(|i| col.at(indices[i])))
    }

    fn new(
        trace_cols: &'a [&'a CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
        pub_cols: &'a [CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
        vec_row: usize,
        domain_log_size: u32,
        eval_domain_log_size: u32,
    ) -> Self {
        let base_idx = vec_row << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS);
        let shift_indices: [[usize; N_PACKED_ELEMS]; 7] = std::array::from_fn(|k| {
            let off = SHIFT_OFFSETS[k];
            std::array::from_fn(|i| {
                offset_bit_reversed_circle_domain_index(
                    base_idx + i,
                    domain_log_size,
                    eval_domain_log_size,
                    off,
                )
            })
        });
        let a_prev1 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_A_BITS + i], &shift_indices[0]));
        let a_prev2 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_A_BITS + i], &shift_indices[1]));
        let a_prev3 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_A_BITS + i], &shift_indices[2]));
        let e_prev1 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_E_BITS + i], &shift_indices[0]));
        let e_prev2 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_E_BITS + i], &shift_indices[1]));
        let e_prev3 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_E_BITS + i], &shift_indices[2]));
        let w_prev2 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_W_BITS + i], &shift_indices[1]));
        let w_prev15 = std::array::from_fn(|i| Self::load_shifted(trace_cols[COL_W_BITS + i], &shift_indices[5]));
        Self {
            trace_cols,
            pub_cols,
            vec_row,
            shift_indices,
            a_prev1,
            a_prev2,
            a_prev3,
            e_prev1,
            e_prev2,
            e_prev3,
            w_prev2,
            w_prev15,
        }
    }
}

impl TraceView<SimdAir> for SimdTraceView<'_> {
    #[inline(always)]
    fn cur(&self, col: usize) -> SimdAir {
        unsafe {
            let vp = VeryPackedBaseColumn::transform_under_ref(&self.trace_cols.get_unchecked(col).values);
            SimdAir(*vp.data.get_unchecked(self.vec_row))
        }
    }
    #[inline(always)]
    fn prev1(&self, col: usize) -> SimdAir {
        if col < 64 {
            return SimdAir(self.a_prev1[col]);
        }
        if col < 128 {
            return SimdAir(self.e_prev1[col - 64]);
        }
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[0]))
    }
    #[inline(always)]
    fn prev2(&self, col: usize) -> SimdAir {
        if col < 64 {
            return SimdAir(self.a_prev2[col]);
        }
        if col < 128 {
            return SimdAir(self.e_prev2[col - 64]);
        }
        if col < 192 {
            return SimdAir(self.w_prev2[col - 128]);
        }
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[1]))
    }
    #[inline(always)]
    fn prev3(&self, col: usize) -> SimdAir {
        if col < 64 {
            return SimdAir(self.a_prev3[col]);
        }
        if col < 128 {
            return SimdAir(self.e_prev3[col - 64]);
        }
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[2]))
    }
    #[inline(always)]
    fn prev4(&self, col: usize) -> SimdAir {
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[3]))
    }
    #[inline(always)]
    fn prev7(&self, col: usize) -> SimdAir {
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[4]))
    }
    #[inline(always)]
    fn prev15(&self, col: usize) -> SimdAir {
        if (128..192).contains(&col) {
            return SimdAir(self.w_prev15[col - 128]);
        }
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[5]))
    }
    #[inline(always)]
    fn prev16(&self, col: usize) -> SimdAir {
        SimdAir(Self::load_shifted(self.trace_cols[col], &self.shift_indices[6]))
    }
    #[inline(always)]
    fn pub_col(&self, idx: usize) -> SimdAir {
        unsafe {
            let vp = VeryPackedBaseColumn::transform_under_ref(&self.pub_cols.get_unchecked(idx).values);
            SimdAir(*vp.data.get_unchecked(self.vec_row))
        }
    }
}

struct SimdConstraintSink<'a> {
    random_coeff_powers: &'a [SecureField],
    idx: usize,
    row_res: VeryPackedSecureField,
}

impl ConstraintSink<SimdAir> for SimdConstraintSink<'_> {
    #[inline(always)]
    fn add(&mut self, val: SimdAir) {
        self.row_res += VeryPackedSecureField::broadcast(self.random_coeff_powers[self.idx]) * val.0;
        self.idx += 1;
    }
}

// ============================================================================
// HiddenComponent implementing Component + ComponentProver<SimdBackend>
// ============================================================================

pub struct HiddenComponent<'a> {
    pub pk: PublicKeyUnpacked,
    pub mask: ConstraintMask,
    pub public_polys: &'a [CircleCoefficients<SimdBackend>],
    n_constraints_cached: usize,
}

impl<'a> HiddenComponent<'a> {
    pub fn new(
        pk: PublicKeyUnpacked,
        mask: ConstraintMask,
        public_polys: &'a [CircleCoefficients<SimdBackend>],
    ) -> Self {
        let n_constraints_cached = count_constraints_for_mask(&mask);
        Self { pk, mask, public_polys, n_constraints_cached }
    }
}

impl Component for HiddenComponent<'_> {
    fn n_constraints(&self) -> usize {
        self.n_constraints_cached
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1 // degree <= 3
    }

    fn trace_log_degree_bounds(&self) -> TreeVec<ColumnVec<u32>> {
        TreeVec::new(vec![vec![], vec![LOG_N_ROWS; N_TRACE_COLS]])
    }

    fn mask_points(
        &self,
        point: CirclePoint<SecureField>,
        max_log_degree_bound: u32,
    ) -> TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>> {
        let step = CanonicCoset::new(max_log_degree_bound).step();
        let p0 = point;
        let pm1 = point + step.mul_signed(-1).into_ef();
        let pm2 = point + step.mul_signed(-2).into_ef();
        let pm3 = point + step.mul_signed(-3).into_ef();
        let pm4 = point + step.mul_signed(-4).into_ef();
        let pm7 = point + step.mul_signed(-7).into_ef();
        let pm15 = point + step.mul_signed(-15).into_ef();
        let pm16 = point + step.mul_signed(-16).into_ef();

        let mut trace_masks = Vec::with_capacity(N_TRACE_COLS);
        for c in 0..N_TRACE_COLS {
            if c < 128 {
                trace_masks.push(vec![p0, pm1, pm2, pm3]);
            } else if c < 192 {
                trace_masks.push(vec![p0, pm2, pm15]);
            } else if c < 200 {
                trace_masks.push(vec![p0, pm4]);
            } else if c < 204 {
                trace_masks.push(vec![p0, pm7, pm16]);
            } else if c < 295 || c == COL_DC {
                trace_masks.push(vec![p0]);
            } else {
                trace_masks.push(vec![p0, pm1]);
            }
        }
        TreeVec::new(vec![vec![], trace_masks])
    }

    fn preprocessed_column_indices(&self) -> ColumnVec<usize> {
        vec![]
    }

    fn evaluate_constraint_quotients_at_point(
        &self,
        point: CirclePoint<SecureField>,
        mask: &TreeVec<ColumnVec<Vec<SecureField>>>,
        evaluation_accumulator: &mut PointEvaluationAccumulator,
        max_log_degree_bound: u32,
    ) {
        let denom_inv =
            coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let pub_vals = eval_public_columns_sparse(point);
        let view = OodsTraceView { trace_mask: &mask[1], pub_vals: &pub_vals };
        let mut sink = OodsPointSink::new(evaluation_accumulator, denom_inv);
        evaluate_all_constraints(&view, &self.pk, &self.mask, &mut sink);
        sink.flush();
    }
}

// Adapted from StarkWare's S-two (commit d5a6afa9, Apache License 2.0, see stark/vendor/LICENSE):
// crates/constraint-framework/src/prover/component_prover.rs. This covers `subdomain_eval_domain` and the
// `ComponentProver` impl below. Changed for the fixed Dormouse trace and its in-memory public columns.
fn subdomain_eval_domain(max_constraint_log_degree_bound: u32, log_expansion: u32) -> CircleDomain {
    let committed_domain =
        CanonicCoset::new(max_constraint_log_degree_bound + log_expansion).circle_domain();
    committed_domain.split(log_expansion).0
}

impl ComponentProver<SimdBackend> for HiddenComponent<'_> {
    fn evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, SimdBackend>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<SimdBackend>,
    ) {
        if self.n_constraints() == 0 {
            return;
        }
        let max_log_bound = self.max_constraint_log_degree_bound();
        let trace_domain = CanonicCoset::new(LOG_N_ROWS);
        let mode = evaluation_accumulator.evaluation_mode();

        let eval_domain = match mode {
            EvaluationMode::SubDomain { log_expansion } => {
                subdomain_eval_domain(max_log_bound, log_expansion)
            }
            EvaluationMode::ExtendToEvalDomain => CanonicCoset::new(max_log_bound).circle_domain(),
        };

        let eval_twiddles = SimdBackend::precompute_twiddles(eval_domain.half_coset);
        let trace_evals: Vec<Cow<'_, CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>> =
            match mode {
                EvaluationMode::SubDomain { .. } => {
                    trace.polys[1].iter().map(|c| Cow::Borrowed(&c.evals)).collect()
                }
                EvaluationMode::ExtendToEvalDomain => trace.polys[1]
                    .iter()
                    .map(|c| Cow::Owned(c.get_evaluation_on_domain(eval_domain, &eval_twiddles)))
                    .collect(),
            };
        let trace_refs: Vec<&CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> =
            trace_evals.iter().map(|c| c.as_ref()).collect();

        // Evaluate all 852 public columns in memory on the EXACT same `eval_domain`.
        let pub_evals: Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> = self
            .public_polys
            .iter()
            .map(|poly| poly.evaluate_with_twiddles(eval_domain, &eval_twiddles))
            .collect();

        let log_expand = eval_domain.log_size() - trace_domain.log_size();
        let mut denom_inv: Vec<BaseField> = (0..1 << log_expand)
            .map(|i| coset_vanishing(trace_domain.coset(), eval_domain.at(i)).inverse())
            .collect();
        bit_reverse(&mut denom_inv);

        let [mut accum] =
            evaluation_accumulator.columns([(eval_domain.log_size(), self.n_constraints())]);
        accum.random_coeff_powers.reverse();

        let col = unsafe { VeryPackedSecureColumnByCoords::transform_under_mut(accum.col) };
        let n_vec_rows = 1 << (eval_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS);

        for (vec_row, mut chunk) in (0..n_vec_rows).zip(col.chunks_mut(1)) {
            let view = SimdTraceView::new(
                &trace_refs,
                &pub_evals,
                vec_row,
                trace_domain.log_size(),
                eval_domain.log_size(),
            );
            let mut sink = SimdConstraintSink {
                random_coeff_powers: &accum.random_coeff_powers,
                idx: 0,
                row_res: VeryPackedSecureField::zero(),
            };
            evaluate_all_constraints(&view, &self.pk, &self.mask, &mut sink);
            debug_assert_eq!(sink.idx, self.n_constraints());

            unsafe {
                let row_denom_inv = VeryPackedBaseField::broadcast(
                    denom_inv[vec_row
                        >> (trace_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS)],
                );
                chunk.set_packed(0, chunk.packed_at(0) + sink.row_res * row_denom_inv);
            }
        }
    }
}

// ============================================================================
// Fixed-shape compact proof encoder & decoder (v2, NO preprocessed tree)
// ============================================================================

pub fn encode_fixed_v2(
    proof: &StarkProof<Keccak256MerkleHasher>,
    trace_mask_lens: &[usize],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(120_000);
    let push_base = |out: &mut Vec<u8>, v: BaseField| out.extend_from_slice(&v.0.to_le_bytes());
    let push_secure = |out: &mut Vec<u8>, v: SecureField| {
        for m in v.to_m31_array() {
            out.extend_from_slice(&m.0.to_le_bytes());
        }
    };
    let push_decomm =
        |out: &mut Vec<u8>, d: &MerkleDecommitmentLifted<Keccak256MerkleHasher>| {
            let len: u16 = d.hash_witness.len().try_into().expect("hash_witness len > u16");
            out.extend_from_slice(&len.to_le_bytes());
            for h in &d.hash_witness {
                out.extend_from_slice(&h.0);
            }
        };
    let push_fri_layer = |out: &mut Vec<u8>, layer: &FriLayerProof<Keccak256MerkleHasher>| {
        let len: u16 = layer.fri_witness.len().try_into().expect("fri_witness len > u16");
        out.extend_from_slice(&len.to_le_bytes());
        for &v in &layer.fri_witness {
            push_secure(out, v);
        }
        push_decomm(out, &layer.decommitment);
        out.extend_from_slice(&layer.commitment.0);
    };

    assert_eq!(proof.commitments.len(), 3);
    assert_eq!(proof.commitments[0].0, EMPTY_PP_ROOT);
    out.extend_from_slice(&proof.commitments[1].0);
    out.extend_from_slice(&proof.commitments[2].0);

    assert!(proof.sampled_values[0].is_empty());
    assert_eq!(proof.sampled_values[1].len(), trace_mask_lens.len());
    for (col, &mlen) in proof.sampled_values[1].iter().zip(trace_mask_lens.iter()) {
        assert_eq!(col.len(), mlen);
        for &v in col {
            push_secure(&mut out, v);
        }
    }
    assert_eq!(proof.sampled_values[2].len(), N_COMPOSITION_COLS);
    for col in &proof.sampled_values[2] {
        assert_eq!(col.len(), 1);
        push_secure(&mut out, col[0]);
    }

    assert!(proof.decommitments[0].hash_witness.is_empty());
    push_decomm(&mut out, &proof.decommitments[1]);
    push_decomm(&mut out, &proof.decommitments[2]);

    assert!(proof.queried_values[0].is_empty());
    let q_len = proof.queried_values[1][0].len();
    assert!(q_len >= 1 && q_len <= u8::MAX as usize);
    out.push(q_len as u8);
    for col in &proof.queried_values[1] {
        assert_eq!(col.len(), q_len);
        for &v in col {
            push_base(&mut out, v);
        }
    }
    assert_eq!(proof.queried_values[2].len(), N_COMPOSITION_COLS);
    for col in &proof.queried_values[2] {
        assert_eq!(col.len(), q_len);
        for &v in col {
            push_base(&mut out, v);
        }
    }

    out.extend_from_slice(&proof.proof_of_work.to_le_bytes());

    push_fri_layer(&mut out, &proof.fri_proof.first_layer);
    assert_eq!(proof.fri_proof.inner_layers.len(), N_FRI_INNER_LAYERS);
    for layer in &proof.fri_proof.inner_layers {
        push_fri_layer(&mut out, layer);
    }
    let last_coeffs = &*proof.fri_proof.last_layer_poly;
    assert_eq!(last_coeffs.len(), N_FRI_LAST_LAYER_COEFFS);
    for &c in last_coeffs {
        push_secure(&mut out, c);
    }
    out
}

pub fn decode_fixed_v2(
    data: &[u8],
    config: PcsConfig,
    trace_mask_lens: &[usize],
) -> Result<StarkProof<Keccak256MerkleHasher>, &'static str> {
    let mut pos = 0usize;
    let read = |pos: &mut usize, n: usize| -> Result<&[u8], &'static str> {
        let end = pos.checked_add(n).ok_or("overflow")?;
        if end > data.len() {
            return Err("unexpected EOF");
        }
        let s = &data[*pos..end];
        *pos = end;
        Ok(s)
    };
    let read_u8 = |pos: &mut usize| -> Result<u8, &'static str> { Ok(read(pos, 1)?[0]) };
    let read_u16 = |pos: &mut usize| -> Result<u16, &'static str> {
        let b = read(pos, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    };
    let read_u64 = |pos: &mut usize| -> Result<u64, &'static str> {
        let b = read(pos, 8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    };
    let read_base = |pos: &mut usize| -> Result<BaseField, &'static str> {
        let b = read(pos, 4)?;
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if v >= P {
            return Err("non-canonical M31");
        }
        Ok(BaseField::from_u32_unchecked(v))
    };
    let read_secure = |pos: &mut usize| -> Result<SecureField, &'static str> {
        Ok(SecureField::from_m31_array([
            read_base(pos)?,
            read_base(pos)?,
            read_base(pos)?,
            read_base(pos)?,
        ]))
    };
    let read_hash = |pos: &mut usize| -> Result<Keccak256Hash, &'static str> {
        let b = read(pos, 32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(b);
        Ok(Keccak256Hash(arr))
    };
    let read_decomm =
        |pos: &mut usize| -> Result<MerkleDecommitmentLifted<Keccak256MerkleHasher>, &'static str> {
            let n = read_u16(pos)? as usize;
            if n > 2048 {
                return Err("decomm too long");
            }
            let mut hash_witness = Vec::with_capacity(n);
            for _ in 0..n {
                hash_witness.push(read_hash(pos)?);
            }
            Ok(MerkleDecommitmentLifted { hash_witness })
        };
    let read_fri =
        |pos: &mut usize| -> Result<FriLayerProof<Keccak256MerkleHasher>, &'static str> {
            let n = read_u16(pos)? as usize;
            if n > 2048 {
                return Err("fri witness too long");
            }
            let mut fri_witness = Vec::with_capacity(n);
            for _ in 0..n {
                fri_witness.push(read_secure(pos)?);
            }
            let decommitment = read_decomm(pos)?;
            let commitment = read_hash(pos)?;
            Ok(FriLayerProof { fri_witness, decommitment, commitment })
        };

    let c1 = read_hash(&mut pos)?;
    let c2 = read_hash(&mut pos)?;
    let commitments = vec![Keccak256Hash(EMPTY_PP_ROOT), c1, c2];

    let mut sv1 = Vec::with_capacity(trace_mask_lens.len());
    for &mlen in trace_mask_lens {
        let mut col = Vec::with_capacity(mlen);
        for _ in 0..mlen {
            col.push(read_secure(&mut pos)?);
        }
        sv1.push(col);
    }
    let mut sv2 = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        sv2.push(vec![read_secure(&mut pos)?]);
    }
    let sampled_values = vec![Vec::new(), sv1, sv2];

    let d1 = read_decomm(&mut pos)?;
    let d2 = read_decomm(&mut pos)?;
    let decommitments = vec![MerkleDecommitmentLifted::empty(), d1, d2];

    let q_len = read_u8(&mut pos)? as usize;
    if q_len == 0 || q_len > config.fri_config.n_queries {
        return Err("invalid q_len");
    }
    let mut qv1 = Vec::with_capacity(trace_mask_lens.len());
    for _ in 0..trace_mask_lens.len() {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(read_base(&mut pos)?);
        }
        qv1.push(col);
    }
    let mut qv2 = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(read_base(&mut pos)?);
        }
        qv2.push(col);
    }
    let queried_values = vec![Vec::new(), qv1, qv2];

    let proof_of_work = read_u64(&mut pos)?;
    let first_layer = read_fri(&mut pos)?;
    let mut inner_layers = Vec::with_capacity(N_FRI_INNER_LAYERS);
    for _ in 0..N_FRI_INNER_LAYERS {
        inner_layers.push(read_fri(&mut pos)?);
    }
    let mut last_coeffs = Vec::with_capacity(N_FRI_LAST_LAYER_COEFFS);
    for _ in 0..N_FRI_LAST_LAYER_COEFFS {
        last_coeffs.push(read_secure(&mut pos)?);
    }
    if pos != data.len() {
        return Err("trailing bytes");
    }
    Ok(StarkProof(CommitmentSchemeProof {
        config,
        commitments: TreeVec(commitments),
        sampled_values: TreeVec(sampled_values),
        decommitments: TreeVec(decommitments),
        queried_values: TreeVec(queried_values),
        proof_of_work,
        fri_proof: FriProof {
            first_layer,
            inner_layers,
            last_layer_poly: LinePoly::new(last_coeffs),
        },
    }))
}

// ============================================================================
// High-level prove + native verify helpers
// ============================================================================

pub fn prove_hidden_trace(
    trace_natural: &[Vec<u32>],
    public_key: &[u8; 32],
    context: &[u8; 32],
    cfg: PcsConfig,
    mask: ConstraintMask,
    public_polys: &[CircleCoefficients<SimdBackend>],
) -> Result<(StarkProof<Keccak256MerkleHasher>, Vec<u8>, f64)> {
    let pk = PublicKeyUnpacked::from_pubkey(public_key)
        .ok_or_else(|| anyhow!("non-canonical ed25519_pubkey (y >= q)"))?;
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(LOG_N_ROWS + 1 + cfg.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    let t0 = Instant::now();
    let channel = &mut Keccak256Channel::default();
    init_channel_v2(channel, public_key, context, &cfg);

    let mut cs =
        CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(cfg, &twiddles);
    // Tree 0: empty preprocessed tree
    let tb0 = cs.tree_builder();
    tb0.commit(channel);
    assert_eq!(cs.trees[0].commitment.root().0, EMPTY_PP_ROOT);

    // Tree 1: 592 committed trace columns
    let mut tb1 = cs.tree_builder();
    tb1.extend_evals(natural_cols_to_circle_evals(trace_natural));
    tb1.commit(channel);

    let component = HiddenComponent::new(pk, mask, public_polys);
    let proof = prove::<SimdBackend, Keccak256MerkleChannel>(&[&component], channel, cs)
        .map_err(|e| anyhow!("S-two prove failed: {e:?}"))?;
    let prove_secs = t0.elapsed().as_secs_f64();

    let mask_lens = trace_mask_lens_vec();
    let encoded = encode_fixed_v2(&proof, &mask_lens);
    Ok((proof, encoded, prove_secs))
}

pub fn verify_hidden_proof_bytes(
    proof_bytes: &[u8],
    public_key: &[u8; 32],
    context: &[u8; 32],
    cfg: PcsConfig,
    public_polys: &[CircleCoefficients<SimdBackend>],
) -> Result<f64> {
    let t0 = Instant::now();
    let pk = PublicKeyUnpacked::from_pubkey(public_key)
        .ok_or_else(|| anyhow!("non-canonical ed25519_pubkey (y >= q)"))?;
    let mask_lens = trace_mask_lens_vec();
    let decoded = decode_fixed_v2(proof_bytes, cfg, &mask_lens)
        .map_err(|e| anyhow!("decode_fixed_v2 failed: {e}"))?;

    let v_ch = &mut Keccak256Channel::default();
    init_channel_v2(v_ch, public_key, context, &cfg);
    let v_cs = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(cfg);
    let v_comp = HiddenComponent::new(pk, ConstraintMask::ALL, public_polys);
    let sizes = v_comp.trace_log_degree_bounds();
    v_cs.commit(Keccak256Hash(EMPTY_PP_ROOT), &sizes[0], v_ch);
    v_cs.commit(decoded.commitments[1], &sizes[1], v_ch);
    stwo_verify(&[&v_comp], v_ch, v_cs, decoded)
        .map_err(|e| anyhow!("S-two native verify failed: {e:?}"))?;
    Ok(t0.elapsed().as_secs_f64() * 1000.0)
}
