//! Production S-two `Component` for the Dormouse scalar-hiding Circle STARK verifier (v0002).
//!
//! Uses ONLY compile-time constants for all shapes, parameters, and circuit digest.
//! Evaluates all 852 public columns at the out-of-domain point via a cross-contract call to
//! the fixed immutable `stark-hidden-table` contract address stored at construction time.

use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use soroban_sdk::{Address, Bytes, BytesN, Env, contractclient};
use stark_hidden_air::constraints::{
    AirField, ConstraintMask, ConstraintSink, N_CONSTRAINTS, PublicKeyUnpacked, TraceView,
    evaluate_all_constraints,
};
use stark_hidden_air::params::{
    CIRCUIT_CONSTANTS_DIGEST, COL_DC, DEFAULT_FOLD_STEP, DEFAULT_LOG_BLOWUP,
    DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND, DEFAULT_MIN_LIFTING_LOG_SIZE, DEFAULT_N_QUERIES,
    DEFAULT_POW_BITS, DOMAIN_TAG_V2, LOG_N_ROWS, N_PUBLIC_COLS, N_TRACE_COLS, trace_mask_len,
};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::Channel;
use stwo::core::circle::CirclePoint;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;

/// Typed client interface matching `StarkHiddenTableContract::eval_table`.
#[contractclient(name = "StarkHiddenTableClient")]
pub trait StarkHiddenTable {
    fn eval_table(env: Env, px: BytesN<16>, py: BytesN<16>) -> Bytes;
}

/// Compile-time pinned PCS configuration (never read from proof).
#[inline]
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

/// Compile-time pinned mask lengths for all 592 trace columns.
pub fn pinned_trace_mask_lens() -> Vec<usize> {
    (0..N_TRACE_COLS).map(trace_mask_len).collect()
}

/// Mix ALL public inputs and constants into the Fiat-Shamir channel BEFORE the first commitment:
///   1. `DOMAIN_TAG_V2` (`dormouse-pq/stark-recovery/v0002`, 32 B)
///   2. `CIRCUIT_CONSTANTS_DIGEST` (32 B)
///   3. `public_key` (32 B Ed25519 public key)
///   4. `context` (32 B canonical journal SHA-256 digest)
///   5. `PcsConfig::mix_into`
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
        SfAir(self.trace_mask[col][1])
    }
    #[inline(always)]
    fn prev2(&self, col: usize) -> SfAir {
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

/// Grouped-selector accumulator sink using `PointEvaluationAccumulator::accumulate_scaled`
/// so consecutive constraints sharing a selector pay only ONE `denom_inv * sel` QM31 multiply.
struct GroupedOodsSink<'a> {
    acc: &'a mut PointEvaluationAccumulator,
    denom_inv: SecureField,
    cur_sel: Option<SecureField>,
    buf: Vec<SecureField>,
}

impl<'a> GroupedOodsSink<'a> {
    fn new(acc: &'a mut PointEvaluationAccumulator, denom_inv: SecureField) -> Self {
        Self { acc, denom_inv, cur_sel: None, buf: Vec::with_capacity(256) }
    }

    #[inline]
    fn flush(&mut self) {
        if let Some(sel) = self.cur_sel.take() {
            if !self.buf.is_empty() {
                self.acc.accumulate_scaled(self.denom_inv * sel, self.buf.drain(..));
            }
        }
    }
}

impl ConstraintSink<SfAir> for GroupedOodsSink<'_> {
    #[inline]
    fn add(&mut self, val: SfAir) {
        self.flush();
        self.acc.accumulate(self.denom_inv * val.0);
    }

    #[inline]
    fn add_gated(&mut self, sel: SfAir, inner: SfAir) {
        if self.cur_sel != Some(sel.0) {
            self.flush();
            self.cur_sel = Some(sel.0);
        }
        self.buf.push(inner.0);
    }
}

fn encode_sf(env: &Env, v: SecureField) -> BytesN<16> {
    let a = v.to_m31_array();
    let mut b = [0u8; 16];
    for i in 0..4 {
        b[i * 4..i * 4 + 4].copy_from_slice(&a[i].0.to_le_bytes());
    }
    BytesN::from_array(env, &b)
}

fn decode_public_evals(raw: &Bytes) -> Vec<SecureField> {
    assert_eq!(raw.len() as usize, N_PUBLIC_COLS * 16, "table output length mismatch");
    let mut buf = vec![0u8; N_PUBLIC_COLS * 16];
    raw.copy_into_slice(&mut buf);
    let mut out = Vec::with_capacity(N_PUBLIC_COLS);
    for c in 0..N_PUBLIC_COLS {
        let base = c * 16;
        let mut m = [BaseField::from_u32_unchecked(0); 4];
        for i in 0..4 {
            let v = u32::from_le_bytes([
                buf[base + i * 4],
                buf[base + i * 4 + 1],
                buf[base + i * 4 + 2],
                buf[base + i * 4 + 3],
            ]);
            assert!(v < P, "non-canonical M31 from table contract");
            m[i] = BaseField::from_u32_unchecked(v);
        }
        out.push(SecureField::from_m31_array(m));
    }
    out
}

pub struct HiddenVerifierComponent<'a> {
    pub env: &'a Env,
    pub table_addr: &'a Address,
    pub pk: PublicKeyUnpacked,
}

impl Component for HiddenVerifierComponent<'_> {
    fn n_constraints(&self) -> usize {
        N_CONSTRAINTS
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1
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
        // Fetch all 852 public column evaluations from the pinned immutable table contract.
        let table_client = StarkHiddenTableClient::new(self.env, self.table_addr);
        let px = encode_sf(self.env, point.x);
        let py = encode_sf(self.env, point.y);
        let raw_table = table_client.eval_table(&px, &py);
        let pub_vals = decode_public_evals(&raw_table);

        let denom_inv =
            coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let view = OodsTraceView { trace_mask: &mask[1], pub_vals: &pub_vals };
        let mut sink = GroupedOodsSink::new(evaluation_accumulator, denom_inv);
        evaluate_all_constraints(&view, &self.pk, &ConstraintMask::ALL, &mut sink);
        sink.flush();
    }
}
