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
    DEFAULT_POW_BITS, DOMAIN_TAG_V2, LOG_N_ROWS, N_PUB_TABLE_HALF, N_PUBLIC_COLS, N_TRACE_COLS,
    PUB_TA_BASE, PUB_TB_BASE, trace_mask_len,
};
use stark_hidden_air::qm31_fast::{self, Q};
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
    fn fold_conv51(p: &[Self; 51], q: &[Self; 51]) -> [Self; 51] {
        let out = qm31_fast::fold_conv51(&p.map(to_q), &q.map(to_q));
        out.map(from_q)
    }
    fn table_select_sums<V: TraceView<Self>>(
        view: &V,
        pos: &[Self; 8],
        neg: &[Self; 8],
    ) -> ([Self; 51], [Self; 51]) {
        let half = |base: usize| -> Vec<Q> {
            (0..N_PUB_TABLE_HALF).map(|i| to_q(view.pub_col(base + i))).collect()
        };
        let (ta, tb) = (half(PUB_TA_BASE), half(PUB_TB_BASE));
        let (sel_t, sel_xy) =
            qm31_fast::table_select_sums(&pos.map(to_q), &neg.map(to_q), &ta, &tb);
        (sel_t.map(from_q), sel_xy.map(from_q))
    }
}

#[inline(always)]
fn to_q(v: SfAir) -> Q {
    v.0.to_m31_array().map(|x| x.0)
}

#[inline(always)]
fn from_q(v: Q) -> SfAir {
    SfAir(SecureField::from_m31_array(v.map(BaseField::from_u32_unchecked)))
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

/// Horner accumulator over all constraints, `acc = sum_i alpha^(N-1-i) * sel_i * v_i`.
/// Consecutive constraints that share a selector pay only one selector product.
/// The common factor `denom_inv` is applied once at the end, by the caller.
struct GroupedOodsSink {
    alpha: SecureField,
    acc: SecureField,
    cur_sel: SecureField,
    group: SecureField,
    n: u32,
}

impl GroupedOodsSink {
    fn new(alpha: SecureField) -> Self {
        let zero = SecureField::zero();
        Self { alpha, acc: zero, cur_sel: zero, group: zero, n: 0 }
    }

    fn flush(&mut self) {
        if self.n == 0 {
            return;
        }
        let mut pow = self.alpha;
        if self.n > 1 {
            // alpha^n by squaring, from the second-highest bit of n down
            let mut bit = 1u32 << (31 - self.n.leading_zeros());
            while bit > 1 {
                bit >>= 1;
                pow = pow * pow;
                if self.n & bit != 0 {
                    pow = pow * self.alpha;
                }
            }
        }
        self.acc = self.acc * pow + self.cur_sel * self.group;
        self.n = 0;
    }

    fn finish(mut self) -> SecureField {
        self.flush();
        self.acc
    }
}

impl ConstraintSink<SfAir> for GroupedOodsSink {
    fn add(&mut self, val: SfAir) {
        self.flush();
        self.acc = self.acc * self.alpha + val.0;
    }

    fn add_gated(&mut self, sel: SfAir, inner: SfAir) {
        if self.n != 0 && self.cur_sel == sel.0 {
            self.group = self.group * self.alpha + inner.0;
            self.n += 1;
        } else {
            self.flush();
            self.cur_sel = sel.0;
            self.group = inner.0;
            self.n = 1;
        }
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
        // This verifier has exactly one component, so the accumulator is still empty here.
        assert!(evaluation_accumulator.clone().finalize().is_zero());
        // Read alpha through the public API: ((0 * alpha + 1) * alpha + 0) = alpha.
        let mut probe = evaluation_accumulator.clone();
        probe.accumulate(SecureField::from(BaseField::from_u32_unchecked(1)));
        probe.accumulate(SecureField::zero());
        let mut sink = GroupedOodsSink::new(probe.finalize());
        evaluate_all_constraints(&view, &self.pk, &ConstraintMask::ALL, &mut sink);
        evaluation_accumulator.accumulate(denom_inv * sink.finish());
    }
}
