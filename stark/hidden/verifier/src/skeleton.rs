//! Step 2 skeleton Component (1,024 rows, parameterized column count, realistic openings,
//! simple valid degree-3 constraints, NO preprocessed tree).

use alloc::vec;
use alloc::vec::Vec;

use stark_hidden_air::params::{DOMAIN_TAG_V2, LOG_N_ROWS, skeleton_mask_len};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::Channel;
use stwo::core::circle::CirclePoint;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;

pub fn init_skeleton_channel(
    channel: &mut impl Channel,
    n_cols: u32,
    public_key: &[u8; 32],
    context: &[u8; 32],
    config: &PcsConfig,
) {
    let mut words = [0u32; 25];
    for (block_idx, block) in [DOMAIN_TAG_V2, *public_key, *context].iter().enumerate() {
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            words[block_idx * 8 + i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
    }
    words[24] = n_cols;
    channel.mix_u32s(&words);
    config.mix_into(channel);
}

pub fn skeleton_mask_lens_vec(n_cols: usize) -> Vec<usize> {
    (0..n_cols).map(|c| skeleton_mask_len(c, n_cols)).collect()
}

pub struct SkeletonComponent {
    pub n_cols: usize,
}

impl Component for SkeletonComponent {
    fn n_constraints(&self) -> usize {
        self.n_cols
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1 // degree <= 3
    }

    fn trace_log_degree_bounds(&self) -> TreeVec<ColumnVec<u32>> {
        TreeVec::new(vec![vec![], vec![LOG_N_ROWS; self.n_cols]])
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

        let mut trace_masks = Vec::with_capacity(self.n_cols);
        for c in 0..self.n_cols {
            if c < 128 {
                trace_masks.push(vec![p0, pm1, pm2, pm3]);
            } else if c < 192 {
                trace_masks.push(vec![p0, pm2, pm15]);
            } else if c < 200 {
                trace_masks.push(vec![p0, pm4]);
            } else if c < 204 {
                trace_masks.push(vec![p0, pm7, pm16]);
            } else if c < 260 {
                trace_masks.push(vec![p0]);
            } else if c < 515 {
                trace_masks.push(vec![p0, pm1]);
            } else {
                trace_masks.push(vec![p0]);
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
        acc: &mut PointEvaluationAccumulator,
        max_log_degree_bound: u32,
    ) {
        let denom_inv =
            coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let tr = &mask[1];
        // Simple valid degree-3 constraint per column: x * (x - 1) * (x - 2) == 0
        // (matching dummy trace filled with values in {0, 1, 2}).
        let one = SecureField::from(stwo::core::fields::m31::BaseField::from_u32_unchecked(1));
        let two = SecureField::from(stwo::core::fields::m31::BaseField::from_u32_unchecked(2));
        for col in tr.iter() {
            let x = col[0];
            acc.accumulate(denom_inv * x * (x - one) * (x - two));
        }
    }
}
