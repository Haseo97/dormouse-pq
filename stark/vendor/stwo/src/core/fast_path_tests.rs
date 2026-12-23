//! Dormouse addition (not part of upstream S-two): checks that the optimized verifier paths return
//! exactly the same values as straightforward reference formulas, on edge and pseudo-random inputs.

use std_shims::{Vec, vec};

use crate::core::circle::{CirclePoint, CirclePointIndex, Coset, M31_CIRCLE_GEN};
use crate::core::fields::cm31::CM31;
use crate::core::fields::m31::{M31, P};
use crate::core::fields::qm31::SecureField;
use crate::core::fri::{fold_circle_by_4, fold_circle_into_line, fold_coset, fold_line_by_4};
use crate::core::pcs::TreeVec;
use crate::core::pcs::quotients::{
    ColumnSampleBatch, NumeratorData, PointSample, accumulate_row_quotients, fri_answers,
    quotient_constants,
};
use crate::core::poly::circle::{CanonicCoset, CircleDomain};
use crate::core::poly::line::LineDomain;
use crate::core::utils::bit_reverse_index;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// Edge values (0, 1, P - 1, P - 2) appear often.
    fn m31(&mut self) -> M31 {
        let r = self.next();
        M31(match r % 8 {
            0 => 0,
            1 => 1,
            2 => P - 1,
            3 => P - 2,
            _ => ((r >> 20) % P as u64) as u32,
        })
    }

    fn qm31(&mut self) -> SecureField {
        SecureField::from_m31_array([self.m31(), self.m31(), self.m31(), self.m31()])
    }
}

fn qm(a: CM31, b: CM31) -> SecureField {
    SecureField::from_m31(a.0, a.1, b.0, b.1)
}

fn mod_p(positive: &[u128], negative: &[u128]) -> M31 {
    let p = P as u128;
    let pos = positive.iter().sum::<u128>() % p;
    let neg = negative.iter().sum::<u128>() % p;
    M31(((pos + p - neg) % p) as u32)
}

/// Schoolbook product in `M31[i, u] / (i^2 + 1, u^2 - 2 - i)`, reduced only at the end.
fn reference_mul(x: SecureField, y: SecureField) -> SecureField {
    let a = x.to_m31_array().map(|v| v.0 as u128);
    let b = y.to_m31_array().map(|v| v.0 as u128);
    let m = |i: usize, j: usize| a[i] * b[j];
    SecureField::from_m31_array([
        mod_p(&[m(0, 0), 2 * m(2, 2)], &[m(1, 1), 2 * m(3, 3), m(2, 3), m(3, 2)]),
        mod_p(&[m(0, 1), m(1, 0), 2 * m(2, 3), 2 * m(3, 2), m(2, 2)], &[m(3, 3)]),
        mod_p(&[m(0, 2), m(2, 0)], &[m(1, 3), m(3, 1)]),
        mod_p(&[m(0, 3), m(1, 2), m(2, 1), m(3, 0)], &[]),
    ])
}

#[test]
fn reduce_wide_matches_remainder() {
    let mut rng = Rng(1);
    let p = P as u64;
    let edges = [0, 1, p - 1, p, p + 1, 2 * p, p * p, 4 * p * p, u64::MAX, u64::MAX - 1];
    for v in edges.into_iter().chain((0..100_000).map(|_| rng.next())) {
        assert_eq!(M31::reduce_wide(v).0 as u64, v % p);
    }
}

#[test]
fn lazy_products_match_reference() {
    let mut rng = Rng(2);
    let edges = [M31(0), M31(1), M31(P - 1)];
    for code in 0..3usize.pow(8) {
        let d: [M31; 8] = core::array::from_fn(|k| edges[code / 3usize.pow(k as u32) % 3]);
        let x = SecureField::from_m31(d[0], d[1], d[2], d[3]);
        let y = SecureField::from_m31(d[4], d[5], d[6], d[7]);
        assert_eq!(x * y, reference_mul(x, y));
    }
    for _ in 0..100_000 {
        let (x, y) = (rng.qm31(), rng.qm31());
        assert_eq!(x * y, reference_mul(x, y));
        let zero = CM31::default();
        assert_eq!(qm(x.0 * y.1, zero), reference_mul(qm(x.0, zero), qm(y.1, zero)));
    }
}

#[test]
fn table_to_point_matches_double_and_add() {
    let mut rng = Rng(3);
    let edges = (0..31).flat_map(|k| [1usize << k, (1 << k) - 1]);
    for i in edges.chain((0..5_000).map(|_| (rng.next() >> 33) as usize)) {
        assert_eq!(CirclePointIndex(i).to_point(), M31_CIRCLE_GEN.mul(i as u128));
    }
}

#[test]
fn folds_by_4_match_generic_folds() {
    let mut rng = Rng(4);
    for round in 0..4_000 {
        let log_size = [16, 14, 12, 10][round % 4];
        let start = (rng.next() as usize % (1 << log_size)) & !3;
        let evals: Vec<SecureField> = (0..4).map(|_| rng.qm31()).collect();
        let alpha = rng.qm31();
        let domain_index = bit_reverse_index(start, log_size);

        let index = Coset::half_odds(log_size).index_at(domain_index);
        let domain = LineDomain::new(Coset::new(index, 2));
        assert_eq!(
            fold_line_by_4(&evals, index.to_point(), alpha),
            fold_coset(evals.clone(), domain, alpha)
        );

        let index = CanonicCoset::new(log_size).circle_domain().index_at(domain_index);
        let coset = Coset::new(index, 1);
        let line = fold_circle_into_line(&evals, CircleDomain::new(coset), alpha);
        assert_eq!(
            fold_circle_by_4(&evals, index.to_point(), alpha),
            fold_coset(line, LineDomain::new(coset), alpha * alpha)
        );
    }
}

#[test]
fn grouped_fri_answers_match_per_column_formula() {
    let mut rng = Rng(5);
    const LOG_SIZE: u32 = 16;
    const N_COLS: usize = 40;
    for _ in 0..50 {
        let queries: Vec<usize> = (0..22).map(|_| rng.next() as usize % (1 << LOG_SIZE)).collect();
        let points: Vec<CirclePoint<SecureField>> =
            (0..4).map(|_| CirclePoint { x: rng.qm31(), y: rng.qm31() }).collect();
        if points.iter().any(|p| p.y.1 == CM31::default()) {
            continue;
        }
        // Columns with 1, 3 or 4 samples (columns with 2 get an extra periodicity sample upstream).
        let samples: Vec<Vec<PointSample>> = (0..N_COLS)
            .map(|c| {
                let n = [1, 3, 4][c % 3];
                points[..n].iter().map(|&point| PointSample { point, value: rng.qm31() }).collect()
            })
            .collect();
        let values: Vec<Vec<M31>> =
            (0..N_COLS).map(|_| queries.iter().map(|_| rng.m31()).collect()).collect();
        let alpha = rng.qm31();

        let mut batches: Vec<ColumnSampleBatch> = points
            .iter()
            .map(|&point| ColumnSampleBatch { point, cols_vals_randpows: vec![] })
            .collect();
        let mut power = SecureField::from(M31(1));
        for (column_index, column) in samples.iter().enumerate() {
            for (batch, sample) in batches.iter_mut().zip(column) {
                batch.cols_vals_randpows.push(NumeratorData {
                    column_index,
                    sample_value: sample.value,
                    random_coeff: power,
                });
                power = power * alpha;
            }
        }
        let constants = quotient_constants(&batches);
        let domain = CanonicCoset::new(LOG_SIZE).circle_domain();
        let expected: Vec<SecureField> = queries
            .iter()
            .enumerate()
            .map(|(row, &position)| {
                let row: Vec<M31> = values.iter().map(|column| column[row]).collect();
                let point = domain.at(bit_reverse_index(position, LOG_SIZE));
                accumulate_row_quotients(&batches, &row, &constants, point)
            })
            .collect();

        let answers = fri_answers(
            TreeVec::new(vec![vec![LOG_SIZE; N_COLS]]),
            TreeVec::new(vec![samples]),
            alpha,
            &queries,
            TreeVec::new(vec![values]),
            LOG_SIZE,
        );
        assert_eq!(answers.ok(), Some(expected));
    }
}
