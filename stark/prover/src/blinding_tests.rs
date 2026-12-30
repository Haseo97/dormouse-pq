//! Reproducible Stage 3 Step B seed-hiding / blinding verification tests:
//!   B.1 Exact Lagrange opening reconstruction across all 260 trace columns
//!   B.2 Per-column and coupled (aux + rho) linear rank tests over M31
//!   B.3 Stricter rank test adding shifted query points (matching composition query openings)
//!   B.4 Seed-swap test (solve free cells + rho of seed B to match all 260 openings of proof A)
//!   B.5 Distinctness of two blinded proofs for the same seed & context
//!
//! Blinding note: The seed is masked with random rows and `rho` columns (same principle as StarkWare's
//! `zk_blinding`); there is no formal zero-knowledge proof and no independent cryptographic review.

use ed25519_dalek::SigningKey;
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use stwo::core::air::Components;
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::utils::{bit_reverse_coset_to_circle_domain_order, bit_reverse_index};
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation};
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval, assert_constraints_on_polys};

use crate::compact::encode_compact;
use crate::sha512_air::{
    ConstraintMask, LOG_N_ROWS, N_PREPROCESSED_COLS, N_ROWS, N_TRACE_COLS, Sha512SeedEval,
    init_channel, make_trace_allocator,
};
use crate::trace_gen::{
    COL_RHO_S0A, COL_RHO_S1E, COL_RHO_SSW, COL_S0A_MAJ, COL_S1E, COL_SS_W, blinding_rows_for_col,
    fill_aux_columns, generate_preprocessed_natural, generate_trace_natural_with_blinding,
};
use crate::{natural_cols_to_circle_evals, pinned_pcs_config, prove_and_verify_native};

const OFFSETS: [isize; 8] = [0, -1, -2, -3, -4, -7, -15, -16];
const RFC_8032_SEED_HEX: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const TEST_CONTEXT: [u8; 32] = *b"dormouse-stark-blinding-test-ctx";

fn col_offset_indices(col: usize) -> &'static [usize] {
    if col < 128 {
        &[0, 1, 2, 3]
    } else if col < 192 {
        &[0, 2, 6]
    } else if col < 200 {
        &[0, 4]
    } else if col < 204 {
        &[0, 5, 7]
    } else {
        &[0]
    }
}

fn replay_verifier_points(
    proof: &StarkProof<Keccak256MerkleHasher>,
    public_key: &[u8; 32],
    scalar: &[u8; 32],
    context: &[u8; 32],
    cfg: PcsConfig,
) -> (CirclePoint<SecureField>, Vec<usize>) {
    let channel = &mut Keccak256Channel::default();
    init_channel(channel, public_key, scalar, context, &cfg);

    Keccak256MerkleChannel::mix_root(channel, proof.commitments[0]);
    Keccak256MerkleChannel::mix_root(channel, proof.commitments[1]);
    let _random_coeff = channel.draw_secure_felt();
    Keccak256MerkleChannel::mix_root(channel, proof.commitments[2]);

    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);
    let flattened_sampled: Vec<SecureField> = proof.sampled_values.clone().flatten_cols();
    channel.mix_felts(&flattened_sampled);
    let _random_coeff_pcs = channel.draw_secure_felt();

    let column_log_bound = CirclePolyDegreeBound::new(LOG_N_ROWS);
    let mut fri_verifier = FriVerifier::<Keccak256MerkleChannel>::commit(
        channel,
        cfg.fri_config,
        proof.fri_proof.clone(),
        column_log_bound,
    )
    .expect("FRI commit replay must succeed");

    assert!(channel.verify_pow_nonce(cfg.pow_bits, proof.proof_of_work));
    channel.mix_u64(proof.proof_of_work);
    let query_positions = fri_verifier.sample_query_positions(channel);
    (oods_point, query_positions)
}

fn build_lagrange_polys() -> Vec<CircleCoefficients<SimdBackend>> {
    let domain = CanonicCoset::new(LOG_N_ROWS).circle_domain();
    (0..N_ROWS)
        .map(|i| {
            let mut felts = vec![BaseField::from_u32_unchecked(0); N_ROWS];
            felts[i] = BaseField::from_u32_unchecked(1);
            bit_reverse_coset_to_circle_domain_order(&mut felts);
            CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                domain,
                BaseColumn::from_iter(felts),
            )
            .interpolate()
        })
        .collect()
}

fn m31_rank(mut mat: Vec<Vec<BaseField>>) -> usize {
    let m = mat.len();
    if m == 0 {
        return 0;
    }
    let n = mat[0].len();
    let mut rank = 0usize;
    for col in 0..n {
        if rank == m {
            break;
        }
        let mut pivot = None;
        for row in rank..m {
            if mat[row][col].0 != 0 {
                pivot = Some(row);
                break;
            }
        }
        let Some(p_row) = pivot else { continue };
        mat.swap(rank, p_row);
        let inv = mat[rank][col].inverse();
        for j in col..n {
            mat[rank][j] *= inv;
        }
        for row in 0..m {
            if row == rank || mat[row][col].0 == 0 {
                continue;
            }
            let factor = mat[row][col];
            for j in col..n {
                let sub = factor * mat[rank][j];
                mat[row][j] -= sub;
            }
        }
        rank += 1;
    }
    rank
}

fn m31_solve(mut mat: Vec<Vec<BaseField>>, mut rhs: Vec<BaseField>) -> Option<Vec<BaseField>> {
    let m = mat.len();
    assert_eq!(rhs.len(), m);
    if m == 0 {
        return Some(vec![]);
    }
    let n = mat[0].len();
    let mut pivot_cols = Vec::with_capacity(m);
    let mut row = 0usize;
    for col in 0..n {
        if row == m {
            break;
        }
        let mut pivot = None;
        for r in row..m {
            if mat[r][col].0 != 0 {
                pivot = Some(r);
                break;
            }
        }
        let Some(p_row) = pivot else { continue };
        mat.swap(row, p_row);
        rhs.swap(row, p_row);
        let inv = mat[row][col].inverse();
        for j in col..n {
            mat[row][j] *= inv;
        }
        rhs[row] *= inv;
        for r in 0..m {
            if r == row || mat[r][col].0 == 0 {
                continue;
            }
            let factor = mat[r][col];
            for j in col..n {
                let sub = factor * mat[row][j];
                mat[r][j] -= sub;
            }
            let sub_rhs = factor * rhs[row];
            rhs[r] -= sub_rhs;
        }
        pivot_cols.push(col);
        row += 1;
    }
    for r in row..m {
        if rhs[r].0 != 0 {
            return None;
        }
    }
    let mut x = vec![BaseField::from_u32_unchecked(0); n];
    for (r, &c) in pivot_cols.iter().enumerate() {
        x[c] = rhs[r];
    }
    Some(x)
}

fn build_b3_col_matrix(
    free_rows: &[usize],
    offs: &[usize],
    l_oods: &[Vec<SecureField>],
    query_points: &[CirclePoint<BaseField>],
    l_query_shifted: &[Vec<Vec<BaseField>>],
    trace_step: CirclePoint<BaseField>,
    dedup_points: bool,
) -> (Vec<Vec<BaseField>>, usize) {
    let mut mat = Vec::new();
    for &k in offs {
        for coord in 0..4 {
            mat.push(free_rows.iter().map(|&r| l_oods[k][r].to_m31_array()[coord]).collect());
        }
    }
    let mut seen_pts: Vec<CirclePoint<BaseField>> = Vec::new();
    let mut coinciding = 0usize;
    for &k in offs {
        let shift_pt = trace_step.mul_signed(OFFSETS[k]);
        for (q_idx, &qp) in query_points.iter().enumerate() {
            let pt = qp + shift_pt;
            if dedup_points {
                if seen_pts.contains(&pt) {
                    coinciding += 1;
                    continue;
                }
                seen_pts.push(pt);
            }
            mat.push(free_rows.iter().map(|&r| l_query_shifted[k][q_idx][r]).collect());
        }
    }
    (mat, coinciding)
}

#[test]
fn test_b3_coinciding_shifted_queries_dedup() {
    let cfg = pinned_pcs_config();
    let lifting_log_size = LOG_N_ROWS + cfg.fri_config.log_blowup_factor;
    let trace_step = CanonicCoset::new(LOG_N_ROWS).step();
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();

    // Two query points placed exactly one trace step apart so shifted query points coincide:
    // p1 + (-1)*step == p0, p1 + (-2)*step == p0 + (-1)*step, p1 + (-3)*step == p0 + (-2)*step.
    let p0 = lifting_domain.at(0);
    let p1 = p0 + trace_step;
    let query_points = vec![p0, p1];

    // Deterministic extension-field OODS point outside the base-field circle domain.
    let mut ch = Keccak256Channel::default();
    ch.mix_u32s(&[0xB3, 0x01]);
    let oods_point = CirclePoint::<SecureField>::get_random_point(&mut ch);
    let oods_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_point + trace_step.mul_signed(OFFSETS[k]).into_ef());

    let lagrange = build_lagrange_polys();
    let mut l_oods = vec![vec![SecureField::zero(); N_ROWS]; 8];
    for k in 0..8 {
        for i in 0..N_ROWS {
            l_oods[k][i] = lagrange[i].eval_at_point(oods_shifted[k]);
        }
    }
    let mut l_query_shifted =
        vec![vec![vec![BaseField::from_u32_unchecked(0); N_ROWS]; query_points.len()]; 8];
    for k in 0..8 {
        let shift_pt = trace_step.mul_signed(OFFSETS[k]);
        for (q_idx, &qp) in query_points.iter().enumerate() {
            let pt = (qp + shift_pt).into_ef();
            for i in 0..N_ROWS {
                l_query_shifted[k][q_idx][i] = lagrange[i].eval_at_point(pt).to_m31_array()[0];
            }
        }
    }

    let col = 0usize; // offsets [0, -1, -2, -3]
    let free_rows = blinding_rows_for_col(col);
    let offs = col_offset_indices(col);

    // Naive counting includes 3 duplicate shifted points -> loses rank (21 < 24).
    let (m_naive, _) = build_b3_col_matrix(
        &free_rows,
        offs,
        &l_oods,
        &query_points,
        &l_query_shifted,
        trace_step,
        false,
    );
    let naive_rows = m_naive.len();
    let naive_rank = m31_rank(m_naive);
    assert_eq!(naive_rows, 4 * 4 + 2 * 4);
    assert_eq!(naive_rank, naive_rows - 3, "old counting must lose rank on coinciding points");

    // Distinct-point counting uses each evaluation point once -> full rank (21 == 21).
    let (m_dedup, coinciding) = build_b3_col_matrix(
        &free_rows,
        offs,
        &l_oods,
        &query_points,
        &l_query_shifted,
        trace_step,
        true,
    );
    let dedup_rows = m_dedup.len();
    let dedup_rank = m31_rank(m_dedup);
    assert_eq!(coinciding, 3);
    assert_eq!(dedup_rows, naive_rows - 3);
    assert_eq!(dedup_rank, dedup_rows, "new distinct-point counting must keep full rank");
}

#[test]
fn test_step_b1_b2_b3_b4_b5_seed_hiding() {
    let cfg = pinned_pcs_config();
    let lifting_log_size = LOG_N_ROWS + cfg.fri_config.log_blowup_factor;
    let pp = generate_preprocessed_natural();

    let rfc_seed: [u8; 32] = hex::decode(RFC_8032_SEED_HEX).unwrap().try_into().unwrap();
    let rfc_pk = SigningKey::from_bytes(&rfc_seed).verifying_key().to_bytes();
    let (trace_rfc, scalar_rfc) = generate_trace_natural_with_blinding(&rfc_seed, true);

    let (proof, _, _, _) = prove_and_verify_native(
        &pp,
        &trace_rfc,
        &rfc_pk,
        &scalar_rfc,
        &TEST_CONTEXT,
        cfg,
        ConstraintMask::ALL,
    )
    .expect("RFC 8032 blinded proof must verify");

    let (oods_point, query_positions) =
        replay_verifier_points(&proof, &rfc_pk, &scalar_rfc, &TEST_CONTEXT, cfg);
    let q_len = query_positions.len();

    let mut alloc_check = make_trace_allocator();
    let comp_check = FrameworkComponent::new(
        &mut alloc_check,
        Sha512SeedEval::new(&scalar_rfc),
        SecureField::zero(),
    );
    let components = Components {
        components: vec![&comp_check],
        n_preprocessed_columns: N_PREPROCESSED_COLS,
    };
    let official_masks = components.mask_points(oods_point, LOG_N_ROWS, false);

    let trace_step = CanonicCoset::new(LOG_N_ROWS).step();
    let oods_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_point + trace_step.mul_signed(OFFSETS[k]).into_ef());
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();
    let query_points: Vec<CirclePoint<BaseField>> = query_positions
        .iter()
        .map(|&pos| lifting_domain.at(bit_reverse_index(pos, lifting_log_size)))
        .collect();

    let lagrange = build_lagrange_polys();
    let mut l_oods = vec![vec![SecureField::zero(); N_ROWS]; 8];
    for k in 0..8 {
        for i in 0..N_ROWS {
            l_oods[k][i] = lagrange[i].eval_at_point(oods_shifted[k]);
        }
    }
    let mut l_query_shifted = vec![vec![vec![BaseField::from_u32_unchecked(0); N_ROWS]; q_len]; 8];
    for k in 0..8 {
        let shift_pt = trace_step.mul_signed(OFFSETS[k]);
        for (q_idx, &qp) in query_points.iter().enumerate() {
            let pt = (qp + shift_pt).into_ef();
            for i in 0..N_ROWS {
                let arr = lagrange[i].eval_at_point(pt).to_m31_array();
                assert_eq!((arr[1].0, arr[2].0, arr[3].0), (0, 0, 0));
                l_query_shifted[k][q_idx][i] = arr[0];
            }
        }
    }

    // B.1: Exact Lagrange reconstruction across all 260 columns
    for c in 0..N_TRACE_COLS {
        let offs = col_offset_indices(c);
        assert_eq!(official_masks[1][c].len(), offs.len());
        for (m_idx, &k) in offs.iter().enumerate() {
            assert_eq!(official_masks[1][c][m_idx], oods_shifted[k]);
            let mut sum = SecureField::zero();
            for i in 0..N_ROWS {
                sum += l_oods[k][i] * BaseField::from_u32_unchecked(trace_rfc[c][i]);
            }
            assert_eq!(sum, proof.sampled_values.0[1][c][m_idx], "B.1 OODS mismatch col {c}");
        }
        for q_idx in 0..q_len {
            let mut sum = BaseField::from_u32_unchecked(0);
            for i in 0..N_ROWS {
                sum += l_query_shifted[0][q_idx][i] * BaseField::from_u32_unchecked(trace_rfc[c][i]);
            }
            assert_eq!(sum, proof.queried_values.0[1][c][q_idx], "B.1 query mismatch col {c}");
        }
    }

    // B.2 & B.3: Standard and strict shifted-query linear rank tests
    let build_b2_matrix = |c: usize| -> Vec<Vec<BaseField>> {
        let free_rows = blinding_rows_for_col(c);
        let offs = col_offset_indices(c);
        let mut mat = Vec::new();
        for &k in offs {
            for coord in 0..4 {
                mat.push(free_rows.iter().map(|&r| l_oods[k][r].to_m31_array()[coord]).collect());
            }
        }
        for q_idx in 0..q_len {
            mat.push(free_rows.iter().map(|&r| l_query_shifted[0][q_idx][r]).collect());
        }
        mat
    };

    let mut total_b3_coinciding = 0usize;
    for rep in [0usize, 64, 128, 192, 196, 200, 204] {
        let m2 = build_b2_matrix(rep);
        let r2 = m2.len();
        assert_eq!(m31_rank(m2), r2, "B.2 rank deficiency col {rep}");

        let free_rows = blinding_rows_for_col(rep);
        let offs = col_offset_indices(rep);
        let (m3, coinciding) = build_b3_col_matrix(
            &free_rows,
            offs,
            &l_oods,
            &query_points,
            &l_query_shifted,
            trace_step,
            true,
        );
        total_b3_coinciding += coinciding;
        let r3 = m3.len();
        assert_eq!(m31_rank(m3), r3, "B.3 strict rank deficiency col {rep}");
    }
    if total_b3_coinciding > 0 {
        eprintln!("B.3 coinciding shifted query points collapsed: {total_b3_coinciding}");
    }

    for is_sched_gate in [false, true] {
        let gate_zero = |r: usize| -> bool {
            if is_sched_gate { !(20..=83).contains(&r) } else { !(4..=83).contains(&r) }
        };
        let mut mat = Vec::new();
        for coord in 0..4 {
            mat.push((0..N_ROWS).map(|r| l_oods[0][r].to_m31_array()[coord]).collect());
        }
        for q_idx in 0..q_len {
            mat.push((0..N_ROWS).map(|r| l_query_shifted[0][q_idx][r]).collect());
        }
        for coord in 0..4 {
            mat.push(
                (0..N_ROWS)
                    .map(|r| if gate_zero(r) { l_oods[0][r].to_m31_array()[coord] } else { BaseField::from_u32_unchecked(0) })
                    .collect(),
            );
        }
        for q_idx in 0..q_len {
            mat.push(
                (0..N_ROWS)
                    .map(|r| if gate_zero(r) { l_query_shifted[0][q_idx][r] } else { BaseField::from_u32_unchecked(0) })
                    .collect(),
            );
        }
        let nrows = mat.len();
        assert_eq!(m31_rank(mat), nrows, "B.2/B.3 aux+rho rank deficiency");
    }

    // B.4: Exact seed-swap solvability (two random seeds A and B, never logged)
    let mut rng = StdRng::from_os_rng();
    let mut seed_a = [0u8; 32];
    let mut seed_b = [0u8; 32];
    rng.fill_bytes(&mut seed_a);
    loop {
        rng.fill_bytes(&mut seed_b);
        if seed_b != seed_a {
            break;
        }
    }
    let pk_a = SigningKey::from_bytes(&seed_a).verifying_key().to_bytes();
    let (trace_a, scalar_a) = generate_trace_natural_with_blinding(&seed_a, true);
    let (proof_a, _, _, _) =
        prove_and_verify_native(&pp, &trace_a, &pk_a, &scalar_a, &TEST_CONTEXT, cfg, ConstraintMask::ALL)
            .unwrap();
    let (oods_a, qpos_a) = replay_verifier_points(&proof_a, &pk_a, &scalar_a, &TEST_CONTEXT, cfg);
    let q_len_a = qpos_a.len();

    let oods_a_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_a + trace_step.mul_signed(OFFSETS[k]).into_ef());
    let mut l_oods_a = vec![vec![SecureField::zero(); N_ROWS]; 8];
    for k in 0..8 {
        for i in 0..N_ROWS {
            l_oods_a[k][i] = lagrange[i].eval_at_point(oods_a_shifted[k]);
        }
    }
    let mut l_query_a = vec![vec![BaseField::from_u32_unchecked(0); N_ROWS]; q_len_a];
    for (q_idx, &pos) in qpos_a.iter().enumerate() {
        let pt = lifting_domain.at(bit_reverse_index(pos, lifting_log_size)).into_ef();
        for i in 0..N_ROWS {
            l_query_a[q_idx][i] = lagrange[i].eval_at_point(pt).to_m31_array()[0];
        }
    }

    let (mut trace_b, scalar_b) = generate_trace_natural_with_blinding(&seed_b, false);
    assert_ne!(scalar_a, scalar_b);

    for c in 0..236 {
        let free_rows = blinding_rows_for_col(c);
        let mut is_free = [false; N_ROWS];
        for &r in &free_rows {
            is_free[r] = true;
        }
        let offs = col_offset_indices(c);
        let mut mat = Vec::new();
        let mut rhs = Vec::new();
        for (m_idx, &k) in offs.iter().enumerate() {
            let mut fixed_sum = SecureField::zero();
            for i in 0..N_ROWS {
                if !is_free[i] {
                    fixed_sum += l_oods_a[k][i] * BaseField::from_u32_unchecked(trace_b[c][i]);
                }
            }
            let diff = (proof_a.sampled_values.0[1][c][m_idx] - fixed_sum).to_m31_array();
            for coord in 0..4 {
                mat.push(free_rows.iter().map(|&r| l_oods_a[k][r].to_m31_array()[coord]).collect());
                rhs.push(diff[coord]);
            }
        }
        for q_idx in 0..q_len_a {
            let mut fixed_sum = BaseField::from_u32_unchecked(0);
            for i in 0..N_ROWS {
                if !is_free[i] {
                    fixed_sum += l_query_a[q_idx][i] * BaseField::from_u32_unchecked(trace_b[c][i]);
                }
            }
            mat.push(free_rows.iter().map(|&r| l_query_a[q_idx][r]).collect());
            rhs.push(proof_a.queried_values.0[1][c][q_idx] - fixed_sum);
        }
        let sol = m31_solve(mat, rhs).expect("B.4 base col system must be solvable");
        for (&r, val) in free_rows.iter().zip(sol.iter()) {
            trace_b[c][r] = val.0;
        }
    }

    for col in COL_RHO_S0A..N_TRACE_COLS {
        trace_b[col].fill(0);
    }
    fill_aux_columns(&mut trace_b);

    let aux_rho_pairs: Vec<(usize, usize, bool)> = (0..4)
        .map(|l| (COL_S0A_MAJ + l, COL_RHO_S0A + l, false))
        .chain((0..4).map(|l| (COL_S1E + l, COL_RHO_S1E + l, false)))
        .chain((0..4).map(|l| (COL_SS_W + l, COL_RHO_SSW + l, true)))
        .collect();

    for (aux_col, rho_col, is_sched_gate) in aux_rho_pairs {
        let gate_zero = |r: usize| -> bool {
            if is_sched_gate { !(20..=83).contains(&r) } else { !(4..=83).contains(&r) }
        };
        let mut mat = Vec::new();
        let mut rhs = Vec::new();
        let target_rho_oods = proof_a.sampled_values.0[1][rho_col][0].to_m31_array();
        for coord in 0..4 {
            mat.push((0..N_ROWS).map(|r| l_oods_a[0][r].to_m31_array()[coord]).collect());
            rhs.push(target_rho_oods[coord]);
        }
        for q_idx in 0..q_len_a {
            mat.push((0..N_ROWS).map(|r| l_query_a[q_idx][r]).collect());
            rhs.push(proof_a.queried_values.0[1][rho_col][q_idx]);
        }
        let mut base_oods = SecureField::zero();
        for r in 0..N_ROWS {
            base_oods += l_oods_a[0][r] * BaseField::from_u32_unchecked(trace_b[aux_col][r]);
        }
        let diff_oods = (proof_a.sampled_values.0[1][aux_col][0] - base_oods).to_m31_array();
        for coord in 0..4 {
            mat.push(
                (0..N_ROWS)
                    .map(|r| if gate_zero(r) { l_oods_a[0][r].to_m31_array()[coord] } else { BaseField::from_u32_unchecked(0) })
                    .collect(),
            );
            rhs.push(diff_oods[coord]);
        }
        for q_idx in 0..q_len_a {
            let mut base_q = BaseField::from_u32_unchecked(0);
            for r in 0..N_ROWS {
                base_q += l_query_a[q_idx][r] * BaseField::from_u32_unchecked(trace_b[aux_col][r]);
            }
            mat.push(
                (0..N_ROWS)
                    .map(|r| if gate_zero(r) { l_query_a[q_idx][r] } else { BaseField::from_u32_unchecked(0) })
                    .collect(),
            );
            rhs.push(proof_a.queried_values.0[1][aux_col][q_idx] - base_q);
        }
        let rho_sol = m31_solve(mat, rhs).expect("B.4 coupled aux+rho system must be solvable");
        for r in 0..N_ROWS {
            trace_b[rho_col][r] = rho_sol[r].0;
        }
    }
    fill_aux_columns(&mut trace_b);

    for c in 0..N_TRACE_COLS {
        let offs = col_offset_indices(c);
        for (m_idx, &k) in offs.iter().enumerate() {
            let mut sum = SecureField::zero();
            for i in 0..N_ROWS {
                sum += l_oods_a[k][i] * BaseField::from_u32_unchecked(trace_b[c][i]);
            }
            assert_eq!(sum, proof_a.sampled_values.0[1][c][m_idx], "B.4 OODS mismatch col {c}");
        }
        for q_idx in 0..q_len_a {
            let mut sum = BaseField::from_u32_unchecked(0);
            for i in 0..N_ROWS {
                sum += l_query_a[q_idx][i] * BaseField::from_u32_unchecked(trace_b[c][i]);
            }
            assert_eq!(sum, proof_a.queried_values.0[1][c][q_idx], "B.4 query mismatch col {c}");
        }
    }

    let eval_b = Sha512SeedEval::new(&scalar_b);
    let pp_polys: Vec<_> = natural_cols_to_circle_evals(&pp)
        .into_iter()
        .map(|e| e.interpolate())
        .collect();
    let tr_b_polys: Vec<_> = natural_cols_to_circle_evals(&trace_b)
        .into_iter()
        .map(|e| e.interpolate())
        .collect();
    assert_constraints_on_polys(
        &TreeVec::new(vec![pp_polys, tr_b_polys]),
        CanonicCoset::new(LOG_N_ROWS),
        |ev| {
            eval_b.evaluate(ev);
        },
        SecureField::zero(),
    );

    // B.5: Two blinded proofs from same seed & context differ byte-for-byte & both verify
    let (tr1, sc1) = generate_trace_natural_with_blinding(&rfc_seed, true);
    let (tr2, sc2) = generate_trace_natural_with_blinding(&rfc_seed, true);
    assert_eq!(sc1, sc2);
    let (p1, _, _, _) =
        prove_and_verify_native(&pp, &tr1, &rfc_pk, &sc1, &TEST_CONTEXT, cfg, ConstraintMask::ALL)
            .unwrap();
    let (p2, _, _, _) =
        prove_and_verify_native(&pp, &tr2, &rfc_pk, &sc2, &TEST_CONTEXT, cfg, ConstraintMask::ALL)
            .unwrap();
    let (enc1, _) = encode_compact(&p1);
    let (enc2, _) = encode_compact(&p2);
    assert_ne!(enc1, enc2);
    assert_ne!(p1.commitments[1], p2.commitments[1]);
}
