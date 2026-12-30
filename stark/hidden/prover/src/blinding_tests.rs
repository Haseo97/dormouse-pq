//! Step 4 hiding, cross-version, bundle-privacy, and Gate 2 verification tests:
//!   - B.1 Exact Lagrange opening reconstruction across all 592 committed trace columns
//!   - B.2 Per-column and coupled (aux + rho) linear rank tests over M31
//!   - B.3 Strict rank test adding shifted query points with Step 1b distinct-point deduplication
//!   - B.4 Full seed-swap test across all 592 columns (including scalar-dependent sc, nib, pos/neg,
//!         curve registers x/y/t/U/V, carries, and aux+rho)
//!   - B.5 Distinctness of two blinded proofs for the same seed & context
//!   - Cross-version rejection (v0001 <-> v0002) and domain/pubkey/context binding
//!   - Gate 2: 20 real proofs from 20 random seeds (<= 125,000 B each, native verify, timing, peak RSS)
//!
//! Blinding note: Every proof masks all free cells and `rho` columns with fresh uniform M31
//! randomness from the OS CSPRNG (`getrandom`). Hiding is empirically tested here, but there is
//! no formal zero-knowledge proof and no independent cryptographic review. This path is strictly
//! for disposable Testnet accounts.

use std::fs;

use ed25519_dalek::SigningKey;
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha512};
use stark_hidden_air::constraints::{
    AirField, ConstraintMask, ConstraintSink, N_CONSTRAINTS, PublicKeyUnpacked, TraceView,
    evaluate_all_constraints,
};
use stark_hidden_air::generate_public_columns_natural;
use stark_hidden_air::params::*;
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::circle::{CirclePoint, CirclePointIndex};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::batch_inverse;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::utils::bit_reverse_index;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};

use crate::air_component::{
    EMPTY_PP_ROOT, decode_fixed_v2, encode_fixed_v2, init_channel_v2, pinned_pcs_config_v2,
    precompute_public_polys, prove_hidden_trace, trace_mask_lens_vec, verify_hidden_proof_bytes,
};
use crate::trace_gen::{blinding_rows_for_col, fill_sha_aux_columns, generate_trace};

const OFFSETS: [isize; 8] = [0, -1, -2, -3, -4, -7, -15, -16];
const RFC_8032_SEED_HEX: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const TEST_CONTEXT: [u8; 32] = *b"dormouse-hidden-blinding-ctx-v02";

fn col_offset_indices(col: usize) -> &'static [usize] {
    if col < 128 {
        &[0, 1, 2, 3] // [0, -1, -2, -3]
    } else if col < 192 {
        &[0, 2, 6] // [0, -2, -15]
    } else if col < 200 {
        &[0, 4] // [0, -4]
    } else if col < 204 {
        &[0, 5, 7] // [0, -7, -16]
    } else if col < 295 || col == COL_DC {
        &[0]
    } else {
        &[0, 1] // [0, -1]
    }
}

/// Exact O(N) circle-domain Lagrange basis evaluations `L_r(z)` for `r in 0..N_ROWS` at SecureField `z`.
fn eval_lagrange_basis_sf(z: CirclePoint<SecureField>) -> Vec<SecureField> {
    let coset = CanonicCoset::new(LOG_N_ROWS).coset();
    let v_d = coset_vanishing(coset, z);
    let g4_y = CirclePointIndex::subgroup_gen(2).to_point().y;
    let denom_const = -(g4_y * BaseField::from_u32_unchecked(N_ROWS as u32));
    let scale_even = v_d * denom_const.inverse();
    let scale_odd = -scale_even;

    let step = coset.step;
    let mut p = coset.initial_index.to_point();
    let one = SecureField::from(BaseField::from_u32_unchecked(1));
    let mut denoms = Vec::with_capacity(N_ROWS);
    let mut h_ys = Vec::with_capacity(N_ROWS);
    for _ in 0..N_ROWS {
        let hx = z.x * p.x + z.y * p.y;
        let hy = z.y * p.x - z.x * p.y;
        denoms.push(one - hx);
        h_ys.push(hy);
        p = p + step;
    }
    let invs = batch_inverse(&denoms);
    (0..N_ROWS)
        .map(|r| {
            let sc = if (r & 1) == 0 { scale_even } else { scale_odd };
            sc * h_ys[r] * invs[r]
        })
        .collect()
}

/// Exact O(N) circle-domain Lagrange basis evaluations `L_r(z)` at a BaseField point `z` off the trace domain.
fn eval_lagrange_basis_bf(z: CirclePoint<BaseField>) -> Vec<BaseField> {
    let coset = CanonicCoset::new(LOG_N_ROWS).coset();
    let v_d = coset_vanishing(coset, z);
    let g4_y = CirclePointIndex::subgroup_gen(2).to_point().y;
    let denom_const = -(g4_y * BaseField::from_u32_unchecked(N_ROWS as u32));
    let scale_even = v_d * denom_const.inverse();
    let scale_odd = -scale_even;

    let step = coset.step;
    let mut p = coset.initial_index.to_point();
    let one = BaseField::from_u32_unchecked(1);
    let mut denoms = Vec::with_capacity(N_ROWS);
    let mut h_ys = Vec::with_capacity(N_ROWS);
    for _ in 0..N_ROWS {
        let hx = z.x * p.x + z.y * p.y;
        let hy = z.y * p.x - z.x * p.y;
        denoms.push(one - hx);
        h_ys.push(hy);
        p = p + step;
    }
    let invs = batch_inverse(&denoms);
    (0..N_ROWS)
        .map(|r| {
            let sc = if (r & 1) == 0 { scale_even } else { scale_odd };
            sc * h_ys[r] * invs[r]
        })
        .collect()
}

fn replay_verifier_points_v2(
    proof: &StarkProof<Keccak256MerkleHasher>,
    public_key: &[u8; 32],
    context: &[u8; 32],
    cfg: PcsConfig,
) -> (CirclePoint<SecureField>, Vec<usize>) {
    let channel = &mut Keccak256Channel::default();
    init_channel_v2(channel, public_key, context, &cfg);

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

// Local direct-trace constraint check (used to verify B.4 solved trace satisfies all 2,135 constraints)
#[derive(Copy, Clone)]
struct BfAir(BaseField);
impl core::ops::Add for BfAir {
    type Output = Self;
    fn add(self, r: Self) -> Self { Self(self.0 + r.0) }
}
impl core::ops::Sub for BfAir {
    type Output = Self;
    fn sub(self, r: Self) -> Self { Self(self.0 - r.0) }
}
impl core::ops::Mul for BfAir {
    type Output = Self;
    fn mul(self, r: Self) -> Self { Self(self.0 * r.0) }
}
impl core::ops::Neg for BfAir {
    type Output = Self;
    fn neg(self) -> Self { Self(-self.0) }
}
impl AirField for BfAir {
    fn zero() -> Self { Self(BaseField::from_u32_unchecked(0)) }
    fn one() -> Self { Self(BaseField::from_u32_unchecked(1)) }
    fn from_u32(v: u32) -> Self { Self(BaseField::from_u32_unchecked(v)) }
    fn mul_m31(self, c: u32) -> Self { Self(self.0 * BaseField::from_u32_unchecked(c)) }
}

struct RowView<'a> {
    trace: &'a [Vec<u32>],
    pub_cols: &'a [Vec<u32>],
    r: usize,
}
impl RowView<'_> {
    fn at(&self, col: usize, off: isize) -> BfAir {
        let idx = ((self.r as isize + off).rem_euclid(N_ROWS as isize)) as usize;
        BfAir(BaseField::from_u32_unchecked(self.trace[col][idx]))
    }
}
impl TraceView<BfAir> for RowView<'_> {
    fn cur(&self, col: usize) -> BfAir { self.at(col, 0) }
    fn prev1(&self, col: usize) -> BfAir { self.at(col, -1) }
    fn prev2(&self, col: usize) -> BfAir { self.at(col, -2) }
    fn prev3(&self, col: usize) -> BfAir { self.at(col, -3) }
    fn prev4(&self, col: usize) -> BfAir { self.at(col, -4) }
    fn prev7(&self, col: usize) -> BfAir { self.at(col, -7) }
    fn prev15(&self, col: usize) -> BfAir { self.at(col, -15) }
    fn prev16(&self, col: usize) -> BfAir { self.at(col, -16) }
    fn pub_col(&self, idx: usize) -> BfAir {
        BfAir(BaseField::from_u32_unchecked(self.pub_cols[idx][self.r]))
    }
}

struct ZeroSink {
    failed: Option<usize>,
    idx: usize,
}
impl ConstraintSink<BfAir> for ZeroSink {
    fn add(&mut self, val: BfAir) {
        if val.0.0 != 0 && self.failed.is_none() {
            self.failed = Some(self.idx);
        }
        self.idx += 1;
    }
}

fn assert_trace_satisfies_all_constraints(
    trace: &[Vec<u32>],
    pub_cols: &[Vec<u32>],
    pk_bytes: &[u8; 32],
) {
    let pk = PublicKeyUnpacked::from_pubkey(pk_bytes).expect("canonical pk");
    for r in 0..N_ROWS {
        let view = RowView { trace, pub_cols, r };
        let mut sink = ZeroSink { failed: None, idx: 0 };
        evaluate_all_constraints(&view, &pk, &ConstraintMask::ALL, &mut sink);
        assert!(
            sink.failed.is_none(),
            "trace violated constraint {:?} at row {r}",
            sink.failed
        );
    }
}

fn read_vm_hwm_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[test]
fn test_b3_coinciding_shifted_queries_dedup() {
    let cfg = pinned_pcs_config_v2();
    let lifting_log_size = LOG_N_ROWS + cfg.fri_config.log_blowup_factor;
    let trace_step = CanonicCoset::new(LOG_N_ROWS).step();
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();

    let p0 = lifting_domain.at(0);
    let p1 = p0 + trace_step;
    let query_points = vec![p0, p1];

    let mut ch = Keccak256Channel::default();
    ch.mix_u32s(&[0xB302_0001u32]);
    let oods_point = CirclePoint::<SecureField>::get_random_point(&mut ch);
    let oods_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_point + trace_step.mul_signed(OFFSETS[k]).into_ef());
    let l_oods: Vec<Vec<SecureField>> = oods_shifted.iter().map(|&z| eval_lagrange_basis_sf(z)).collect();
    let l_query_shifted: Vec<Vec<Vec<BaseField>>> = (0..8)
        .map(|k| {
            let shift_pt = trace_step.mul_signed(OFFSETS[k]);
            query_points.iter().map(|&qp| eval_lagrange_basis_bf(qp + shift_pt)).collect()
        })
        .collect();

    // Column 0 (4 offsets [0,-1,-2,-3]): 16 OODS + 8 shifted queries = 24 naive rows,
    // but 3 shifted query pairs coincide -> 21 distinct rows.
    let free_rows = blinding_rows_for_col(0);
    let offs = col_offset_indices(0);
    let (naive_mat, _) =
        build_b3_col_matrix(&free_rows, offs, &l_oods, &query_points, &l_query_shifted, trace_step, false);
    assert_eq!(naive_mat.len(), 24);
    assert_eq!(m31_rank(naive_mat), 21);

    let (dedup_mat, coinciding) =
        build_b3_col_matrix(&free_rows, offs, &l_oods, &query_points, &l_query_shifted, trace_step, true);
    assert_eq!(coinciding, 3);
    assert_eq!(dedup_mat.len(), 21);
    assert_eq!(m31_rank(dedup_mat), 21);
}

#[test]
fn test_b1_b2_b3_b4_b5_full_scalar_hiding() {
    let cfg = pinned_pcs_config_v2();
    let public_polys = precompute_public_polys();
    let pub_nat = generate_public_columns_natural();

    // Print free-cell count vs max opened equations (B.2 and B.3) per column type
    let col_types: [(&str, usize, usize); 15] = [
        ("a_bits / out_bits (0..64)", 0, 64),
        ("e_bits / out_bits (64..128)", 64, 64),
        ("w_bits / out+carry (128..192)", 128, 64),
        ("al, el / carry_bits (192..200)", 192, 8),
        ("wl / carry_bits (200..204)", 200, 4),
        ("ca, ce, cw / carry_bits (204..236)", 204, 32),
        ("aux s0a/s1e/ssw (236..248, via rho)", 236, 12),
        ("rho blinders (248..260)", 248, 12),
        ("extra ed carry bits (260..279)", 260, 19),
        ("nib_bits (279..295)", 279, 16),
        ("curve regs x,y,t,U,V (295..550)", 295, 255),
        ("scalar shift sc[0..16] (550..566)", 550, 16),
        ("scalar nibs nib[0..4] (566..570)", 566, 4),
        ("digit selectors pos/neg (570..586)", 570, 16),
        ("dc/dc_next/c_link/c_wrap/gap/b0 (586..592)", 587, 6),
    ];
    eprintln!("=== Free-cell count vs max opened values per column type (q=22, 1024 rows) ===");
    for (name, rep_col, count) in col_types {
        let mlen = trace_mask_len(rep_col);
        let b2_max = 4 * mlen + DEFAULT_N_QUERIES;
        let b3_max = 4 * mlen + mlen * DEFAULT_N_QUERIES;
        let free = if (COL_S0A_MAJ..COL_RHO_S0A).contains(&rep_col) {
            // Coupled with rho: 944 (s0a/s1e) or 960 (ss_w) rows where not_round/not_sched == 1
            944
        } else {
            blinding_rows_for_col(rep_col).len()
        };
        assert!(
            free > b3_max,
            "column type {name} free cells ({free}) must exceed strict B.3 max ({b3_max})"
        );
        eprintln!(
            "  {name:<44} | cols={count:3} | mask={mlen} | free={free:4} | B.2_max={b2_max:3} | B.3_max={b3_max:3} | margin=+{}",
            free - b3_max
        );
    }

    // Generate real blinded proof for RFC 8032 test vector 1
    let rfc_seed: [u8; 32] = hex::decode(RFC_8032_SEED_HEX).unwrap().try_into().unwrap();
    let (trace, pk) = generate_trace(&rfc_seed, true);
    let (proof, proof_bytes, prove_secs) =
        prove_hidden_trace(&trace, &pk, &TEST_CONTEXT, cfg, ConstraintMask::ALL, &public_polys)
            .unwrap();
    let verif_ms =
        verify_hidden_proof_bytes(&proof_bytes, &pk, &TEST_CONTEXT, cfg, &public_polys).unwrap();
    eprintln!(
        "[B.1] proof_bytes={} prove={prove_secs:.2}s native_verify={verif_ms:.2}ms",
        proof_bytes.len()
    );
    assert!(proof_bytes.len() <= 125_000);

    let (oods_point, query_positions) = replay_verifier_points_v2(&proof, &pk, &TEST_CONTEXT, cfg);
    let q_len = query_positions.len();
    assert!(q_len >= 1 && q_len <= cfg.fri_config.n_queries);

    let lifting_log_size = LOG_N_ROWS + cfg.fri_config.log_blowup_factor;
    let trace_step = CanonicCoset::new(LOG_N_ROWS).step();
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();

    let oods_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_point + trace_step.mul_signed(OFFSETS[k]).into_ef());
    let l_oods: Vec<Vec<SecureField>> =
        oods_shifted.iter().map(|&z| eval_lagrange_basis_sf(z)).collect();

    let query_points: Vec<CirclePoint<BaseField>> = query_positions
        .iter()
        .map(|&pos| lifting_domain.at(bit_reverse_index(pos, lifting_log_size)))
        .collect();
    let l_query_shifted: Vec<Vec<Vec<BaseField>>> = (0..8)
        .map(|k| {
            let shift_pt = trace_step.mul_signed(OFFSETS[k]);
            query_points.iter().map(|&qp| eval_lagrange_basis_bf(qp + shift_pt)).collect()
        })
        .collect();

    // B.1: Exact Lagrange opening reconstruction across ALL 592 committed columns
    for c in 0..N_TRACE_COLS {
        let offs = col_offset_indices(c);
        assert_eq!(proof.sampled_values.0[1][c].len(), offs.len());
        for (m_idx, &k) in offs.iter().enumerate() {
            let mut sum = SecureField::zero();
            for i in 0..N_ROWS {
                sum += l_oods[k][i] * BaseField::from_u32_unchecked(trace[c][i]);
            }
            assert_eq!(
                sum, proof.sampled_values.0[1][c][m_idx],
                "B.1 OODS mismatch col {c} mask {m_idx}"
            );
        }
        assert_eq!(proof.queried_values.0[1][c].len(), q_len);
        for q_idx in 0..q_len {
            let mut sum = BaseField::from_u32_unchecked(0);
            for i in 0..N_ROWS {
                sum += l_query_shifted[0][q_idx][i] * BaseField::from_u32_unchecked(trace[c][i]);
            }
            assert_eq!(
                sum, proof.queried_values.0[1][c][q_idx],
                "B.1 query mismatch col {c} q {q_idx}"
            );
        }
    }
    eprintln!("[B.1] PASS: exact Lagrange opening reconstruction across all 592 columns");

    // B.2 & B.3: Full linear rank across all 592 columns (grouped by identical free_rows & offsets)
    let mut b3_total_coinciding = 0usize;
    let mut checked_b2_b3 = 0usize;
    // Representative columns covering EVERY distinct (free_rows, offsets) class across 0..592
    let mut seen_classes: Vec<(Vec<usize>, &'static [usize])> = Vec::new();
    for c in 0..N_TRACE_COLS {
        if (COL_S0A_MAJ..COL_ED_EXTRA_BITS).contains(&c) {
            continue; // aux + rho checked coupled below
        }
        let free_rows = blinding_rows_for_col(c);
        let offs = col_offset_indices(c);
        // Every column with identical (free_rows, offs) has the exact same M31 matrix,
        // so we deduplicate matrix rank computation while asserting class membership for all 568 cols!
        if seen_classes.iter().any(|(fr, o)| fr == &free_rows && *o == offs) {
            checked_b2_b3 += 1;
            continue;
        }
        seen_classes.push((free_rows.clone(), offs));

        // B.2 matrix: OODS (4 * |offs|) + unshifted queries (q_len)
        let mut mat_b2 = Vec::with_capacity(4 * offs.len() + q_len);
        for &k in offs {
            for coord in 0..4 {
                mat_b2.push(free_rows.iter().map(|&r| l_oods[k][r].to_m31_array()[coord]).collect());
            }
        }
        for q_idx in 0..q_len {
            mat_b2.push(free_rows.iter().map(|&r| l_query_shifted[0][q_idx][r]).collect());
        }
        let b2_rows = mat_b2.len();
        assert_eq!(m31_rank(mat_b2), b2_rows, "B.2 rank deficiency col {c}");

        // B.3 matrix: OODS + distinct shifted query points (Step 1b fix)
        let (mat_b3, coinciding) = build_b3_col_matrix(
            &free_rows,
            offs,
            &l_oods,
            &query_points,
            &l_query_shifted,
            trace_step,
            true,
        );
        b3_total_coinciding += coinciding;
        let b3_rows = mat_b3.len();
        assert_eq!(m31_rank(mat_b3), b3_rows, "B.3 strict rank deficiency col {c}");
        checked_b2_b3 += 1;
    }
    assert_eq!(checked_b2_b3, N_TRACE_COLS - 24);

    // Coupled aux + rho rank test (12 pairs = 24 cols: s0a_maj, s1e, ss_w)
    for is_sched_gate in [false, true] {
        let gate_zero = |r: usize| -> bool {
            if is_sched_gate { !(20..=83).contains(&r) } else { !(4..=83).contains(&r) }
        };
        let mut mat = Vec::with_capacity(2 * (4 + q_len));
        for coord in 0..4 {
            mat.push((0..N_ROWS).map(|r| l_oods[0][r].to_m31_array()[coord]).collect());
        }
        for q_idx in 0..q_len {
            mat.push((0..N_ROWS).map(|r| l_query_shifted[0][q_idx][r]).collect());
        }
        for coord in 0..4 {
            mat.push(
                (0..N_ROWS)
                    .map(|r| {
                        if gate_zero(r) {
                            l_oods[0][r].to_m31_array()[coord]
                        } else {
                            BaseField::from_u32_unchecked(0)
                        }
                    })
                    .collect(),
            );
        }
        for q_idx in 0..q_len {
            mat.push(
                (0..N_ROWS)
                    .map(|r| {
                        if gate_zero(r) {
                            l_query_shifted[0][q_idx][r]
                        } else {
                            BaseField::from_u32_unchecked(0)
                        }
                    })
                    .collect(),
            );
        }
        let nrows = mat.len();
        assert_eq!(m31_rank(mat), nrows, "B.2/B.3 aux+rho rank deficiency");
    }
    eprintln!(
        "[B.2 & B.3] PASS: full rank across all 592 columns ({} distinct classes + 12 aux+rho pairs; coinciding shifted points={b3_total_coinciding})",
        seen_classes.len()
    );

    // B.4: Exact seed-swap solvability across ALL 592 columns (two random seeds A and B, never logged)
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
    let (trace_a, pk_a) = generate_trace(&seed_a, true);
    let (proof_a, _, _) =
        prove_hidden_trace(&trace_a, &pk_a, &TEST_CONTEXT, cfg, ConstraintMask::ALL, &public_polys)
            .unwrap();
    let (oods_a, qpos_a) = replay_verifier_points_v2(&proof_a, &pk_a, &TEST_CONTEXT, cfg);
    let q_len_a = qpos_a.len();

    let oods_a_shifted: [CirclePoint<SecureField>; 8] =
        core::array::from_fn(|k| oods_a + trace_step.mul_signed(OFFSETS[k]).into_ef());
    let l_oods_a: Vec<Vec<SecureField>> =
        oods_a_shifted.iter().map(|&z| eval_lagrange_basis_sf(z)).collect();
    let l_query_a: Vec<Vec<BaseField>> = qpos_a
        .iter()
        .map(|&pos| eval_lagrange_basis_bf(lifting_domain.at(bit_reverse_index(pos, lifting_log_size))))
        .collect();

    let (mut trace_b, pk_b) = generate_trace(&seed_b, false);
    assert_ne!(pk_a, pk_b);

    // Solve free cells for ALL 568 non-(aux,rho) columns (base 0..236 + Ed25519 scalar/curve 260..592!)
    for c in 0..N_TRACE_COLS {
        if (COL_S0A_MAJ..COL_ED_EXTRA_BITS).contains(&c) {
            continue;
        }
        let free_rows = blinding_rows_for_col(c);
        let mut is_free = [false; N_ROWS];
        for &r in &free_rows {
            is_free[r] = true;
        }
        let offs = col_offset_indices(c);
        let mut mat = Vec::with_capacity(4 * offs.len() + q_len_a);
        let mut rhs = Vec::with_capacity(4 * offs.len() + q_len_a);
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
        let sol = m31_solve(mat, rhs)
            .unwrap_or_else(|| panic!("B.4 linear system unsolvable for col {c}"));
        for (&r, val) in free_rows.iter().zip(sol.iter()) {
            trace_b[c][r] = val.0;
        }
    }

    // Recompute aux with rho=0, then solve coupled aux+rho system across all 12 pairs
    for col in COL_RHO_S0A..COL_ED_EXTRA_BITS {
        trace_b[col].fill(0);
    }
    fill_sha_aux_columns(&mut trace_b);

    let aux_rho_pairs: Vec<(usize, usize, bool)> = (0..4)
        .map(|l| (COL_S0A_MAJ + l, COL_RHO_S0A + l, false))
        .chain((0..4).map(|l| (COL_S1E + l, COL_RHO_S1E + l, false)))
        .chain((0..4).map(|l| (COL_SS_W + l, COL_RHO_SSW + l, true)))
        .collect();

    for (aux_col, rho_col, is_sched_gate) in aux_rho_pairs {
        let gate_zero = |r: usize| -> bool {
            if is_sched_gate { !(20..=83).contains(&r) } else { !(4..=83).contains(&r) }
        };
        let mut mat = Vec::with_capacity(2 * (4 + q_len_a));
        let mut rhs = Vec::with_capacity(2 * (4 + q_len_a));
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
                    .map(|r| {
                        if gate_zero(r) {
                            l_oods_a[0][r].to_m31_array()[coord]
                        } else {
                            BaseField::from_u32_unchecked(0)
                        }
                    })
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
                    .map(|r| {
                        if gate_zero(r) {
                            l_query_a[q_idx][r]
                        } else {
                            BaseField::from_u32_unchecked(0)
                        }
                    })
                    .collect(),
            );
            rhs.push(proof_a.queried_values.0[1][aux_col][q_idx] - base_q);
        }
        let rho_sol = m31_solve(mat, rhs).expect("B.4 coupled aux+rho system must be solvable");
        for r in 0..N_ROWS {
            trace_b[rho_col][r] = rho_sol[r].0;
        }
    }
    fill_sha_aux_columns(&mut trace_b);

    // Verify ALL 592 columns of solved trace_b match EVERY OODS and query opening of proof_a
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
    // AND verify solved trace_b still satisfies ALL 2,135 AIR constraints on all 1,024 rows for pk_b!
    assert_trace_satisfies_all_constraints(&trace_b, &pub_nat, &pk_b);
    eprintln!("[B.4] PASS: seed B solved across ALL 592 columns (matching every proof A opening AND all 2,135 constraints for pk_b)");

    // B.5: Two proofs for same seed & context must differ byte-for-byte & both verify
    let (tr1, pk1) = generate_trace(&rfc_seed, true);
    let (tr2, pk2) = generate_trace(&rfc_seed, true);
    assert_eq!(pk1, pk2);
    let (p1, enc1, _) =
        prove_hidden_trace(&tr1, &pk1, &TEST_CONTEXT, cfg, ConstraintMask::ALL, &public_polys)
            .unwrap();
    let (p2, enc2, _) =
        prove_hidden_trace(&tr2, &pk2, &TEST_CONTEXT, cfg, ConstraintMask::ALL, &public_polys)
            .unwrap();
    verify_hidden_proof_bytes(&enc1, &pk1, &TEST_CONTEXT, cfg, &public_polys).unwrap();
    verify_hidden_proof_bytes(&enc2, &pk2, &TEST_CONTEXT, cfg, &public_polys).unwrap();
    assert_ne!(enc1, enc2, "B.5: two proofs for same seed/context must differ");
    assert_ne!(p1.commitments[1], p2.commitments[1], "B.5: trace Merkle roots must differ");
    eprintln!(
        "[B.5] PASS: two blinded proofs for same seed/context differ ({} B vs {} B) and both verify",
        enc1.len(),
        enc2.len()
    );
}

#[test]
fn test_cross_version_v0001_v0002_and_transcript_binding() {
    let cfg = pinned_pcs_config_v2();
    let public_polys = precompute_public_polys();
    let rfc_seed: [u8; 32] = hex::decode(RFC_8032_SEED_HEX).unwrap().try_into().unwrap();
    let (trace, pk) = generate_trace(&rfc_seed, true);
    let (_proof_v2, bytes_v2, _) =
        prove_hidden_trace(&trace, &pk, &TEST_CONTEXT, cfg, ConstraintMask::ALL, &public_polys)
            .unwrap();

    // 1. Wrong public key or wrong context must fail verification
    let mut bad_pk = pk;
    bad_pk[31] ^= 0x80;
    assert!(verify_hidden_proof_bytes(&bytes_v2, &bad_pk, &TEST_CONTEXT, cfg, &public_polys).is_err());

    let mut bad_ctx = TEST_CONTEXT;
    bad_ctx[0] ^= 1;
    assert!(verify_hidden_proof_bytes(&bytes_v2, &pk, &bad_ctx, cfg, &public_polys).is_err());

    // 2. Real v0001 proof fixture (if present in repo) AND synthetic v0001 compact header must fail in v0002 verifier
    let v1_fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../recovery/src/test_fixtures/stark_proof.bin");
    if v1_fixture.exists() {
        let v1_bytes = fs::read(&v1_fixture).unwrap();
        assert!(
            verify_hidden_proof_bytes(&v1_bytes, &pk, &TEST_CONTEXT, cfg, &public_polys).is_err(),
            "v0001 proof must fail in v0002 verifier"
        );
    }
    // Synthetic v0001 compact header (starts with config pow_bits=16u32 LE, log_blowup=8, n_queries=22...)
    let mut synthetic_v1 = Vec::new();
    synthetic_v1.extend_from_slice(&16u32.to_le_bytes());
    synthetic_v1.extend_from_slice(&0u32.to_le_bytes());
    synthetic_v1.extend_from_slice(&8u32.to_le_bytes());
    synthetic_v1.extend_from_slice(&22u32.to_le_bytes());
    synthetic_v1.extend_from_slice(&2u32.to_le_bytes());
    synthetic_v1.resize(50_000, 0x11);
    assert!(verify_hidden_proof_bytes(&synthetic_v1, &pk, &TEST_CONTEXT, cfg, &public_polys).is_err());

    // 3. v0002 proof must fail v0001 compact decoder (first 4 bytes are a Keccak root, not v1's PcsConfig + tree_count=3)
    let v1_pow_bits = u32::from_le_bytes(bytes_v2[0..4].try_into().unwrap());
    let v1_n_trees = if bytes_v2.len() > 24 { bytes_v2[24] } else { 0 };
    assert!(
        !(v1_pow_bits == 16 && v1_n_trees == 3),
        "v0002 proof cannot accidentally match v0001 compact header"
    );

    // 4. Transcript domain-tag separation: a proof generated with v0001's domain tag in the v0002
    // circuit MUST fail verification under v0002's transcript!
    {
        use stwo::core::poly::circle::CanonicCoset;
        use stwo::core::vcs::keccak256_hash::Keccak256Hash;
        use stwo::prover::backend::simd::SimdBackend;
        use stwo::prover::poly::circle::PolyOps;
        use stwo::prover::{CommitmentSchemeProver, prove};
        use crate::air_component::{HiddenComponent, natural_cols_to_circle_evals};

        let pk_u = PublicKeyUnpacked::from_pubkey(&pk).unwrap();
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(LOG_N_ROWS + 1 + cfg.fri_config.log_blowup_factor)
                .circle_domain()
                .half_coset,
        );
        let ch = &mut Keccak256Channel::default();
        // Mix v0001 tag instead of v0002 tag!
        let v1_tag: [u8; 32] = *b"dormouse-pq/stark-recovery/v0001";
        let mut words = [0u32; 32];
        for (bi, blk) in [v1_tag, CIRCUIT_CONSTANTS_DIGEST, pk, TEST_CONTEXT].iter().enumerate() {
            for (i, ck) in blk.chunks_exact(4).enumerate() {
                words[bi * 8 + i] = u32::from_be_bytes([ck[0], ck[1], ck[2], ck[3]]);
            }
        }
        ch.mix_u32s(&words);
        cfg.mix_into(ch);
        let mut cs =
            CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(cfg, &twiddles);
        cs.tree_builder().commit(ch);
        assert_eq!(cs.trees[0].commitment.root(), Keccak256Hash(EMPTY_PP_ROOT));
        let mut tb1 = cs.tree_builder();
        tb1.extend_evals(natural_cols_to_circle_evals(&trace));
        tb1.commit(ch);
        let comp = HiddenComponent::new(pk_u, ConstraintMask::ALL, &public_polys);
        let bad_tag_proof = prove::<SimdBackend, Keccak256MerkleChannel>(&[&comp], ch, cs).unwrap();
        let bad_tag_bytes = encode_fixed_v2(&bad_tag_proof, &trace_mask_lens_vec());
        assert!(decode_fixed_v2(&bad_tag_bytes, cfg, &trace_mask_lens_vec()).is_ok());
        assert!(
            verify_hidden_proof_bytes(&bad_tag_bytes, &pk, &TEST_CONTEXT, cfg, &public_polys).is_err(),
            "proof with v0001 domain tag must fail v0002 verification"
        );
    }
    eprintln!("[CROSS-VERSION] PASS: v0001/v0002 domain separation, wrong pubkey, and wrong context rejected");
}

#[test]
fn test_cli_bundle_contains_no_secret_fields() {
    let rfc_seed_bytes: [u8; 32] = hex::decode(RFC_8032_SEED_HEX).unwrap().try_into().unwrap();
    let digest = Sha512::digest(&rfc_seed_bytes);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    let scalar_hex = hex::encode(scalar);

    let tmp_dir = std::env::temp_dir().join(format!("dormouse_hidden_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);
    let key_path = tmp_dir.join("test.pq-key.json");
    let _ = fs::remove_file(&key_path);

    let ml_dsa_seed_hex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let req = crate::ProverRequest {
        seed: RFC_8032_SEED_HEX.to_string(),
        network_passphrase: "Test SDF Network ; September 2015".to_string(),
        registry_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".to_string(),
        nonce: 0,
        pq_key_path: key_path.to_string_lossy().into_owned(),
        use_existing_pq_key: false,
        out_path: None,
        ml_dsa_keygen_seed_hex: Some(ml_dsa_seed_hex.to_string()),
    };

    let bundle = crate::run_prove_request(req).expect("run_prove_request must succeed");
    let json = serde_json::to_string_pretty(&bundle).unwrap();
    let _ = fs::remove_file(&key_path);
    let _ = fs::remove_dir(&tmp_dir);

    assert!(!json.contains("scalar"), "bundle JSON must NOT contain any scalar field");
    assert!(!json.contains(RFC_8032_SEED_HEX), "bundle JSON must NOT contain Ed25519 seed");
    assert!(!json.contains(&scalar_hex), "bundle JSON must NOT contain clamped Ed25519 scalar");
    assert!(!json.contains(ml_dsa_seed_hex), "bundle JSON must NOT contain ML-DSA secret seed");

    // Verify expected Ed25519 pubkey matches ed25519-dalek
    let expected_pk = SigningKey::from_bytes(&rfc_seed_bytes).verifying_key().to_bytes();
    assert_eq!(bundle.ed25519_pubkey_hex, hex::encode(expected_pk));
    eprintln!("[BUNDLE PRIVACY] PASS: JSON bundle has zero secret fields (proof_bytes={})", bundle.benchmarks.proof_bytes);
}

#[test]
fn test_gate2_20_random_seeds_and_security_count() {
    let cfg = pinned_pcs_config_v2();
    let public_polys = precompute_public_polys();
    let mut rng = StdRng::from_os_rng();

    let mut sizes = Vec::with_capacity(20);
    let mut prove_times = Vec::with_capacity(20);
    let mut verify_times = Vec::with_capacity(20);

    for i in 0..20 {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut ctx = [0u8; 32];
        rng.fill_bytes(&mut ctx);

        let (trace, pk) = generate_trace(&seed, true);
        let expected_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_eq!(pk, expected_pk);

        let (_proof, bytes, prove_secs) =
            prove_hidden_trace(&trace, &pk, &ctx, cfg, ConstraintMask::ALL, &public_polys)
                .unwrap_or_else(|e| panic!("Gate 2 proof #{i} failed: {e}"));
        let verif_ms = verify_hidden_proof_bytes(&bytes, &pk, &ctx, cfg, &public_polys)
            .unwrap_or_else(|e| panic!("Gate 2 native verify #{i} failed: {e}"));
        assert!(
            bytes.len() <= 125_000,
            "Gate 2 proof #{i} exceeded 125,000 B: {} B",
            bytes.len()
        );
        sizes.push(bytes.len());
        prove_times.push(prove_secs);
        verify_times.push(verif_ms);
    }

    sizes.sort_unstable();
    prove_times.sort_by(|a, b| a.total_cmp(b));
    verify_times.sort_by(|a, b| a.total_cmp(b));
    let min_b = sizes[0];
    let med_b = (sizes[9] + sizes[10]) / 2;
    let max_b = sizes[19];
    let med_t = (prove_times[9] + prove_times[10]) * 0.5;
    let max_t = prove_times[19];
    let med_v = (verify_times[9] + verify_times[10]) * 0.5;
    let peak_rss_mib = read_vm_hwm_kib().map(|k| k as f64 / 1024.0).unwrap_or(0.0);

    // Rough security count over 124-bit QM31 extension field (NOT a formal proof):
    //   rho = 2^-8, log_blowup = 8, n_queries = 22, pow_bits = 16, fold_step = 3, N = 1024 (2^10)
    //   1) Query phase (proven Johnson bound):
    //      per-query soundness loss: -log2(sqrt(rho) + eps) where sqrt(rho) = 2^-4 = 1/16.
    //      Conservative Johnson proximity margin at 2^-8: 4.0 - 0.2224 = 3.7776 bits/query
    //      (same formula as S-two / Dormouse v1: 22 * 3.7776 = 83.11 bits; or without margin: 22 * 4 = 88 bits).
    //   2) Grinding (PoW): +16.00 bits -> query + grinding = 99.11 bits (conservative) / 104.00 bits (raw Johnson).
    //   3) Field-dependent interactive errors over |F| = |QM31| = (2^31 - 1)^4 ~= 2^124:
    //      - Constraint batching (2,135 constraints, degree <= 3): <= 2135 / 2^124 ~= 2^-112.94
    //      - DEEP / OODS quotienting (592+8=600 cols, 1,424 mask openings, deg 1024 on domain 2^18):
    //        <= (1424 * 2^10) / 2^124 ~= 2^-103.52 (with linear batching of 600 cols: <= 600 * 2^18 / 2^124 ~= 2^-96.77 under worst-case list size)
    //      - FRI folding with fold_step = 3 (fold factor 8, 3 layers: first + 2 inner):
    //        per-round folding error <= (fold_factor * L) / |QM31|; with Johnson list size L <= 1/(2*eps) ~= 16,
    //        3 * (8 * 16) / 2^124 = 384 / 2^124 ~= 2^-115.4
    //   Overall bottleneck = min(99.11, 96.77, 103.52, 112.94, 115.4) >= 96 bits (rough count!).
    let query_bits_conservative: f64 = (DEFAULT_N_QUERIES as f64) * (4.0 - 0.2224);
    let query_plus_pow: f64 = query_bits_conservative + (DEFAULT_POW_BITS as f64);
    let batch_constraints_bits: f64 = 124.0 - (N_CONSTRAINTS as f64).log2();
    let fold3_bits: f64 = 124.0 - (3.0f64 * 8.0 * 16.0).log2();
    let col_batch_bits: f64 = 124.0 - ((N_TRACE_COLS + N_COMPOSITION_COLS) as f64 * (1u64 << (LOG_N_ROWS + DEFAULT_LOG_BLOWUP)) as f64).log2();
    let rough_min_bits = query_plus_pow.min(batch_constraints_bits).min(fold3_bits).min(col_batch_bits);

    eprintln!("=== GATE 2 SUMMARY (20 real proofs from 20 random seeds) ===");
    eprintln!("  proof bytes   : min={min_b} B | median={med_b} B | max={max_b} B (limit <= 125,000 B)");
    eprintln!("  proving time  : median={med_t:.2}s | max={max_t:.2}s");
    eprintln!("  native verify : median={med_v:.2}ms");
    eprintln!("  peak RSS      : {peak_rss_mib:.1} MiB");
    eprintln!("  rough security count (QM31 ~ 2^124, rough count, NOT a formal proof):");
    eprintln!("    query phase (conservative Johnson): {query_bits_conservative:.2} bits");
    eprintln!("    grinding (pow_bits=16)            : +{DEFAULT_POW_BITS}.00 bits -> {query_plus_pow:.2} bits");
    eprintln!("    constraint batching (2135 cols)   : {batch_constraints_bits:.2} bits");
    eprintln!("    FRI fold_step=3 (3 rounds)        : {fold3_bits:.2} bits");
    eprintln!("    column/DEEP batching (worst-case) : {col_batch_bits:.2} bits");
    eprintln!("    minimum rough security count      : {rough_min_bits:.2} bits (limit >= 96 bits)");

    assert!(rough_min_bits >= 96.0, "rough security count < 96 bits: {rough_min_bits:.2}");
}
