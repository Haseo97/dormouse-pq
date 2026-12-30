//! Dormouse scalar-hiding Circle STARK prover (Step 2 cost probe + table Lagrange check).

mod compact;
mod trace_gen;

#[cfg(test)]
mod circuit_tests;

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, anyhow};
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use stark_hidden_air::table_data::{
    BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5_balanced,
};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::channel::{Channel, Keccak256Channel};
use stwo::core::circle::{CirclePoint, CirclePointIndex};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fields::batch_inverse;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::bit_reverse_coset_to_circle_domain_order;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::verify as stwo_verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::{CommitmentSchemeProver, prove};
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, ORIGINAL_TRACE_IDX, TraceLocationAllocator,
};

use crate::compact::{EMPTY_PP_ROOT, decode_fixed_v2, encode_fixed_v2};

fn init_skeleton_channel(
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

#[derive(Clone)]
struct SkeletonEval {
    n_cols: usize,
}

impl FrameworkEval for SkeletonEval {
    fn log_size(&self) -> u32 {
        LOG_N_ROWS
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let one = E::F::from(BaseField::from_u32_unchecked(1));
        let two = E::F::from(BaseField::from_u32_unchecked(2));
        for c in 0..self.n_cols {
            let x = if c < 128 {
                let [v, _, _, _] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1, -2, -3]);
                v
            } else if c < 192 {
                let [v, _, _] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -2, -15]);
                v
            } else if c < 200 {
                let [v, _] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -4]);
                v
            } else if c < 204 {
                let [v, _, _] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -7, -16]);
                v
            } else if c < 260 {
                let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
                v
            } else if c < 515 {
                let [v, _] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1]);
                v
            } else {
                let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
                v
            };
            eval.add_constraint(x.clone() * (x.clone() - one.clone()) * (x - two.clone()));
        }
        eval
    }
}

fn natural_cols_to_circle_evals(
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

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn prove_skeleton_once(
    n_cols: usize,
    cfg: PcsConfig,
    seed: u64,
) -> Result<(Vec<u8>, f64, [u8; 32], [u8; 32])> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut pk = [0u8; 32];
    let mut ctx = [0u8; 32];
    rng.fill(&mut pk);
    rng.fill(&mut ctx);

    let mut cols = vec![vec![0u32; N_ROWS]; n_cols];
    for col in cols.iter_mut() {
        for cell in col.iter_mut() {
            *cell = rng.random_range(0..3u32);
        }
    }

    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(LOG_N_ROWS + 1 + cfg.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    let t0 = Instant::now();
    let channel = &mut Keccak256Channel::default();
    init_skeleton_channel(channel, n_cols as u32, &pk, &ctx, &cfg);

    let mut cs =
        CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(cfg, &twiddles);
    // Tree 0: EMPTY preprocessed tree!
    let tb0 = cs.tree_builder();
    tb0.commit(channel);
    let pp_root = cs.trees[0].commitment.root().0;
    assert_eq!(
        pp_root, EMPTY_PP_ROOT,
        "empty tree 0 root mismatch: got {}",
        hex::encode(pp_root)
    );

    // Tree 1: trace columns
    let mut tb1 = cs.tree_builder();
    tb1.extend_evals(natural_cols_to_circle_evals(&cols));
    tb1.commit(channel);

    let mut allocator = TraceLocationAllocator::new_with_preprocessed_columns(&[]);
    let component =
        FrameworkComponent::new(&mut allocator, SkeletonEval { n_cols }, SecureField::zero());
    let proof = prove::<SimdBackend, Keccak256MerkleChannel>(&[&component], channel, cs)
        .map_err(|e| anyhow!("skeleton prove failed: {e:?}"))?;
    let prove_secs = t0.elapsed().as_secs_f64();

    let mask_lens: Vec<usize> = (0..n_cols).map(|c| skeleton_mask_len(c, n_cols)).collect();
    let encoded = encode_fixed_v2(&proof, &mask_lens);

    // Roundtrip decode + native verify
    let decoded = decode_fixed_v2::<Keccak256MerkleHasher>(&encoded, cfg, &mask_lens, EMPTY_PP_ROOT)
        .map_err(|e| anyhow!("decode_fixed_v2 failed: {e}"))?;
    let v_ch = &mut Keccak256Channel::default();
    init_skeleton_channel(v_ch, n_cols as u32, &pk, &ctx, &cfg);
    let v_cs = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(cfg);
    let mut v_alloc = TraceLocationAllocator::new_with_preprocessed_columns(&[]);
    let v_comp =
        FrameworkComponent::new(&mut v_alloc, SkeletonEval { n_cols }, SecureField::zero());
    let sizes = v_comp.trace_log_degree_bounds();
    v_cs.commit(Keccak256Hash(EMPTY_PP_ROOT), &sizes[0], v_ch);
    v_cs.commit(decoded.commitments[1], &sizes[1], v_ch);
    stwo_verify(&[&v_comp], v_ch, v_cs, decoded)
        .map_err(|e| anyhow!("native skeleton verify failed: {e:?}"))?;

    Ok((encoded, prove_secs, pk, ctx))
}

fn run_probe(out_dir: Option<PathBuf>) -> Result<()> {
    if let Some(ref dir) = out_dir {
        std::fs::create_dir_all(dir)?;
    }

    let configs = [
        ("b8_q22_f3", DEFAULT_LOG_BLOWUP, DEFAULT_N_QUERIES),
        ("b9_q19_f3", ALT_LOG_BLOWUP, ALT_N_QUERIES),
    ];

    for (label, log_blowup, n_queries) in configs {
        let cfg = PcsConfig {
            pow_bits: DEFAULT_POW_BITS,
            fri_config: FriConfig::new(
                DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND,
                log_blowup,
                n_queries,
                DEFAULT_FOLD_STEP,
            ),
            min_lifting_log_size: DEFAULT_MIN_LIFTING_LOG_SIZE,
        };
        println!("=== Config {label} (log_blowup={log_blowup}, n_queries={n_queries}, pow_bits={DEFAULT_POW_BITS}, fold_step={DEFAULT_FOLD_STEP}, last_deg_log={DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND}) ===");
        for n_cols in [460usize, 520, 584, 650] {
            let mut sizes = Vec::with_capacity(10);
            let mut times = Vec::with_capacity(10);
            for run in 0..10u64 {
                let seed = (log_blowup as u64) << 40 | (n_cols as u64) << 16 | run;
                let (bytes, secs, pk, ctx) = prove_skeleton_once(n_cols, cfg, seed)?;
                sizes.push(bytes.len());
                times.push(secs);
                if run == 0 {
                    if let Some(ref dir) = out_dir {
                        let base = format!("skel_{label}_c{n_cols}");
                        std::fs::write(dir.join(format!("{base}.proof")), &bytes)?;
                        let mut meta = Vec::with_capacity(64);
                        meta.extend_from_slice(&pk);
                        meta.extend_from_slice(&ctx);
                        std::fs::write(dir.join(format!("{base}.meta")), &meta)?;
                    }
                }
            }
            sizes.sort_unstable();
            times.sort_by(|a, b| a.total_cmp(b));
            let min_b = sizes[0];
            let med_b = (sizes[4] + sizes[5]) / 2;
            let max_b = sizes[9];
            let med_t = (times[4] + times[5]) * 0.5;
            let hwm_mib = read_vm_hwm_kib().map(|k| k as f64 / 1024.0).unwrap_or(0.0);
            println!(
                "  cols={n_cols:3} | proof bytes: min={min_b:6} median={med_b:6} max={max_b:6} | median_prove={med_t:.2}s | peak_rss={hwm_mib:.1} MiB"
            );
        }
    }
    Ok(())
}

/// Mirror of `stark_hidden_table::eval_public_columns` for 20-point parity test against S-two interpolation.
fn eval_public_columns_sparse(z: CirclePoint<SecureField>) -> Vec<SecureField> {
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
        for c in 0..4 {
            sc_shift_acc[c] += w4[SHA512_END_ROW + m * 4 * ED_ROWS_PER_WINDOW][c] as u64;
        }
    }
    out[PUB_IS_SC_SHIFT] = finish(sc_shift_acc);
    for p in 0..ED_ROWS_PER_WINDOW {
        let mut acc = [0u64; 4];
        for k in 0..ED_N_WINDOWS {
            for c in 0..4 {
                acc[c] += w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW + p][c] as u64;
            }
        }
        out[PUB_IS_MUL_PHASE_BASE + p] = finish(acc);
    }
    let ed_all = sum_range(ED_START_ROW, ED_END_ROW);
    out[PUB_IS_SC_HOLD] = ed_all - out[PUB_IS_SC_SHIFT];
    let mut nib_shift = [0u64; 4];
    for k in 0..ED_N_WINDOWS {
        if k % 4 != 0 {
            for c in 0..4 {
                nib_shift[c] += w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW][c] as u64;
            }
        }
    }
    out[PUB_IS_NIB_SHIFT] = finish(nib_shift);
    out[PUB_IS_FINAL_X_LO] = w[ROW_FINAL_X_LO];
    out[PUB_IS_FINAL_X_HI] = w[ROW_FINAL_X_HI];
    out[PUB_IS_FINAL_Y] = w[ROW_FINAL_Y];

    let mut ta_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];
    let mut tb_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];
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
            let col_base = j * N_LIMBS_FQ;
            for l in 0..N_LIMBS_FQ {
                let a = &mut ta_acc[col_base + l];
                let b = &mut tb_acc[col_base + l];
                let vt = (t2d[l] + 16) as u64;
                let vm = (ymx[l] + 16) as u64;
                let vp = (ypx[l] + 16) as u64;
                for c in 0..4 {
                    a[c] += vt * w_r0[c] as u64 + vm * w_r2[c] as u64 + vp * w_r4[c] as u64;
                    b[c] += vp * w_r2[c] as u64 + vm * w_r4[c] as u64;
                }
            }
        }
    }
    let sixteen = BaseField::from_u32_unchecked(16);
    let tb_bias = (out[PUB_IS_MUL_PHASE_BASE + 2] + out[PUB_IS_MUL_PHASE_BASE + 4]) * sixteen;
    let ta_bias = tb_bias + out[PUB_IS_MUL_PHASE_BASE] * sixteen;
    for idx in 0..N_PUB_TABLE_HALF {
        out[PUB_TA_BASE + idx] = finish(ta_acc[idx]) - ta_bias;
        out[PUB_TB_BASE + idx] = finish(tb_acc[idx]) - tb_bias;
    }
    out
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--probe") {
        let out_dir = args.get(pos + 1).map(PathBuf::from);
        return run_probe(out_dir);
    }
    eprintln!("Usage: dormouse-stark-hidden-prover --probe [out_dir]");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use stark_hidden_air::generate_public_columns_natural;

    #[test]
    fn test_sparse_lagrange_matches_stwo_interpolation_20_random_points() {
        let pub_cols = generate_public_columns_natural();
        assert_eq!(pub_cols.len(), N_PUBLIC_COLS);
        let polys: Vec<_> = natural_cols_to_circle_evals(&pub_cols)
            .into_iter()
            .map(|e| e.interpolate())
            .collect();

        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0x5EED, 0x2026, 0x1024]);
        for pt_idx in 0..20 {
            let z = CirclePoint::<SecureField>::get_random_point(&mut ch);
            let sparse = eval_public_columns_sparse(z);
            assert_eq!(sparse.len(), N_PUBLIC_COLS);
            for c in 0..N_PUBLIC_COLS {
                let expected = polys[c].eval_at_point(z);
                assert_eq!(
                    sparse[c], expected,
                    "Lagrange mismatch at point {pt_idx}, public col {c}"
                );
            }
        }
    }
}
