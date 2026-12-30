//! Dormouse scalar-hiding S-two Circle STARK Verifier Contract (Step 2 cost probe).

#![no_std]
extern crate alloc;

pub mod compact;
pub mod skeleton;
pub mod soroban_keccak;

use alloc::vec;
use soroban_sdk::{Bytes, BytesN, Env, contract, contracterror, contractimpl};
use stark_hidden_air::params::{
    DEFAULT_FOLD_STEP, DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND, DEFAULT_MIN_LIFTING_LOG_SIZE,
    DEFAULT_POW_BITS,
};
use stwo::core::air::Component;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::verifier::verify as stwo_verify;

use crate::compact::{EMPTY_PP_ROOT, decode_fixed_v2};
use crate::skeleton::{SkeletonComponent, init_skeleton_channel, skeleton_mask_lens_vec};
use crate::soroban_keccak::{
    EnvGuard, SorobanKeccakChannel, SorobanKeccakHasher, SorobanKeccakMerkleChannel,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifyError {
    DecodeFailed = 1,
    VerificationFailed = 2,
    InvalidParams = 3,
}

#[contract]
pub struct StarkHiddenVerifierContract;

#[contractimpl]
impl StarkHiddenVerifierContract {
    /// Step 2 skeleton verifier entrypoint for measuring CPU and memory across column counts
    /// (460, 520, 584, 650) and blowup/query settings (b8/q22 and b9/q19).
    pub fn verify_skeleton(
        env: Env,
        proof: Bytes,
        public_key: BytesN<32>,
        context: BytesN<32>,
        n_cols: u32,
        log_blowup: u32,
        n_queries: u32,
    ) -> Result<(), VerifyError> {
        if !(n_cols == 460 || n_cols == 520 || n_cols == 584 || n_cols == 650) {
            return Err(VerifyError::InvalidParams);
        }
        if !((log_blowup == 8 && n_queries == 22) || (log_blowup == 9 && n_queries == 19)) {
            return Err(VerifyError::InvalidParams);
        }
        let cfg = PcsConfig {
            pow_bits: DEFAULT_POW_BITS,
            fri_config: FriConfig::new(
                DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND,
                log_blowup,
                n_queries as usize,
                DEFAULT_FOLD_STEP,
            ),
            min_lifting_log_size: DEFAULT_MIN_LIFTING_LOG_SIZE,
        };

        let mut proof_buf = vec![0u8; proof.len() as usize];
        proof.copy_into_slice(&mut proof_buf);

        let _guard = EnvGuard::enter(&env);
        let mask_lens = skeleton_mask_lens_vec(n_cols as usize);
        let decoded = decode_fixed_v2::<SorobanKeccakHasher>(&proof_buf, cfg, &mask_lens)
            .map_err(|_| VerifyError::DecodeFailed)?;

        let channel = &mut SorobanKeccakChannel::default();
        init_skeleton_channel(
            channel,
            n_cols,
            &public_key.to_array(),
            &context.to_array(),
            &cfg,
        );

        let cs = &mut CommitmentSchemeVerifier::<SorobanKeccakMerkleChannel>::new(cfg);
        let component = SkeletonComponent { n_cols: n_cols as usize };
        let sizes = component.trace_log_degree_bounds();

        cs.commit(Keccak256Hash(EMPTY_PP_ROOT), &sizes[0], channel);
        cs.commit(decoded.commitments[1], &sizes[1], channel);

        stwo_verify(&[&component], channel, cs, decoded)
            .map_err(|_| VerifyError::VerificationFailed)
    }
}

#[cfg(test)]
mod probe_bench {
    extern crate std;
    use std::fs;
    use std::path::PathBuf;
    use soroban_sdk::{Bytes, BytesN, Env, IntoVal, Symbol, Val};
    use stwo::core::channel::{Channel, Keccak256Channel};
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;

    #[test]
    fn bench_real_wasm_table_and_skeleton() {
        let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target");
        let wasm_dir = target_dir.join("wasm32v1-none").join("release");
        let table_path = wasm_dir.join("stark_hidden_table.opt.wasm");
        let verifier_path = wasm_dir.join("stark_hidden_verifier.opt.wasm");
        let proofs_dir = target_dir.join("probe-proofs");

        if !table_path.exists() || !verifier_path.exists() || !proofs_dir.exists() {
            std::eprintln!("Skipping real-WASM probe benchmark (build WASMs and run prover --probe first)");
            return;
        }

        let table_wasm = fs::read(&table_path).expect("read table wasm");
        let verifier_wasm = fs::read(&verifier_path).expect("read verifier wasm");
        std::eprintln!(
            "[WASM sizes] table={} B, verifier={} B",
            table_wasm.len(),
            verifier_wasm.len()
        );

        // 1. Measure table contract ALONE in real WASM
        let env_t = Env::default();
        let table_id = env_t.register(table_wasm.as_slice(), ());
        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0xCAFE, 0xBABE]);
        let z = CirclePoint::<SecureField>::get_random_point(&mut ch);
        let enc_sf = |v: SecureField| -> BytesN<16> {
            let a = v.to_m31_array();
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&a[i].0.to_le_bytes());
            }
            BytesN::from_array(&env_t, &b)
        };
        let px = enc_sf(z.x);
        let py = enc_sf(z.y);
        env_t.cost_estimate().budget().reset_default();
        let out: Bytes = env_t.invoke_contract(
            &table_id,
            &Symbol::new(&env_t, "eval_table"),
            soroban_sdk::vec![&env_t, px.into_val(&env_t), py.into_val(&env_t)],
        );
        let table_cpu = env_t.cost_estimate().budget().cpu_instruction_cost();
        let table_mem = env_t.cost_estimate().budget().memory_bytes_cost();
        assert_eq!(out.len() as usize, stark_hidden_air::params::N_PUBLIC_COLS * 16);
        std::eprintln!(
            "[TABLE real WASM] eval_table -> {} B | CPU = {} | MEM = {} B",
            out.len(),
            table_cpu,
            table_mem
        );

        // 2. Measure skeleton verifier in real WASM for every generated probe proof
        for (label, log_blowup, n_queries) in [("b8_q22_f3", 8u32, 22u32), ("b9_q19_f3", 9u32, 19u32)] {
            for n_cols in [460u32, 520, 584, 650] {
                let base = std::format!("skel_{label}_c{n_cols}");
                let p_path = proofs_dir.join(std::format!("{base}.proof"));
                let m_path = proofs_dir.join(std::format!("{base}.meta"));
                if !p_path.exists() {
                    continue;
                }
                let proof_vec = fs::read(&p_path).unwrap();
                let meta = fs::read(&m_path).unwrap();
                let pk_arr: [u8; 32] = meta[0..32].try_into().unwrap();
                let ctx_arr: [u8; 32] = meta[32..64].try_into().unwrap();

                let env = Env::default();
                let verifier_id = env.register(verifier_wasm.as_slice(), ());
                let proof_b = Bytes::from_slice(&env, &proof_vec);
                let pk_b = BytesN::from_array(&env, &pk_arr);
                let ctx_b = BytesN::from_array(&env, &ctx_arr);
                env.cost_estimate().budget().reset_unlimited();
                let _: Val = env.invoke_contract(
                    &verifier_id,
                    &Symbol::new(&env, "verify_skeleton"),
                    soroban_sdk::vec![
                        &env,
                        proof_b.into_val(&env),
                        pk_b.into_val(&env),
                        ctx_b.into_val(&env),
                        n_cols.into_val(&env),
                        log_blowup.into_val(&env),
                        n_queries.into_val(&env),
                    ],
                );
                let cpu = env.cost_estimate().budget().cpu_instruction_cost();
                let mem = env.cost_estimate().budget().memory_bytes_cost();
                std::eprintln!(
                    "[SKELETON real WASM] {label} cols={n_cols:3} | proof={:6} B | verif_CPU={:10} | total_CPU(verif+table)={:10} | verif_MEM={:9} B",
                    proof_vec.len(),
                    cpu,
                    cpu + table_cpu,
                    mem
                );
            }
        }
    }
}
