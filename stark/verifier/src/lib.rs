//! Dormouse Stage 3 Prototype — S-two Circle STARK Verifier Contract (no Groth16).
//!
//! WARNING — SCALAR DISCLOSURE (STAGE 3 / POST-ED25519 RETIREMENT ONLY):
//! This proof intentionally reveals `public_key` AND `scalar` (the clamped Ed25519 private scalar).
//! It is ONLY for after Ed25519 has been retired on Stellar (when a quantum attacker can already
//! derive `scalar` from `public_key`, while the SHA-512 preimage `seed` remains hidden).
//! NEVER use this contract with an active Ed25519 account or real Mainnet key.
//!
//! Blinding note:
//! The prover masks the trace with random rows and `rho` columns (same principle as StarkWare's
//! `zk_blinding`). No formal zero-knowledge proof or cryptographic audit has been completed.
//!
//! Parameters pinned at compile time:
//! - `k96_b6_q13_p18` (log_blowup = 6, n_queries = 13, pow_bits = 18, fold_step = 2)
//! - `LOG_N_ROWS = 8` (256 rows), `N_TRACE_COLS = 260`, `N_PREPROCESSED_COLS = 16`, 292 constraints
//! - `DOMAIN_TAG = b"dormouse-pq/stark-recovery/v0001"`
//! - `PREPROCESSED_ROOT` pinned as a compile-time constant (never read from proof).
//! - Production WASM exports ONLY `verify_full`. Test/bench helpers require `--features test-entrypoints`.

#![no_std]
extern crate alloc;

mod compact;
mod sha512_air;
pub mod soroban_keccak;

use alloc::vec;
use curve25519_dalek::Scalar;
use sha2::{Digest, Sha512};
use soroban_sdk::{Bytes, BytesN, Env, contract, contracterror, contractimpl};
use stwo::core::air::Component;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::verifier::verify as stwo_verify;

use crate::compact::decode_compact;
use crate::sha512_air::{
    N_COMPOSITION_COLS, N_PREPROCESSED_COLS, N_TRACE_COLS, Sha512SeedComponent, init_channel,
};
#[cfg(feature = "test-entrypoints")]
use crate::sha512_air::LOG_N_ROWS;
use crate::soroban_keccak::{
    EnvGuard, SorobanKeccakChannel, SorobanKeccakHasher, SorobanKeccakMerkleChannel,
};

/// Pinned S-two PCS parameters (`k96_b6_q13_p18`, 256 rows) — NEVER read from the proof.
const LOG_BLOWUP: u32 = 6;
const N_QUERIES: usize = 13;
const POW_BITS: u32 = 18;
const FOLD_STEP: u32 = 2;

/// Pinned Keccak-256 Merkle root of the 16x256 preprocessed table at `log_blowup = 6`:
/// `281dae2f9b963a1d4b8fdc14c89905aa90da61159339e74e5d4e559b1658ea1b`.
pub const PREPROCESSED_ROOT: [u8; 32] = [
    0x28, 0x1d, 0xae, 0x2f, 0x9b, 0x96, 0x3a, 0x1d,
    0x4b, 0x8f, 0xdc, 0x14, 0xc8, 0x99, 0x05, 0xaa,
    0x90, 0xda, 0x61, 0x15, 0x93, 0x39, 0xe7, 0x4e,
    0x5d, 0x4e, 0x55, 0x9b, 0x16, 0x58, 0xea, 0x1b,
];

const EXPECTED_CONFIG: PcsConfig = PcsConfig {
    pow_bits: POW_BITS,
    fri_config: FriConfig {
        log_last_layer_degree_bound: 0,
        log_blowup_factor: LOG_BLOWUP,
        n_queries: N_QUERIES,
        fold_step: FOLD_STEP,
    },
    min_lifting_log_size: 0,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifyError {
    DecodeFailed = 1,
    ConfigMismatch = 2,
    PreprocessedRootMismatch = 3,
    InvalidProofShape = 4,
    VerificationFailed = 5,
    ScalarNotClamped = 6,
}

fn expected_trace_mask_len(col: usize) -> usize {
    if col < 128 {
        4 // a0..63, e0..63 -> [0, -1, -2, -3]
    } else if col < 192 {
        3 // w0..63 -> [0, -2, -15]
    } else if col < 200 {
        2 // al0..3, el0..3 -> [0, -4]
    } else if col < 204 {
        3 // wl0..3 -> [0, -7, -16]
    } else {
        1 // ca, ce, cw, aux, rho -> [0]
    }
}

fn validate_proof_shape(proof: &StarkProof<SorobanKeccakHasher>) -> Result<(), VerifyError> {
    if proof.config != EXPECTED_CONFIG {
        return Err(VerifyError::ConfigMismatch);
    }
    if proof.commitments.0.len() != 3 {
        return Err(VerifyError::InvalidProofShape);
    }
    if proof.commitments.0[0].0 != PREPROCESSED_ROOT {
        return Err(VerifyError::PreprocessedRootMismatch);
    }
    if proof.decommitments.0.len() != 3 {
        return Err(VerifyError::InvalidProofShape);
    }

    if proof.sampled_values.0.len() != 3 {
        return Err(VerifyError::InvalidProofShape);
    }
    let sv0 = &proof.sampled_values.0[0];
    if sv0.len() != N_PREPROCESSED_COLS || sv0.iter().any(|c| c.len() != 1) {
        return Err(VerifyError::InvalidProofShape);
    }
    let sv1 = &proof.sampled_values.0[1];
    if sv1.len() != N_TRACE_COLS {
        return Err(VerifyError::InvalidProofShape);
    }
    for (col_idx, vals) in sv1.iter().enumerate() {
        if vals.len() != expected_trace_mask_len(col_idx) {
            return Err(VerifyError::InvalidProofShape);
        }
    }
    let sv2 = &proof.sampled_values.0[2];
    if sv2.len() != N_COMPOSITION_COLS || sv2.iter().any(|c| c.len() != 1) {
        return Err(VerifyError::InvalidProofShape);
    }

    if proof.queried_values.0.len() != 3 {
        return Err(VerifyError::InvalidProofShape);
    }
    let expected_cols = [N_PREPROCESSED_COLS, N_TRACE_COLS, N_COMPOSITION_COLS];
    let mut common_q_len: Option<usize> = None;
    for (t, &exp_cols) in expected_cols.iter().enumerate() {
        let tree = &proof.queried_values.0[t];
        if tree.len() != exp_cols {
            return Err(VerifyError::InvalidProofShape);
        }
        let q_len = tree[0].len();
        if q_len == 0 || q_len > N_QUERIES {
            return Err(VerifyError::InvalidProofShape);
        }
        if let Some(prev) = common_q_len {
            if prev != q_len {
                return Err(VerifyError::InvalidProofShape);
            }
        } else {
            common_q_len = Some(q_len);
        }
        if tree.iter().any(|c| c.len() != q_len) {
            return Err(VerifyError::InvalidProofShape);
        }
    }

    Ok(())
}

fn verify_stark_inner(
    env: &Env,
    proof: &Bytes,
    public_key: &[u8; 32],
    scalar: &[u8; 32],
    context: &[u8; 32],
) -> Result<(), VerifyError> {
    let mut proof_buf = vec![0u8; proof.len() as usize];
    proof.copy_into_slice(&mut proof_buf);

    let _guard = EnvGuard::enter(env);
    let decoded =
        decode_compact::<SorobanKeccakHasher>(&proof_buf).map_err(|_| VerifyError::DecodeFailed)?;
    validate_proof_shape(&decoded)?;

    let channel = &mut SorobanKeccakChannel::default();
    init_channel(channel, public_key, scalar, context, &EXPECTED_CONFIG);

    let commitment_scheme =
        &mut CommitmentSchemeVerifier::<SorobanKeccakMerkleChannel>::new(EXPECTED_CONFIG);

    let component = Sha512SeedComponent::new(scalar);
    let sizes = component.trace_log_degree_bounds();

    // Commit preprocessed tree using the COMPILE-TIME constant PREPROCESSED_ROOT, NEVER from proof.
    commitment_scheme.commit(Keccak256Hash(PREPROCESSED_ROOT), &sizes[0], channel);
    commitment_scheme.commit(decoded.commitments[1], &sizes[1], channel);

    stwo_verify(&[&component], channel, commitment_scheme, decoded)
        .map_err(|_| VerifyError::VerificationFailed)
}

/// Checks RFC 8032 clamping and verifies `scalar * B == public_key` via Soroban's `ed25519_verify`.
fn verify_scalar_ed25519(
    env: &Env,
    public_key: &BytesN<32>,
    scalar: &[u8; 32],
) -> Result<(), VerifyError> {
    if (scalar[0] & 7) != 0 || (scalar[31] & 128) != 0 || (scalar[31] & 64) != 64 {
        return Err(VerifyError::ScalarNotClamped);
    }

    // R = compressed Ed25519 base point B = 0x58 followed by 31 bytes of 0x66
    let mut r_bytes = [0x66u8; 32];
    r_bytes[0] = 0x58;

    let pk_arr: [u8; 32] = public_key.to_array();
    let mut hasher = Sha512::new();
    hasher.update(r_bytes);
    hasher.update(pk_arr);
    let digest: [u8; 64] = hasher.finalize().into();

    let k = Scalar::from_bytes_mod_order_wide(&digest);
    let a = Scalar::from_bytes_mod_order(*scalar);
    let s = Scalar::ONE + k * a;

    let mut sig_arr = [0u8; 64];
    sig_arr[..32].copy_from_slice(&r_bytes);
    sig_arr[32..].copy_from_slice(&s.to_bytes());
    let sig = BytesN::from_array(env, &sig_arr);

    // Traps on invalid Ed25519 verification (strict verification on Soroban host)
    env.crypto().ed25519_verify(public_key, &Bytes::new(env), &sig);
    Ok(())
}

#[contract]
pub struct StarkVerifierContract;

#[contractimpl]
impl StarkVerifierContract {
    /// Production entrypoint: verifies `scalar * B == public_key` (with RFC 8032 clamping)
    /// AND verifies the S-two Circle STARK proof that `clamp(SHA-512(seed)[0..32]) == scalar`
    /// bound to `(public_key, scalar, context)` under `DOMAIN_TAG = b"dormouse-pq/stark-recovery/v0001"`.
    ///
    /// WARNING: `scalar` is the Ed25519 private scalar; ONLY for post-Ed25519 retirement.
    pub fn verify_full(
        env: Env,
        proof: Bytes,
        public_key: BytesN<32>,
        scalar: BytesN<32>,
        context: BytesN<32>,
    ) -> Result<(), VerifyError> {
        let pk_arr = public_key.to_array();
        let sc_arr = scalar.to_array();
        let ctx_arr = context.to_array();
        verify_scalar_ed25519(&env, &public_key, &sc_arr)?;
        verify_stark_inner(&env, &proof, &pk_arr, &sc_arr, &ctx_arr)
    }

    #[cfg(feature = "test-entrypoints")]
    pub fn verify_stark(
        env: Env,
        proof: Bytes,
        public_key: BytesN<32>,
        scalar: BytesN<32>,
        context: BytesN<32>,
    ) -> Result<(), VerifyError> {
        let pk_arr = public_key.to_array();
        let sc_arr = scalar.to_array();
        let ctx_arr = context.to_array();
        verify_stark_inner(&env, &proof, &pk_arr, &sc_arr, &ctx_arr)
    }

    #[cfg(feature = "test-entrypoints")]
    pub fn bench_decode_only(_env: Env, proof: Bytes) -> Result<(), VerifyError> {
        let mut proof_buf = vec![0u8; proof.len() as usize];
        proof.copy_into_slice(&mut proof_buf);
        let decoded = decode_compact::<SorobanKeccakHasher>(&proof_buf)
            .map_err(|_| VerifyError::DecodeFailed)?;
        validate_proof_shape(&decoded)
    }

    #[cfg(feature = "test-entrypoints")]
    pub fn bench_ed25519_only(
        env: Env,
        public_key: BytesN<32>,
        scalar: BytesN<32>,
    ) -> Result<(), VerifyError> {
        let sc_arr = scalar.to_array();
        verify_scalar_ed25519(&env, &public_key, &sc_arr)
    }

    #[cfg(feature = "test-entrypoints")]
    pub fn bench_component_and_oods(
        env: Env,
        proof: Bytes,
        public_key: BytesN<32>,
        scalar: BytesN<32>,
        context: BytesN<32>,
    ) -> Result<(), VerifyError> {
        use stwo::core::air::Components;
        use stwo::core::channel::Channel;
        use stwo::core::circle::CirclePoint;
        use stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE;

        let mut proof_buf = vec![0u8; proof.len() as usize];
        proof.copy_into_slice(&mut proof_buf);
        let pk_arr = public_key.to_array();
        let sc_arr = scalar.to_array();
        let ctx_arr = context.to_array();

        let _guard = EnvGuard::enter(env);
        let decoded = decode_compact::<SorobanKeccakHasher>(&proof_buf)
            .map_err(|_| VerifyError::DecodeFailed)?;
        validate_proof_shape(&decoded)?;

        let channel = &mut SorobanKeccakChannel::default();
        init_channel(channel, &pk_arr, &sc_arr, &ctx_arr, &EXPECTED_CONFIG);
        let commitment_scheme =
            &mut CommitmentSchemeVerifier::<SorobanKeccakMerkleChannel>::new(EXPECTED_CONFIG);

        let component = Sha512SeedComponent::new(&sc_arr);
        let sizes = component.trace_log_degree_bounds();
        commitment_scheme.commit(Keccak256Hash(PREPROCESSED_ROOT), &sizes[0], channel);
        commitment_scheme.commit(decoded.commitments[1], &sizes[1], channel);

        let components = Components { components: vec![&component], n_preprocessed_columns: 16 };
        let random_coeff = channel.draw_secure_felt();
        commitment_scheme.commit(
            *decoded.commitments.last().unwrap(),
            &[LOG_N_ROWS; 2 * SECURE_EXTENSION_DEGREE],
            channel,
        );
        let oods_point = CirclePoint::get_random_point(channel);
        let _sample_points = components.mask_points(oods_point, LOG_N_ROWS, false);
        let _eval = components.eval_composition_polynomial_at_point(
            oods_point,
            &decoded.sampled_values,
            random_coeff,
            LOG_N_ROWS,
        );
        Ok(())
    }
}
