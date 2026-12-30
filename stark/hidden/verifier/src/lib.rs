//! Dormouse Scalar-Hiding S-two Circle STARK Verifier Contract (`stark-hidden-verifier`, v0002).
//!
//! Verifies `encode(clamp(SHA-512(seed)[0..32]) * B) == public_key` bound to a 32-byte
//! `context` without taking or revealing `seed` or `scalar`.
//!
//! All STARK parameters, column counts, mask shapes, and the circuit constants digest are
//! compile-time constants. Public columns are evaluated at the OODS point through the fixed
//! `stark-hidden-table` contract address stored at construction time.
//! No admin, no setters, no upgradeability.

#![no_std]
extern crate alloc;

pub mod compact;
pub mod soroban_keccak;
pub mod verifier_air;

use alloc::vec;
use soroban_sdk::{Address, Bytes, BytesN, Env, contract, contracterror, contractimpl, contracttype};
use stark_hidden_air::constraints::PublicKeyUnpacked;
use stwo::core::air::Component;
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::verifier::verify as stwo_verify;

use crate::compact::{EMPTY_PP_ROOT, decode_fixed_v2};
use crate::soroban_keccak::{
    EnvGuard, SorobanKeccakChannel, SorobanKeccakHasher, SorobanKeccakMerkleChannel,
};
use crate::verifier_air::{
    HiddenVerifierComponent, init_channel_v2, pinned_pcs_config_v2, pinned_trace_mask_lens,
};

const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifyError {
    DecodeFailed = 1,
    VerificationFailed = 2,
    InvalidPublicKey = 3,
    NotInitialized = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
enum DataKey {
    Table,
}

#[contract]
pub struct StarkHiddenVerifierContract;

#[contractimpl]
impl StarkHiddenVerifierContract {
    /// Stores the fixed immutable `stark-hidden-table` contract address. No admin or upgrade path.
    pub fn __constructor(env: Env, table: Address) {
        env.storage().instance().set(&DataKey::Table, &table);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    /// Verifies a scalar-hiding S-two Circle STARK proof for `(public_key, context)`.
    pub fn verify_full(
        env: Env,
        proof: Bytes,
        public_key: BytesN<32>,
        context: BytesN<32>,
    ) -> Result<(), VerifyError> {
        let table_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Table)
            .ok_or(VerifyError::NotInitialized)?;

        let pk_arr = public_key.to_array();
        let pk_unpacked =
            PublicKeyUnpacked::from_pubkey(&pk_arr).ok_or(VerifyError::InvalidPublicKey)?;
        let ctx_arr = context.to_array();

        let cfg = pinned_pcs_config_v2();
        let mask_lens = pinned_trace_mask_lens();

        let mut proof_buf = vec![0u8; proof.len() as usize];
        proof.copy_into_slice(&mut proof_buf);

        let _guard = EnvGuard::enter(&env);
        let decoded = decode_fixed_v2::<SorobanKeccakHasher>(&proof_buf, cfg, &mask_lens)
            .map_err(|_| VerifyError::DecodeFailed)?;

        let channel = &mut SorobanKeccakChannel::default();
        init_channel_v2(channel, &pk_arr, &ctx_arr, &cfg);

        let cs = &mut CommitmentSchemeVerifier::<SorobanKeccakMerkleChannel>::new(cfg);
        let component = HiddenVerifierComponent {
            env: &env,
            table_addr: &table_addr,
            pk: pk_unpacked,
        };
        let sizes = component.trace_log_degree_bounds();

        cs.commit(Keccak256Hash(EMPTY_PP_ROOT), &sizes[0], channel);
        cs.commit(decoded.commitments[1], &sizes[1], channel);

        stwo_verify(&[&component], channel, cs, decoded)
            .map_err(|_| VerifyError::VerificationFailed)
    }
}
