#![no_std]

//! Dormouse Scalar-Hiding S-two Circle STARK Recovery Registry on Soroban (Protocol 30).
//!
//! Runs side-by-side with Registry v2 and Stage 3 v0001 without Groth16 pairings and WITHOUT
//! revealing the Ed25519 private scalar:
//! 1. Rejects empty proof (`#6`).
//! 2. Validates the caller's 196-byte claimed `journal` against authoritative on-chain state
//!    (`#7`–`#13` and `#3`), reusing `pq-recovery-core` identically to Registry v2.
//! 3. CAP-87 `env.crypto().ml_dsa_44_verify` verifies applicant possession of `ml_dsa_pubkey`
//!    over the canonical 196-byte journal under FIPS 204 context `b"stellar-pq-recovery-v1"`.
//! 4. Cross-contract call `verifier.try_verify_full(proof, ed25519_pubkey, SHA-256(journal))`
//!    verifies the scalar-hiding S-two Circle STARK proof that
//!    `encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey`. Any error or trap returns `#2`.
//! 5. Persists `ed25519_pubkey -> ml_dsa_pubkey`, increments `nonce`, extends TTL, and emits
//!    `RecoveryBound`, identical to Registry v2 and `stark/recovery`.
//!
//! Hiding note: The prover blinds all free trace cells and `rho` columns with OS CSPRNG
//! randomness, tested empirically (B.1–B.5), with no formal ZK proof or independent review.
//! Intended strictly for disposable Testnet accounts.
//! No admin, no setters, no upgradeability.

use pq_recovery_core::{
    decode_stellar_g_address, encode_journal_bytes, encode_stellar_g_address, JOURNAL_LEN,
    JOURNAL_VERSION, ML_DSA_44_CONTEXT,
};
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype, Address,
    Bytes, BytesN, Env,
};

const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;
const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
const PERSISTENT_TTL_EXTEND_TO: u32 = 500_000;

/// Typed client interface matching `StarkHiddenVerifierContract::verify_full`.
#[contractclient(name = "StarkHiddenVerifierClient")]
pub trait StarkHiddenVerifier {
    fn verify_full(env: Env, proof: Bytes, public_key: BytesN<32>, context: BytesN<32>);
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    /// Contract was not properly initialized.
    NotInitialized = 1,
    /// Provided scalar-hiding STARK proof failed verification (wrong seed, tampered proof,
    /// wrong public key, non-canonical key, forged witness, or journal context mismatch).
    InvalidZkProof = 2,
    /// Provided Stellar G-address bytes are malformed or do not match `ed25519_pubkey`.
    InvalidStellarAddress = 3,
    /// Account has no ML-DSA-44 recovery binding registered yet.
    NotBound = 4,
    /// Nonce overflow (unreachable in practice).
    NonceOverflow = 5,
    /// Empty STARK proof.
    EmptyProof = 6,
    /// Claimed journal is not the required 196-byte canonical format.
    MalformedJournal = 7,
    /// Claimed journal version does not match `JOURNAL_VERSION` (1).
    UnsupportedJournalVersion = 8,
    /// Claimed journal `ed25519_pubkey` does not match the target account argument.
    AccountMismatch = 9,
    /// Claimed journal `ml_dsa_pubkey_hash` does not match `SHA-256(ml_dsa_pubkey)`.
    MlDsaKeyMismatch = 10,
    /// Claimed journal `network_id` does not match this registry's Stellar network.
    NetworkMismatch = 11,
    /// Claimed journal `registry_id` does not match this contract's address hash.
    RegistryMismatch = 12,
    /// Claimed journal `nonce` does not match the account's current on-chain nonce.
    NonceMismatch = 13,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Binding(BytesN<32>),
    Nonce(BytesN<32>),
    TotalBindings,
}

/// Immutable deployment configuration of `StarkHiddenRecoveryContract`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StarkRecoveryConfig {
    /// Deployed `StarkHiddenVerifierContract` address.
    pub verifier: Address,
    /// Stellar network ID (`SHA-256(network_passphrase)`).
    pub network_id: BytesN<32>,
    /// Canonical registry domain ID (`SHA-256(this_contract_C_address)`).
    pub registry_id: BytesN<32>,
}

/// Stored post-quantum recovery binding for a classic Stellar account (identical to Registry v2).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    pub ed25519_pubkey: BytesN<32>,
    pub stellar_g_address: BytesN<56>,
    pub ml_dsa_pubkey: BytesN<1312>,
    pub ml_dsa_pubkey_hash: BytesN<32>,
    pub nonce: u64,
    pub bound_at_ledger: u32,
}

/// Structured contract event emitted whenever an account binds or rotates its ML-DSA-44 key.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryBound {
    #[topic]
    pub ed25519_pubkey: BytesN<32>,
    pub ml_dsa_pubkey_hash: BytesN<32>,
    pub nonce: u64,
    pub ledger: u32,
}

#[contract]
pub struct StarkHiddenRecoveryContract;

#[contractimpl]
impl StarkHiddenRecoveryContract {
    /// Initializes with pinned `StarkHiddenVerifierContract` address and Stellar `network_id`.
    /// `registry_id` is derived from this contract's own address. No admin or upgrade hooks exist.
    pub fn __constructor(env: Env, verifier: Address, network_id: BytesN<32>) {
        let registry_id = compute_registry_id(&env);
        let config = StarkRecoveryConfig { verifier, network_id, registry_id };
        env.storage().instance().set(&DataKey::Config, &config);
        env.storage().instance().set(&DataKey::TotalBindings, &0u64);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    pub fn get_config(env: Env) -> Result<StarkRecoveryConfig, RegistryError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(RegistryError::NotInitialized)
    }

    pub fn get_nonce(env: Env, ed25519_pubkey: BytesN<32>) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::Nonce(ed25519_pubkey))
            .unwrap_or(0u64)
    }

    pub fn get_total_bindings(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::TotalBindings)
            .unwrap_or(0u64)
    }

    pub fn get_binding(env: Env, ed25519_pubkey: BytesN<32>) -> Option<RecoveryRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Binding(ed25519_pubkey))
    }

    pub fn get_binding_by_g(
        env: Env,
        stellar_g_address: BytesN<56>,
    ) -> Result<Option<RecoveryRecord>, RegistryError> {
        let g_arr = stellar_g_address.to_array();
        let g_str =
            core::str::from_utf8(&g_arr).map_err(|_| RegistryError::InvalidStellarAddress)?;
        let raw_pk =
            decode_stellar_g_address(g_str).map_err(|_| RegistryError::InvalidStellarAddress)?;
        let pk = BytesN::from_array(&env, &raw_pk);
        Ok(Self::get_binding(env, pk))
    }

    pub fn compute_challenge(
        env: Env,
        ed25519_pubkey: BytesN<32>,
        ml_dsa_pubkey: BytesN<1312>,
    ) -> Result<Bytes, RegistryError> {
        let config = Self::get_config(env.clone())?;
        let nonce = Self::get_nonce(env.clone(), ed25519_pubkey.clone());
        let (journal_bytes, _, _) =
            build_canonical_journal(&env, &config, &ed25519_pubkey, &ml_dsa_pubkey, nonce);
        Ok(journal_bytes)
    }

    /// Scalar-hiding recovery registration (NO `scalar` argument!).
    pub fn register_recovery(
        env: Env,
        ed25519_pubkey: BytesN<32>,
        ml_dsa_pubkey: BytesN<1312>,
        ml_dsa_signature: BytesN<2420>,
        journal: Bytes,
        proof: Bytes,
    ) -> Result<RecoveryRecord, RegistryError> {
        if proof.is_empty() {
            return Err(RegistryError::EmptyProof);
        }

        let config = Self::get_config(env.clone())?;
        let nonce = Self::get_nonce(env.clone(), ed25519_pubkey.clone());
        let next_nonce = nonce.checked_add(1).ok_or(RegistryError::NonceOverflow)?;

        let (canonical_journal, stellar_g_address, ml_dsa_pubkey_hash) =
            build_canonical_journal(&env, &config, &ed25519_pubkey, &ml_dsa_pubkey, nonce);

        validate_claimed_journal(
            &journal,
            &ed25519_pubkey.to_array(),
            &stellar_g_address.to_array(),
            &ml_dsa_pubkey_hash.to_array(),
            &config.network_id.to_array(),
            &config.registry_id.to_array(),
            nonce,
        )?;

        let context = Bytes::from_slice(&env, ML_DSA_44_CONTEXT);
        env.crypto().ml_dsa_44_verify(
            &ml_dsa_pubkey,
            &canonical_journal,
            &ml_dsa_signature,
            &context,
        );

        let journal_digest: BytesN<32> = env.crypto().sha256(&canonical_journal).into();
        let verifier = StarkHiddenVerifierClient::new(&env, &config.verifier);
        match verifier.try_verify_full(&proof, &ed25519_pubkey, &journal_digest) {
            Ok(Ok(())) => {}
            _ => return Err(RegistryError::InvalidZkProof),
        }

        let bound_at_ledger = env.ledger().sequence();
        let record = RecoveryRecord {
            ed25519_pubkey: ed25519_pubkey.clone(),
            stellar_g_address,
            ml_dsa_pubkey,
            ml_dsa_pubkey_hash: ml_dsa_pubkey_hash.clone(),
            nonce,
            bound_at_ledger,
        };

        let binding_key = DataKey::Binding(ed25519_pubkey.clone());
        let nonce_key = DataKey::Nonce(ed25519_pubkey.clone());

        env.storage().persistent().set(&binding_key, &record);
        env.storage().persistent().extend_ttl(
            &binding_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );

        env.storage().persistent().set(&nonce_key, &next_nonce);
        env.storage().persistent().extend_ttl(
            &nonce_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );

        let total = Self::get_total_bindings(env.clone()) + 1;
        env.storage().instance().set(&DataKey::TotalBindings, &total);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        RecoveryBound {
            ed25519_pubkey,
            ml_dsa_pubkey_hash,
            nonce,
            ledger: bound_at_ledger,
        }
        .publish(&env);

        Ok(record)
    }

    pub fn verify_bound_signature(
        env: Env,
        ed25519_pubkey: BytesN<32>,
        message: Bytes,
        signature: BytesN<2420>,
        context: Bytes,
    ) -> Result<bool, RegistryError> {
        let record =
            Self::get_binding(env.clone(), ed25519_pubkey).ok_or(RegistryError::NotBound)?;
        env.crypto()
            .ml_dsa_44_verify(&record.ml_dsa_pubkey, &message, &signature, &context);
        Ok(true)
    }
}

fn compute_registry_id(env: &Env) -> BytesN<32> {
    let addr_bytes = env.current_contract_address().to_string().to_bytes();
    env.crypto().sha256(&addr_bytes).into()
}

fn validate_claimed_journal(
    claimed: &Bytes,
    expected_pubkey: &[u8; 32],
    expected_g_address: &[u8; 56],
    expected_ml_dsa_hash: &[u8; 32],
    expected_network_id: &[u8; 32],
    expected_registry_id: &[u8; 32],
    expected_nonce: u64,
) -> Result<(), RegistryError> {
    if claimed.len() as usize != JOURNAL_LEN {
        return Err(RegistryError::MalformedJournal);
    }
    let mut buf = [0u8; JOURNAL_LEN];
    claimed.copy_into_slice(&mut buf);

    if buf[0..4] != JOURNAL_VERSION.to_be_bytes() {
        return Err(RegistryError::UnsupportedJournalVersion);
    }
    if &buf[4..36] != expected_pubkey {
        return Err(RegistryError::AccountMismatch);
    }
    if &buf[36..92] != expected_g_address {
        return Err(RegistryError::InvalidStellarAddress);
    }
    if &buf[92..124] != expected_ml_dsa_hash {
        return Err(RegistryError::MlDsaKeyMismatch);
    }
    if &buf[124..156] != expected_network_id {
        return Err(RegistryError::NetworkMismatch);
    }
    if &buf[156..188] != expected_registry_id {
        return Err(RegistryError::RegistryMismatch);
    }
    if buf[188..196] != expected_nonce.to_be_bytes() {
        return Err(RegistryError::NonceMismatch);
    }
    Ok(())
}

fn build_canonical_journal(
    env: &Env,
    config: &StarkRecoveryConfig,
    ed25519_pubkey: &BytesN<32>,
    ml_dsa_pubkey: &BytesN<1312>,
    nonce: u64,
) -> (Bytes, BytesN<56>, BytesN<32>) {
    let pk_arr = ed25519_pubkey.to_array();
    let g_arr = encode_stellar_g_address(&pk_arr);
    let ml_dsa_pk_bytes = Bytes::from_slice(env, &ml_dsa_pubkey.to_array());
    let ml_dsa_pk_hash: BytesN<32> = env.crypto().sha256(&ml_dsa_pk_bytes).into();

    let journal_arr: [u8; JOURNAL_LEN] = encode_journal_bytes(
        JOURNAL_VERSION,
        &pk_arr,
        &g_arr,
        &ml_dsa_pk_hash.to_array(),
        &config.network_id.to_array(),
        &config.registry_id.to_array(),
        nonce,
    );

    (
        Bytes::from_slice(env, &journal_arr),
        BytesN::from_array(env, &g_arr),
        ml_dsa_pk_hash,
    )
}

#[cfg(test)]
mod test;
