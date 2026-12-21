#![no_std]

//! Recovery Pin overlay for Dormouse on Soroban (Protocol 30).
//!
//! Companion contract sitting next to `RecoveryRegistryContract` (Registry v2).
//! Ports one rule from Ethereum's EIP-8425: once an account has completed its
//! first seed-based recovery (`nonce == 0`), the seed path is closed for apps
//! verifying through this overlay.
//!
//! Design properties:
//! - Permissionless, one-way `pin(ed25519_pubkey)`: only accepts Registry v2's
//!   initial binding (`record.nonce == 0`) and records its `ml_dsa_pubkey_hash`
//!   and `bound_at_ledger` permanently (no unpin, no admin, no upgrade, no
//!   key rotation).
//! - Read-only `status(ed25519_pubkey)` classifies an account as `Unpinned`,
//!   `Pinned`, `Rebound` (if Registry v2 was later overwritten via seed
//!   recovery), or `Missing` (if the Registry v2 record disappeared/expired).
//! - `verify_pinned_signature` verifies a CAP-87 ML-DSA-44 signature ONLY when
//!   status is `Pinned` and `SHA-256(record.ml_dsa_pubkey) == pin.ml_dsa_pubkey_hash`.

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    panic_with_error, Address, Bytes, BytesN, Env,
};

const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;
const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
const PERSISTENT_TTL_EXTEND_TO: u32 = 500_000;

/// Stored post-quantum recovery binding for a classic Stellar account.
/// Copied verbatim (field names, order, and types) from
/// `contracts/recovery-registry/src/lib.rs` (lines 105-120) so XDR decoding
/// matches Registry v2's `get_binding` response identically.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    /// Raw 32-byte Ed25519 public key of the classic dormant Stellar account.
    pub ed25519_pubkey: BytesN<32>,
    /// Canonical 56-byte ASCII Stellar `G...` address derived from `ed25519_pubkey`.
    pub stellar_g_address: BytesN<56>,
    /// Bound FIPS 204 ML-DSA-44 public key (1312 bytes).
    pub ml_dsa_pubkey: BytesN<1312>,
    /// `SHA-256(ml_dsa_pubkey)` committed inside the RISC Zero journal.
    pub ml_dsa_pubkey_hash: BytesN<32>,
    /// Nonce consumed by this recovery proof.
    pub nonce: u64,
    /// Ledger sequence when this binding was recorded.
    pub bound_at_ledger: u32,
}

/// Typed client interface matching Registry v2's `get_binding` read entrypoint.
#[contractclient(name = "RecoveryRegistryClient")]
pub trait RecoveryRegistry {
    fn get_binding(env: Env, ed25519_pubkey: BytesN<32>) -> Option<RecoveryRecord>;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PinError {
    /// Contract was not initialized with a Registry v2 address.
    NotInitialized = 1,
    /// Account has no binding in Registry v2 (or its registry record expired/missing).
    NotBound = 2,
    /// Account is already pinned; pins are one-way and immutable.
    AlreadyPinned = 3,
    /// Registry v2 binding has `nonce != 0` (already overwritten via seed recovery),
    /// so it is not the first recovery binding.
    NotFirstBinding = 4,
    /// Account has not been pinned yet.
    NotPinned = 5,
    /// Registry v2 binding no longer matches the pinned first binding
    /// (account was re-bound via seed recovery or its key hash changed).
    Rebound = 6,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Registry,
    Pin(BytesN<32>),
}

/// Immutable first-recovery pin stored for an Ed25519 account.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinRecord {
    /// `SHA-256(ml_dsa_pubkey)` from Registry v2's nonce-0 binding.
    pub ml_dsa_pubkey_hash: BytesN<32>,
    /// Ledger sequence when the nonce-0 binding was recorded in Registry v2.
    pub bound_at_ledger: u32,
    /// Ledger sequence when this pin was recorded.
    pub pinned_at_ledger: u32,
}

/// Read-only pin classification comparing stored pin state against Registry v2.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PinStatus {
    /// No pin stored for this account (a Registry v2 binding may or may not exist).
    Unpinned,
    /// Pin stored and Registry v2 still holds the identical nonce-0 binding.
    Pinned,
    /// Pin stored, but Registry v2's current record differs (re-bound via seed).
    Rebound,
    /// Pin stored, but Registry v2 currently has no record for this account (e.g. TTL expired).
    Missing,
}

/// Structured contract event emitted once when an account's first binding is pinned.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryPinned {
    #[topic]
    pub ed25519_pubkey: BytesN<32>,
    pub ml_dsa_pubkey_hash: BytesN<32>,
    pub bound_at_ledger: u32,
    pub pinned_at_ledger: u32,
}

#[contract]
pub struct RecoveryPinContract;

#[contractimpl]
impl RecoveryPinContract {
    /// Initializes the overlay with the immutable Registry v2 contract address.
    pub fn __constructor(env: Env, registry: Address) {
        env.storage().instance().set(&DataKey::Registry, &registry);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    /// Returns the immutable Registry v2 contract address configured at deployment.
    pub fn get_registry(env: Env) -> Address {
        load_registry(&env).unwrap_or_else(|e| panic_with_error!(&env, e))
    }

    /// Returns the stored `PinRecord` for `ed25519_pubkey`, if any.
    pub fn get_pin(env: Env, ed25519_pubkey: BytesN<32>) -> Option<PinRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Pin(ed25519_pubkey))
    }

    /// Permissionlessly pins the account's first (`nonce == 0`) Registry v2 binding.
    ///
    /// Fails with:
    /// - `AlreadyPinned` if a pin already exists for `ed25519_pubkey`
    /// - `NotBound` if Registry v2 has no binding for `ed25519_pubkey`
    /// - `NotFirstBinding` if Registry v2's binding has `nonce != 0`
    pub fn pin(env: Env, ed25519_pubkey: BytesN<32>) -> Result<PinRecord, PinError> {
        let registry_addr = load_registry(&env)?;
        let pin_key = DataKey::Pin(ed25519_pubkey.clone());

        if env.storage().persistent().has(&pin_key) {
            return Err(PinError::AlreadyPinned);
        }

        let registry = RecoveryRegistryClient::new(&env, &registry_addr);
        let record = registry
            .get_binding(&ed25519_pubkey)
            .ok_or(PinError::NotBound)?;

        if record.nonce != 0 {
            return Err(PinError::NotFirstBinding);
        }

        let pinned_at_ledger = env.ledger().sequence();
        let pin_record = PinRecord {
            ml_dsa_pubkey_hash: record.ml_dsa_pubkey_hash.clone(),
            bound_at_ledger: record.bound_at_ledger,
            pinned_at_ledger,
        };

        env.storage().persistent().set(&pin_key, &pin_record);
        env.storage().persistent().extend_ttl(
            &pin_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        RecoveryPinned {
            ed25519_pubkey,
            ml_dsa_pubkey_hash: pin_record.ml_dsa_pubkey_hash.clone(),
            bound_at_ledger: pin_record.bound_at_ledger,
            pinned_at_ledger,
        }
        .publish(&env);

        Ok(pin_record)
    }

    /// Read-only pin status for `ed25519_pubkey`, cross-checked against Registry v2.
    pub fn status(env: Env, ed25519_pubkey: BytesN<32>) -> PinStatus {
        let Some(pin) = Self::get_pin(env.clone(), ed25519_pubkey.clone()) else {
            return PinStatus::Unpinned;
        };

        let registry_addr = load_registry(&env).unwrap_or_else(|e| panic_with_error!(&env, e));
        let registry = RecoveryRegistryClient::new(&env, &registry_addr);
        let Some(record) = registry.get_binding(&ed25519_pubkey) else {
            return PinStatus::Missing;
        };

        if matches_pin(&record, &pin) {
            PinStatus::Pinned
        } else {
            PinStatus::Rebound
        }
    }

    /// Verifies a CAP-87 ML-DSA-44 signature against the pinned first-recovery key.
    ///
    /// Requires status to be `Pinned` and `SHA-256(record.ml_dsa_pubkey) == pin.ml_dsa_pubkey_hash`.
    /// Returns `Ok(true)` on a valid signature and traps inside the Soroban host on
    /// an invalid signature (matching Registry v2's `verify_bound_signature`).
    pub fn verify_pinned_signature(
        env: Env,
        ed25519_pubkey: BytesN<32>,
        message: Bytes,
        signature: BytesN<2420>,
        context: Bytes,
    ) -> Result<bool, PinError> {
        let registry_addr = load_registry(&env)?;
        let pin =
            Self::get_pin(env.clone(), ed25519_pubkey.clone()).ok_or(PinError::NotPinned)?;

        let registry = RecoveryRegistryClient::new(&env, &registry_addr);
        let record = registry
            .get_binding(&ed25519_pubkey)
            .ok_or(PinError::NotBound)?;

        if !matches_pin(&record, &pin) {
            return Err(PinError::Rebound);
        }

        let pk_bytes = Bytes::from_slice(&env, &record.ml_dsa_pubkey.to_array());
        let actual_hash: BytesN<32> = env.crypto().sha256(&pk_bytes).into();
        if actual_hash != pin.ml_dsa_pubkey_hash {
            return Err(PinError::Rebound);
        }

        env.crypto()
            .ml_dsa_44_verify(&record.ml_dsa_pubkey, &message, &signature, &context);
        Ok(true)
    }
}

fn load_registry(env: &Env) -> Result<Address, PinError> {
    env.storage()
        .instance()
        .get(&DataKey::Registry)
        .ok_or(PinError::NotInitialized)
}

fn matches_pin(record: &RecoveryRecord, pin: &PinRecord) -> bool {
    record.nonce == 0
        && record.ml_dsa_pubkey_hash == pin.ml_dsa_pubkey_hash
        && record.bound_at_ledger == pin.bound_at_ledger
}

#[cfg(test)]
mod test;
