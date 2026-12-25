#![no_std]

//! Example app for Dormouse on Soroban (Protocol 30): a member keeps its vote
//! after the app stops accepting Ed25519 keys.
//!
//! The app stores a fixed member list (raw Ed25519 public keys) and one
//! `cutoff_ledger`:
//! - Up to and including the cutoff, a member can vote with its old `G...` key.
//! - After the cutoff, the old key is refused.
//! - At any time, a member can vote with the ML-DSA-44 key from its Dormouse
//!   recovery, if `RecoveryPinContract` recorded that key at or before the cutoff.
//!
//! Why this app reads `get_pin` and compares `pinned_at_ledger` instead of calling
//! `verify_pinned_signature` or `status`:
//! - Once Groth16/BN254 proofs can be forged, a forged first binding can still be
//!   pinned, but only after the cutoff, so the ledger check refuses it.
//! - A forged second binding turns `status` into `Rebound`, and
//!   `verify_pinned_signature` then refuses the real owner too. The pin record
//!   itself never changes, so reading it directly avoids that lockout.
//!
//! This is an unaudited Testnet example. The cutoff must be chosen before quantum
//! attacks are practical, and nobody knows that date.

use pq_recovery_core::encode_stellar_g_address;
use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, panic_with_error, Address,
    Bytes, BytesN, Env, Vec,
};

const INSTANCE_TTL_THRESHOLD: u32 = 100_000;
const INSTANCE_TTL_EXTEND_TO: u32 = 500_000;
const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
const PERSISTENT_TTL_EXTEND_TO: u32 = 500_000;

/// Largest member list the constructor accepts.
const MAX_MEMBERS: u32 = 20;

/// Domain tag of the signed vote message, also used as the FIPS 204 ML-DSA-44
/// context, so a signature made for another purpose never works here.
const VOTE_DOMAIN: &[u8; 24] = b"dormouse-vote-example-v1";

/// Exact byte length of the signed vote message:
/// 24 (domain) + 32 (network_id) + 32 (contract_id) + 32 (member)
/// + 4 (proposal) + 1 (approve) + 8 (nonce).
const VOTE_MESSAGE_LEN: usize = 133;

/// First-recovery pin of an Ed25519 account.
/// Copied verbatim (field names and types) from `contracts/recovery-pin/src/lib.rs`
/// so XDR decoding matches the Recovery Pin contract's `get_pin` response.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinRecord {
    /// `SHA-256(ml_dsa_pubkey)` from Registry v2's nonce-0 binding.
    pub ml_dsa_pubkey_hash: BytesN<32>,
    /// Ledger sequence when the nonce-0 binding was recorded in Registry v2.
    pub bound_at_ledger: u32,
    /// Ledger sequence when the pin was recorded.
    pub pinned_at_ledger: u32,
}

/// Typed client interface matching the Recovery Pin contract's `get_pin` read entrypoint.
#[contractclient(name = "RecoveryPinClient")]
pub trait RecoveryPin {
    fn get_pin(env: Env, ed25519_pubkey: BytesN<32>) -> Option<PinRecord>;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VoteError {
    /// The Ed25519 public key is not in this app's member list.
    NotMember = 1,
    /// The cutoff ledger has passed, so the old Ed25519 key is refused.
    OldKeyDisabled = 2,
    /// The member has no record in the Recovery Pin contract.
    NotPinned = 3,
    /// The member's recovery was pinned after the cutoff ledger.
    PinnedTooLate = 4,
    /// `SHA-256(ml_dsa_pubkey)` does not match the pinned key hash.
    KeyMismatch = 5,
    /// `nonce` is not the member's current nonce (for example, a replayed vote).
    NonceMismatch = 6,
    /// The member already voted on this proposal, with either key.
    AlreadyVoted = 7,
    /// The member list must have 1 to 20 entries.
    InvalidMembers = 8,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    PinContract,
    CutoffLedger,
    Members,
    /// `(member, proposal) -> approve`
    Vote(BytesN<32>, u32),
    /// `member -> next nonce for vote_with_new_key`
    Nonce(BytesN<32>),
}

#[contract]
pub struct ExampleVoteContract;

#[contractimpl]
impl ExampleVoteContract {
    /// Sets the Recovery Pin contract, the cutoff ledger, and the member list for good:
    /// there is no admin, no upgrade, and no function that changes them.
    /// Panics with `InvalidMembers` unless `members` has 1 to 20 entries.
    pub fn __constructor(env: Env, pin: Address, cutoff_ledger: u32, members: Vec<BytesN<32>>) {
        if members.is_empty() || members.len() > MAX_MEMBERS {
            panic_with_error!(&env, VoteError::InvalidMembers);
        }
        let instance = env.storage().instance();
        instance.set(&DataKey::PinContract, &pin);
        instance.set(&DataKey::CutoffLedger, &cutoff_ledger);
        instance.set(&DataKey::Members, &members);
        instance.extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    /// Votes with the member's old Ed25519 key, up to and including the cutoff ledger.
    ///
    /// Fails with `NotMember`, `OldKeyDisabled`, or `AlreadyVoted`, and traps in the host
    /// if the member's `G...` account did not authorize this call.
    pub fn vote_with_old_key(
        env: Env,
        member: BytesN<32>,
        proposal: u32,
        approve: bool,
    ) -> Result<(), VoteError> {
        require_member(&env, &member)?;
        if env.ledger().sequence() > Self::get_cutoff_ledger(env.clone()) {
            return Err(VoteError::OldKeyDisabled);
        }

        // The address is derived from `member` here and never taken from the caller.
        let g_address = encode_stellar_g_address(&member.to_array());
        Address::from_string_bytes(&Bytes::from_slice(&env, &g_address)).require_auth();

        require_not_voted(&env, &member, proposal)?;
        store_vote(&env, &member, proposal, approve);
        Ok(())
    }

    /// Votes with the ML-DSA-44 key from the member's Dormouse recovery, before or after
    /// the cutoff. Anyone can send the transaction; the signature is the authorization.
    ///
    /// Fails with `NotMember`, `NotPinned`, `PinnedTooLate`, `KeyMismatch`, `NonceMismatch`,
    /// or `AlreadyVoted`, and traps in the host with `Error(Crypto, InvalidInput)` if
    /// `signature` is not valid for `vote_message(member, proposal, approve, nonce)`.
    #[allow(clippy::too_many_arguments)]
    pub fn vote_with_new_key(
        env: Env,
        member: BytesN<32>,
        proposal: u32,
        approve: bool,
        nonce: u64,
        ml_dsa_pubkey: BytesN<1312>,
        signature: BytesN<2420>,
    ) -> Result<(), VoteError> {
        require_member(&env, &member)?;

        // Read the pin record itself, not `status` or `verify_pinned_signature` (see above).
        let pin = RecoveryPinClient::new(&env, &Self::get_pin_contract(env.clone()))
            .get_pin(&member)
            .ok_or(VoteError::NotPinned)?;
        if pin.pinned_at_ledger > Self::get_cutoff_ledger(env.clone()) {
            return Err(VoteError::PinnedTooLate);
        }

        let pk_bytes = Bytes::from_slice(&env, &ml_dsa_pubkey.to_array());
        let pk_hash: BytesN<32> = env.crypto().sha256(&pk_bytes).into();
        if pk_hash != pin.ml_dsa_pubkey_hash {
            return Err(VoteError::KeyMismatch);
        }

        if nonce != Self::get_nonce(env.clone(), member.clone()) {
            return Err(VoteError::NonceMismatch);
        }
        require_not_voted(&env, &member, proposal)?;

        let message = Self::vote_message(env.clone(), member.clone(), proposal, approve, nonce);
        let context = Bytes::from_slice(&env, VOTE_DOMAIN);
        env.crypto()
            .ml_dsa_44_verify(&ml_dsa_pubkey, &message, &signature, &context);

        store_vote(&env, &member, proposal, approve);
        let nonce_key = DataKey::Nonce(member);
        env.storage().persistent().set(&nonce_key, &(nonce + 1));
        env.storage().persistent().extend_ttl(
            &nonce_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
        Ok(())
    }

    /// Returns the exact 133 bytes to sign with ML-DSA-44 for `vote_with_new_key`, under the
    /// FIPS 204 context `b"dormouse-vote-example-v1"`. Read-only; integers are big-endian:
    /// `domain (24) | network_id (32) | SHA-256(this C... address) (32) | member (32)
    /// | proposal (4) | approve (1) | nonce (8)`.
    pub fn vote_message(
        env: Env,
        member: BytesN<32>,
        proposal: u32,
        approve: bool,
        nonce: u64,
    ) -> Bytes {
        let mut out = [0u8; VOTE_MESSAGE_LEN];
        out[0..24].copy_from_slice(VOTE_DOMAIN);
        out[24..56].copy_from_slice(&env.ledger().network_id().to_array());
        out[56..88].copy_from_slice(&compute_contract_id(&env).to_array());
        out[88..120].copy_from_slice(&member.to_array());
        out[120..124].copy_from_slice(&proposal.to_be_bytes());
        out[124] = u8::from(approve);
        out[125..133].copy_from_slice(&nonce.to_be_bytes());
        Bytes::from_slice(&env, &out)
    }

    /// Returns the member's stored vote on `proposal`, if any.
    pub fn get_vote(env: Env, member: BytesN<32>, proposal: u32) -> Option<bool> {
        env.storage()
            .persistent()
            .get(&DataKey::Vote(member, proposal))
    }

    /// Returns the next nonce for `vote_with_new_key` (starts at `0`).
    pub fn get_nonce(env: Env, member: BytesN<32>) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::Nonce(member))
            .unwrap_or(0u64)
    }

    /// Returns the immutable Recovery Pin contract address.
    pub fn get_pin_contract(env: Env) -> Address {
        env.storage().instance().get(&DataKey::PinContract).unwrap()
    }

    /// Returns the last ledger at which the old key works and a pin still counts.
    pub fn get_cutoff_ledger(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::CutoffLedger)
            .unwrap()
    }

    /// Returns whether `member` is in the immutable member list.
    pub fn is_member(env: Env, member: BytesN<32>) -> bool {
        let members: Vec<BytesN<32>> = env.storage().instance().get(&DataKey::Members).unwrap();
        members.contains(&member)
    }
}

/// `SHA-256` of this contract's `C...` address as ASCII (same method as
/// `compute_registry_id` in Registry v2).
fn compute_contract_id(env: &Env) -> BytesN<32> {
    let addr_bytes = env.current_contract_address().to_string().to_bytes();
    env.crypto().sha256(&addr_bytes).into()
}

fn require_member(env: &Env, member: &BytesN<32>) -> Result<(), VoteError> {
    if ExampleVoteContract::is_member(env.clone(), member.clone()) {
        Ok(())
    } else {
        Err(VoteError::NotMember)
    }
}

fn require_not_voted(env: &Env, member: &BytesN<32>, proposal: u32) -> Result<(), VoteError> {
    let vote_key = DataKey::Vote(member.clone(), proposal);
    if env.storage().persistent().has(&vote_key) {
        Err(VoteError::AlreadyVoted)
    } else {
        Ok(())
    }
}

fn store_vote(env: &Env, member: &BytesN<32>, proposal: u32, approve: bool) {
    let vote_key = DataKey::Vote(member.clone(), proposal);
    env.storage().persistent().set(&vote_key, &approve);
    env.storage().persistent().extend_ttl(
        &vote_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

#[cfg(test)]
mod test;
