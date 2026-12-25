extern crate std;

use crate::{ExampleVoteContract, ExampleVoteContractClient, PinRecord, VoteError};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use pq_recovery_core::encode_stellar_g_address;
use soroban_sdk::testutils::{AuthorizedFunction, AuthorizedInvocation, Ledger};
use soroban_sdk::{
    contract, contractimpl, contracttype, Address, Bytes, BytesN, Env, IntoVal, InvokeError,
    Symbol, Vec,
};
use std::string::ToString;

const VOTE_CONTEXT: &[u8] = b"dormouse-vote-example-v1";
const CUTOFF: u32 = 1_000;
const MEMBER: [u8; 32] = [0x11u8; 32];
const OTHER_MEMBER: [u8; 32] = [0x22u8; 32];

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
enum MockDataKey {
    Pin(BytesN<32>),
}

/// Test-only mock Recovery Pin contract exposing `get_pin` plus a helper that sets
/// any record, without importing `recovery-pin`.
#[contract]
pub struct MockPinContract;

#[contractimpl]
impl MockPinContract {
    pub fn set_pin(env: Env, ed25519_pubkey: BytesN<32>, record: PinRecord) {
        env.storage()
            .persistent()
            .set(&MockDataKey::Pin(ed25519_pubkey), &record);
    }

    pub fn get_pin(env: Env, ed25519_pubkey: BytesN<32>) -> Option<PinRecord> {
        env.storage()
            .persistent()
            .get(&MockDataKey::Pin(ed25519_pubkey))
    }
}

struct TestKeypair {
    pk_bytes: [u8; 1312],
    sk: ml_dsa_44::PrivateKey,
}

fn gen_ml_dsa(seed: [u8; 32]) -> TestKeypair {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
    TestKeypair {
        pk_bytes: pk.into_bytes(),
        sk,
    }
}

fn sign_raw(env: &Env, kp: &TestKeypair, message: &[u8], context: &[u8]) -> BytesN<2420> {
    let sig = kp
        .sk
        .try_sign_with_seed(&[0x07u8; 32], message, context)
        .expect("ml-dsa-44 sign");
    BytesN::from_array(env, &sig)
}

/// The 133-byte layout from the design, built without any contract code.
fn build_message(
    network_id: &[u8; 32],
    contract_id: &[u8; 32],
    member: &[u8; 32],
    proposal: u32,
    approve: bool,
    nonce: u64,
) -> std::vec::Vec<u8> {
    let mut out = std::vec::Vec::new();
    out.extend_from_slice(b"dormouse-vote-example-v1");
    out.extend_from_slice(network_id);
    out.extend_from_slice(contract_id);
    out.extend_from_slice(member);
    out.extend_from_slice(&proposal.to_be_bytes());
    out.push(if approve { 1 } else { 0 });
    out.extend_from_slice(&nonce.to_be_bytes());
    out
}

struct Setup<'a> {
    env: Env,
    vote_id: Address,
    pin_id: Address,
    mock_pin: MockPinContractClient<'a>,
    vote: ExampleVoteContractClient<'a>,
    member: BytesN<32>,
    kp: TestKeypair,
}

impl Setup<'_> {
    fn pk(&self) -> BytesN<1312> {
        BytesN::from_array(&self.env, &self.kp.pk_bytes)
    }

    /// Records a pin for `member` and `kp` at `pinned_at_ledger`.
    fn pin_at(&self, pinned_at_ledger: u32) {
        let pk_bytes = Bytes::from_slice(&self.env, &self.kp.pk_bytes);
        self.mock_pin.set_pin(
            &self.member,
            &PinRecord {
                ml_dsa_pubkey_hash: self.env.crypto().sha256(&pk_bytes).into(),
                bound_at_ledger: pinned_at_ledger - 1,
                pinned_at_ledger,
            },
        );
    }

    /// Signs the contract's own `vote_message` under the vote context.
    fn sign(&self, proposal: u32, approve: bool, nonce: u64) -> BytesN<2420> {
        let message: std::vec::Vec<u8> = self
            .vote
            .vote_message(&self.member, &proposal, &approve, &nonce)
            .iter()
            .collect();
        sign_raw(&self.env, &self.kp, &message, VOTE_CONTEXT)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.env
            .crypto()
            .sha256(&Bytes::from_slice(&self.env, data))
            .to_array()
    }
}

fn setup<'a>() -> Setup<'a> {
    let env = Env::default();
    env.ledger().set_sequence_number(CUTOFF - 500);
    let pin_id = env.register(MockPinContract, ());
    let member = BytesN::from_array(&env, &MEMBER);
    let other = BytesN::from_array(&env, &OTHER_MEMBER);
    let members = Vec::from_array(&env, [other, member.clone()]);
    let vote_id = env.register(ExampleVoteContract, (pin_id.clone(), CUTOFF, members));
    Setup {
        mock_pin: MockPinContractClient::new(&env, &pin_id),
        vote: ExampleVoteContractClient::new(&env, &vote_id),
        env,
        vote_id,
        pin_id,
        member,
        kp: gen_ml_dsa([0xA1u8; 32]),
    }
}

#[test]
fn test_old_key_votes_at_cutoff_ledger() {
    let s = setup();
    s.env.mock_all_auths();
    s.env.ledger().set_sequence_number(CUTOFF);

    s.vote.vote_with_old_key(&s.member, &1, &true);

    // Exactly one authorization was required: the member's own `G...` address, for this call.
    let g_bytes = encode_stellar_g_address(&MEMBER);
    let g_address = Address::from_str(&s.env, core::str::from_utf8(&g_bytes).unwrap());
    assert!(g_address.to_string().to_string().starts_with('G'));
    assert_eq!(
        s.env.auths(),
        std::vec![(
            g_address,
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    s.vote_id.clone(),
                    Symbol::new(&s.env, "vote_with_old_key"),
                    (s.member.clone(), 1u32, true).into_val(&s.env),
                )),
                sub_invocations: std::vec![],
            }
        )]
    );

    assert_eq!(s.vote.get_vote(&s.member, &1), Some(true));
    assert_eq!(s.vote.get_nonce(&s.member), 0);
    assert_eq!(s.vote.get_cutoff_ledger(), CUTOFF);
    assert_eq!(s.vote.get_pin_contract(), s.pin_id);
}

#[test]
fn test_old_key_disabled_one_ledger_after_cutoff() {
    let s = setup();
    s.env.mock_all_auths();
    s.env.ledger().set_sequence_number(CUTOFF + 1);

    assert_eq!(
        s.vote.try_vote_with_old_key(&s.member, &1, &true),
        Err(Ok(VoteError::OldKeyDisabled))
    );
    assert_eq!(s.vote.get_vote(&s.member, &1), None);
}

#[test]
fn test_old_key_without_member_authorization_fails() {
    let s = setup();

    // No authorization is mocked in this test, so the host refuses the call.
    assert_eq!(
        s.vote.try_vote_with_old_key(&s.member, &1, &true),
        Err(Err(InvokeError::Abort))
    );
    assert_eq!(s.vote.get_vote(&s.member, &1), None);

    // Control: the same call passes once authorization is mocked.
    s.env.mock_all_auths();
    s.vote.vote_with_old_key(&s.member, &1, &true);
    assert_eq!(s.vote.get_vote(&s.member, &1), Some(true));
}

#[test]
fn test_new_key_votes_after_cutoff_and_increments_nonce() {
    let s = setup();
    s.pin_at(CUTOFF - 100);
    s.env.ledger().set_sequence_number(CUTOFF + 5_000);
    assert_eq!(s.vote.get_nonce(&s.member), 0);

    // No authorization is mocked: the ML-DSA-44 signature is enough.
    s.vote
        .vote_with_new_key(&s.member, &2, &false, &0, &s.pk(), &s.sign(2, false, 0));

    assert_eq!(s.vote.get_vote(&s.member, &2), Some(false));
    assert_eq!(s.vote.get_nonce(&s.member), 1);

    // The next vote uses nonce 1.
    s.vote
        .vote_with_new_key(&s.member, &3, &true, &1, &s.pk(), &s.sign(3, true, 1));
    assert_eq!(s.vote.get_vote(&s.member, &3), Some(true));
    assert_eq!(s.vote.get_nonce(&s.member), 2);
}

#[test]
fn test_pin_at_cutoff_accepted_and_one_ledger_later_too_late() {
    let s = setup();
    s.env.ledger().set_sequence_number(CUTOFF + 10);
    let sig = s.sign(1, true, 0);

    s.pin_at(CUTOFF + 1);
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig),
        Err(Ok(VoteError::PinnedTooLate))
    );
    assert_eq!(s.vote.get_vote(&s.member, &1), None);
    assert_eq!(s.vote.get_nonce(&s.member), 0);

    s.pin_at(CUTOFF);
    s.vote
        .vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig);
    assert_eq!(s.vote.get_vote(&s.member, &1), Some(true));
}

#[test]
fn test_new_key_without_pin_returns_not_pinned() {
    let s = setup();
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &s.sign(1, true, 0)),
        Err(Ok(VoteError::NotPinned))
    );
}

#[test]
fn test_other_ml_dsa_key_returns_key_mismatch() {
    let s = setup();
    s.pin_at(CUTOFF - 100);

    // A valid signature from a key that is not the pinned one.
    let attacker = gen_ml_dsa([0xE1u8; 32]);
    let message: std::vec::Vec<u8> = s
        .vote
        .vote_message(&s.member, &1, &true, &0)
        .iter()
        .collect();
    let sig = sign_raw(&s.env, &attacker, &message, VOTE_CONTEXT);
    let attacker_pk = BytesN::from_array(&s.env, &attacker.pk_bytes);

    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &1, &true, &0, &attacker_pk, &sig),
        Err(Ok(VoteError::KeyMismatch))
    );
}

#[test]
fn test_replayed_signed_vote_returns_nonce_mismatch() {
    let s = setup();
    s.pin_at(CUTOFF - 100);
    let sig = s.sign(1, true, 0);

    s.vote
        .vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig);
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig),
        Err(Ok(VoteError::NonceMismatch))
    );
    assert_eq!(s.vote.get_nonce(&s.member), 1);
}

#[test]
fn test_second_vote_on_same_proposal_returns_already_voted() {
    let s = setup();
    s.env.mock_all_auths();
    s.pin_at(CUTOFF - 600);

    // Old key, then old key and new key on the same proposal.
    s.vote.vote_with_old_key(&s.member, &1, &true);
    assert_eq!(
        s.vote.try_vote_with_old_key(&s.member, &1, &false),
        Err(Ok(VoteError::AlreadyVoted))
    );
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &1, &false, &0, &s.pk(), &s.sign(1, false, 0)),
        Err(Ok(VoteError::AlreadyVoted))
    );

    // New key, then new key and old key on the same proposal.
    s.vote
        .vote_with_new_key(&s.member, &2, &true, &0, &s.pk(), &s.sign(2, true, 0));
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&s.member, &2, &false, &1, &s.pk(), &s.sign(2, false, 1)),
        Err(Ok(VoteError::AlreadyVoted))
    );
    assert_eq!(
        s.vote.try_vote_with_old_key(&s.member, &2, &false),
        Err(Ok(VoteError::AlreadyVoted))
    );

    // The first votes are unchanged, and the failed ones used no nonce.
    assert_eq!(s.vote.get_vote(&s.member, &1), Some(true));
    assert_eq!(s.vote.get_vote(&s.member, &2), Some(true));
    assert_eq!(s.vote.get_nonce(&s.member), 1);
}

#[test]
fn test_signature_for_another_purpose_is_rejected() {
    let s = setup();
    s.pin_at(CUTOFF - 100);

    let network_id = s.env.ledger().network_id().to_array();
    let contract_id = s.sha256(s.vote_id.to_string().to_string().as_bytes());

    // A second, real instance of the same app with the same members and pin contract.
    let members = Vec::from_array(&s.env, [s.member.clone()]);
    let other_app = s
        .env
        .register(ExampleVoteContract, (s.pin_id.clone(), CUTOFF, members));
    let other_contract_id = s.sha256(other_app.to_string().to_string().as_bytes());
    let mut other_network_id = network_id;
    other_network_id[0] ^= 0x01;

    // The submitted call is always (MEMBER, proposal 1, approve, nonce 0).
    let msg = build_message;
    let right = msg(&network_id, &contract_id, &MEMBER, 1, true, 0);
    let wrong = [
        (
            "contract",
            msg(&network_id, &other_contract_id, &MEMBER, 1, true, 0),
            VOTE_CONTEXT,
        ),
        (
            "network",
            msg(&other_network_id, &contract_id, &MEMBER, 1, true, 0),
            VOTE_CONTEXT,
        ),
        (
            "member",
            msg(&network_id, &contract_id, &OTHER_MEMBER, 1, true, 0),
            VOTE_CONTEXT,
        ),
        (
            "proposal",
            msg(&network_id, &contract_id, &MEMBER, 2, true, 0),
            VOTE_CONTEXT,
        ),
        (
            "choice",
            msg(&network_id, &contract_id, &MEMBER, 1, false, 0),
            VOTE_CONTEXT,
        ),
        (
            "nonce",
            msg(&network_id, &contract_id, &MEMBER, 1, true, 1),
            VOTE_CONTEXT,
        ),
        ("context", right.clone(), b"stellar-pq-action-v1".as_slice()),
    ];

    for (what, message, context) in wrong {
        assert!(message != right || context != VOTE_CONTEXT, "{what}");
        let sig = sign_raw(&s.env, &s.kp, &message, context);
        // The CAP-87 host function traps, so there is no typed contract error.
        assert_eq!(
            s.vote
                .try_vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig),
            Err(Err(InvokeError::Abort)),
            "signature for another {what} must be rejected"
        );
        assert_eq!(s.vote.get_vote(&s.member, &1), None, "{what}");
        assert_eq!(s.vote.get_nonce(&s.member), 0, "{what}");
    }

    // Control: the same key, message builder, and call pass with the right values.
    let sig = sign_raw(&s.env, &s.kp, &right, VOTE_CONTEXT);
    s.vote
        .vote_with_new_key(&s.member, &1, &true, &0, &s.pk(), &sig);
    assert_eq!(s.vote.get_vote(&s.member, &1), Some(true));
}

#[test]
fn test_non_member_is_refused_by_both_functions() {
    let s = setup();
    s.env.mock_all_auths();
    let stranger = BytesN::from_array(&s.env, &[0x33u8; 32]);

    assert!(s.vote.is_member(&s.member));
    assert!(!s.vote.is_member(&stranger));
    assert_eq!(
        s.vote.try_vote_with_old_key(&stranger, &1, &true),
        Err(Ok(VoteError::NotMember))
    );
    assert_eq!(
        s.vote
            .try_vote_with_new_key(&stranger, &1, &true, &0, &s.pk(), &s.sign(1, true, 0)),
        Err(Ok(VoteError::NotMember))
    );
}

#[test]
fn test_vote_message_matches_133_byte_layout() {
    let s = setup();
    let passphrase_hash = s.sha256(b"Test SDF Network ; September 2015");
    s.env.ledger().set_network_id(passphrase_hash);
    let contract_id = s.sha256(s.vote_id.to_string().to_string().as_bytes());

    let proposal = 0x0102_0304u32;
    let nonce = 0x0506_0708_090A_0B0Cu64;
    for approve in [true, false] {
        let actual: std::vec::Vec<u8> = s
            .vote
            .vote_message(&s.member, &proposal, &approve, &nonce)
            .iter()
            .collect();
        let expected = build_message(
            &passphrase_hash,
            &contract_id,
            &MEMBER,
            proposal,
            approve,
            nonce,
        );
        assert_eq!(actual.len(), 133);
        assert_eq!(actual, expected);
        assert_eq!(&actual[0..24], VOTE_CONTEXT);
        assert_eq!(&actual[120..124], &[1, 2, 3, 4]);
        assert_eq!(actual[124], u8::from(approve));
        assert_eq!(&actual[125..133], &[5, 6, 7, 8, 9, 10, 11, 12]);
    }
}

fn register_with_member_count(count: u8) -> bool {
    let env = Env::default();
    let pin_id = env.register(MockPinContract, ());
    let mut members = Vec::new(&env);
    for i in 0..count {
        members.push_back(BytesN::from_array(&env, &[i + 1; 32]));
    }
    let vote_id = env.register(ExampleVoteContract, (pin_id, CUTOFF, members));
    let last = BytesN::from_array(&env, &[count; 32]);
    ExampleVoteContractClient::new(&env, &vote_id).is_member(&last)
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")]
fn test_constructor_refuses_empty_member_list() {
    register_with_member_count(0);
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")]
fn test_constructor_refuses_21_members() {
    register_with_member_count(21);
}

#[test]
fn test_constructor_accepts_1_and_20_members() {
    assert!(register_with_member_count(1));
    assert!(register_with_member_count(20));
}
