extern crate std;

use crate::{
    PinError, PinRecord, PinStatus, RecoveryPinContract, RecoveryPinContractClient, RecoveryRecord,
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use soroban_sdk::testutils::{Events, Ledger};
use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, BytesN, Env};

const TEST_CONTEXT: &[u8] = b"stellar-pq-recovery-v1";

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
enum MockDataKey {
    Binding(BytesN<32>),
}

/// Test-only mock Registry v2 contract exposing `get_binding` plus helpers to
/// seed, overwrite, or clear records without importing `recovery-registry`.
#[contract]
pub struct MockRegistryContract;

#[contractimpl]
impl MockRegistryContract {
    pub fn set_binding(env: Env, ed25519_pubkey: BytesN<32>, record: RecoveryRecord) {
        env.storage()
            .persistent()
            .set(&MockDataKey::Binding(ed25519_pubkey), &record);
    }

    pub fn clear_binding(env: Env, ed25519_pubkey: BytesN<32>) {
        env.storage()
            .persistent()
            .remove(&MockDataKey::Binding(ed25519_pubkey));
    }

    pub fn get_binding(env: Env, ed25519_pubkey: BytesN<32>) -> Option<RecoveryRecord> {
        env.storage()
            .persistent()
            .get(&MockDataKey::Binding(ed25519_pubkey))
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

fn sign_ml_dsa(
    env: &Env,
    kp: &TestKeypair,
    message: &[u8],
    context: &[u8],
    sig_seed: [u8; 32],
) -> BytesN<2420> {
    let sig = kp
        .sk
        .try_sign_with_seed(&sig_seed, message, context)
        .expect("ml-dsa-44 sign");
    BytesN::from_array(env, &sig)
}

fn make_record(
    env: &Env,
    ed25519_pubkey: &BytesN<32>,
    kp: &TestKeypair,
    nonce: u64,
    bound_at_ledger: u32,
) -> RecoveryRecord {
    let ml_dsa_pubkey = BytesN::from_array(env, &kp.pk_bytes);
    let pk_bytes = Bytes::from_slice(env, &kp.pk_bytes);
    let ml_dsa_pubkey_hash: BytesN<32> = env.crypto().sha256(&pk_bytes).into();
    let stellar_g_address = BytesN::from_array(env, &[b'G'; 56]);
    RecoveryRecord {
        ed25519_pubkey: ed25519_pubkey.clone(),
        stellar_g_address,
        ml_dsa_pubkey,
        ml_dsa_pubkey_hash,
        nonce,
        bound_at_ledger,
    }
}

fn setup<'a>(
    env: &'a Env,
) -> (
    Address,
    Address,
    MockRegistryContractClient<'a>,
    RecoveryPinContractClient<'a>,
) {
    let mock_id = env.register(MockRegistryContract, ());
    let mock_client = MockRegistryContractClient::new(env, &mock_id);
    let pin_id = env.register(RecoveryPinContract, (mock_id.clone(),));
    let pin_client = RecoveryPinContractClient::new(env, &pin_id);
    (mock_id, pin_id, mock_client, pin_client)
}

#[test]
fn test_pin_first_binding_succeeds_and_emits_event() {
    let env = Env::default();
    env.ledger().set_sequence_number(500);
    let (mock_id, pin_id, mock, pin) = setup(&env);

    assert_eq!(pin.get_registry(), mock_id);

    let account = BytesN::from_array(&env, &[0x11u8; 32]);
    let kp = gen_ml_dsa([0xA1u8; 32]);
    let record = make_record(&env, &account, &kp, 0, 420);
    mock.set_binding(&account, &record);

    assert_eq!(pin.status(&account), PinStatus::Unpinned);
    assert_eq!(pin.get_pin(&account), None);

    let pinned = pin.pin(&account);
    // Capture events immediately after `pin()` because Soroban's test Env resets
    // `env.events().all()` on every subsequent contract invocation.
    let pin_events = env.events().all().filter_by_contract(&pin_id);
    assert_eq!(
        pin_events.events().len(),
        1,
        "expected exactly one RecoveryPinned event"
    );

    assert_eq!(
        pinned,
        PinRecord {
            ml_dsa_pubkey_hash: record.ml_dsa_pubkey_hash.clone(),
            bound_at_ledger: 420,
            pinned_at_ledger: 500,
        }
    );
    assert_eq!(pin.get_pin(&account), Some(pinned));
    assert_eq!(pin.status(&account), PinStatus::Pinned);
}

#[test]
fn test_pin_twice_returns_already_pinned() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x22u8; 32]);
    let kp = gen_ml_dsa([0xA2u8; 32]);
    let record = make_record(&env, &account, &kp, 0, 100);
    mock.set_binding(&account, &record);

    pin.pin(&account);
    let res = pin.try_pin(&account);
    assert_eq!(res, Err(Ok(PinError::AlreadyPinned)));
}

#[test]
fn test_pin_without_binding_returns_not_bound() {
    let env = Env::default();
    let (_, _, _, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x33u8; 32]);
    let res = pin.try_pin(&account);
    assert_eq!(res, Err(Ok(PinError::NotBound)));
    assert_eq!(pin.status(&account), PinStatus::Unpinned);
    assert_eq!(pin.get_pin(&account), None);
}

#[test]
fn test_pin_rejects_nonce_nonzero_first_rebind_race() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x44u8; 32]);
    let attacker_kp = gen_ml_dsa([0xB4u8; 32]);
    // Attacker overwrote Registry v2 to nonce 1 before anyone pinned.
    let record = make_record(&env, &account, &attacker_kp, 1, 777);
    mock.set_binding(&account, &record);

    let res = pin.try_pin(&account);
    assert_eq!(res, Err(Ok(PinError::NotFirstBinding)));
    assert_eq!(pin.status(&account), PinStatus::Unpinned);
    assert_eq!(pin.get_pin(&account), None);
}

#[test]
fn test_rebind_after_pin_marks_rebound_and_rejects_new_key_signature() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x55u8; 32]);
    let owner_kp = gen_ml_dsa([0xA5u8; 32]);
    let initial = make_record(&env, &account, &owner_kp, 0, 200);
    mock.set_binding(&account, &initial);

    pin.pin(&account);
    assert_eq!(pin.status(&account), PinStatus::Pinned);

    // Seed leaks or post-Q-Day forgery overwrites Registry v2 with nonce 1 + attacker key.
    let attacker_kp = gen_ml_dsa([0xE5u8; 32]);
    let rebound = make_record(&env, &account, &attacker_kp, 1, 350);
    mock.set_binding(&account, &rebound);

    assert_eq!(pin.status(&account), PinStatus::Rebound);

    // Even a cryptographically valid ML-DSA-44 signature from the new key is refused with Rebound.
    let msg_raw = b"transfer-all-funds";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let attacker_sig = sign_ml_dsa(&env, &attacker_kp, msg_raw, TEST_CONTEXT, [0x09u8; 32]);

    let res = pin.try_verify_pinned_signature(&account, &msg, &attacker_sig, &ctx);
    assert_eq!(res, Err(Ok(PinError::Rebound)));
}

#[test]
fn test_verify_pinned_signature_valid_returns_true() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x66u8; 32]);
    let owner_kp = gen_ml_dsa([0xA6u8; 32]);
    let initial = make_record(&env, &account, &owner_kp, 0, 300);
    mock.set_binding(&account, &initial);

    pin.pin(&account);

    let msg_raw = b"dormouse-post-recovery-authorization";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let sig = sign_ml_dsa(&env, &owner_kp, msg_raw, TEST_CONTEXT, [0x07u8; 32]);

    assert!(pin.verify_pinned_signature(&account, &msg, &sig, &ctx));
}

#[test]
#[should_panic]
fn test_verify_pinned_signature_tampered_traps() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x77u8; 32]);
    let owner_kp = gen_ml_dsa([0xA7u8; 32]);
    let initial = make_record(&env, &account, &owner_kp, 0, 310);
    mock.set_binding(&account, &initial);

    pin.pin(&account);

    let msg_raw = b"dormouse-post-recovery-authorization";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let sig = sign_ml_dsa(&env, &owner_kp, msg_raw, TEST_CONTEXT, [0x08u8; 32]);

    let mut tampered = sig.to_array();
    tampered[0] ^= 0x01;
    let tampered_sig = BytesN::from_array(&env, &tampered);

    // CAP-87 host `ml_dsa_44_verify` traps on invalid signature, matching Registry v2.
    pin.verify_pinned_signature(&account, &msg, &tampered_sig, &ctx);
}

#[test]
fn test_missing_registry_record_after_pin_returns_missing_and_refuses_verify() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x88u8; 32]);
    let owner_kp = gen_ml_dsa([0xA8u8; 32]);
    let initial = make_record(&env, &account, &owner_kp, 0, 320);
    mock.set_binding(&account, &initial);

    pin.pin(&account);
    assert_eq!(pin.status(&account), PinStatus::Pinned);

    // Simulate Registry v2 entry expiring / disappearing.
    mock.clear_binding(&account);
    assert_eq!(pin.status(&account), PinStatus::Missing);

    let msg_raw = b"hello";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let sig = sign_ml_dsa(&env, &owner_kp, msg_raw, TEST_CONTEXT, [0x0Au8; 32]);

    let res = pin.try_verify_pinned_signature(&account, &msg, &sig, &ctx);
    assert_eq!(res, Err(Ok(PinError::NotBound)));
}

#[test]
fn test_verify_pinned_signature_on_unpinned_account_returns_not_pinned() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0x99u8; 32]);
    let owner_kp = gen_ml_dsa([0xA9u8; 32]);
    // Even if bound in Registry v2, verify_pinned_signature requires an active pin.
    let initial = make_record(&env, &account, &owner_kp, 0, 330);
    mock.set_binding(&account, &initial);

    let msg_raw = b"hello";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let sig = sign_ml_dsa(&env, &owner_kp, msg_raw, TEST_CONTEXT, [0x0Bu8; 32]);

    let res = pin.try_verify_pinned_signature(&account, &msg, &sig, &ctx);
    assert_eq!(res, Err(Ok(PinError::NotPinned)));
}

#[test]
fn test_verify_pinned_signature_rejects_mismatched_pubkey_hash() {
    let env = Env::default();
    let (_, _, mock, pin) = setup(&env);

    let account = BytesN::from_array(&env, &[0xAAu8; 32]);
    let owner_kp = gen_ml_dsa([0xAAu8; 32]);
    let initial = make_record(&env, &account, &owner_kp, 0, 340);
    mock.set_binding(&account, &initial);

    pin.pin(&account);

    // Mutate only ml_dsa_pubkey in the mock while keeping nonce=0, hash, and ledger intact.
    let attacker_kp = gen_ml_dsa([0xEAu8; 32]);
    let mut corrupted = initial.clone();
    corrupted.ml_dsa_pubkey = BytesN::from_array(&env, &attacker_kp.pk_bytes);
    mock.set_binding(&account, &corrupted);

    let msg_raw = b"corrupted-key-check";
    let msg = Bytes::from_slice(&env, msg_raw);
    let ctx = Bytes::from_slice(&env, TEST_CONTEXT);
    let attacker_sig = sign_ml_dsa(&env, &attacker_kp, msg_raw, TEST_CONTEXT, [0x0Cu8; 32]);

    let res = pin.try_verify_pinned_signature(&account, &msg, &attacker_sig, &ctx);
    assert_eq!(res, Err(Ok(PinError::Rebound)));
}
