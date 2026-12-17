extern crate std;

use crate::{RecoveryRegistryContract, RecoveryRegistryContractClient, RegistryError};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use pq_recovery_core::{
    compute_recovery_journal, decode_stellar_secret_seed, hash_ml_dsa_pubkey, stellar_network_id,
    stellar_registry_id, RecoveryGuestInput, ML_DSA_44_CONTEXT,
};
use soroban_sdk::{contract, contracterror, contractimpl, Address, Bytes, BytesN, Env};

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

// Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
// Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0005.md
const VICTIM_SECRET: &str = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
const VICTIM_G: &str = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";
// Synthetic dummy seed for unit tests, not a real key.
const ATTACKER_SEED: [u8; 32] = [0x99u8; 32];
const PINNED_IMAGE_ID: [u8; 32] = [0xF4u8; 32];

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TestVerifierError {
    InvalidProof = 0,
}

/// Strict test verifier enforcing the exact algebraic binding invariant of
/// `NethermindEth/stellar-risc0-verifier`: a valid test seal is the 64-byte
/// commitment `(image_id || journal_digest)`. Any deviation in `image_id` or
/// `journal_digest` fails verification with `InvalidProof`.
#[contract]
pub struct StrictBindingTestVerifier;

#[contractimpl]
impl StrictBindingTestVerifier {
    pub fn verify(
        env: Env,
        seal: Bytes,
        image_id: BytesN<32>,
        journal: BytesN<32>,
    ) -> Result<(), TestVerifierError> {
        if seal.len() != 64 {
            return Err(TestVerifierError::InvalidProof);
        }
        let mut expected = [0u8; 64];
        expected[0..32].copy_from_slice(&image_id.to_array());
        expected[32..64].copy_from_slice(&journal.to_array());
        let expected_bytes = Bytes::from_slice(&env, &expected);
        if seal == expected_bytes {
            Ok(())
        } else {
            Err(TestVerifierError::InvalidProof)
        }
    }
}

fn make_test_seal(env: &Env, image_id: &[u8; 32], journal_digest: &[u8; 32]) -> Bytes {
    let mut raw = [0u8; 64];
    raw[0..32].copy_from_slice(image_id);
    raw[32..64].copy_from_slice(journal_digest);
    Bytes::from_slice(env, &raw)
}

fn deploy_registry<'a>(
    env: &'a Env,
    network_passphrase: &str,
) -> (Address, RecoveryRegistryContractClient<'a>) {
    let verifier_id = env.register(StrictBindingTestVerifier, ());
    let image_id = BytesN::from_array(env, &PINNED_IMAGE_ID);
    let net_id = BytesN::from_array(env, &stellar_network_id(network_passphrase));
    let registry_id = env.register(
        RecoveryRegistryContract,
        (verifier_id, image_id, net_id),
    );
    let client = RecoveryRegistryContractClient::new(env, &registry_id);
    (registry_id, client)
}

fn address_str(addr: &Address) -> std::string::String {
    let s = addr.to_string();
    let mut buf = std::vec![0u8; s.len() as usize];
    s.copy_into_slice(&mut buf);
    std::string::String::from_utf8(buf).expect("valid strkey")
}

struct RecoveryArtifacts {
    ed25519_pubkey: [u8; 32],
    ml_dsa_pk: [u8; 1312],
    ml_dsa_sk: ml_dsa_44::PrivateKey,
    ml_dsa_sig: [u8; 2420],
    journal_bytes: [u8; 196],
    journal_digest: [u8; 32],
}

fn build_artifacts(
    seed: [u8; 32],
    ml_dsa_seed: [u8; 32],
    network_passphrase: &str,
    registry_c_addr: &str,
    nonce: u64,
    context: &[u8],
) -> RecoveryArtifacts {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&ml_dsa_seed);
    let ml_dsa_pk = pk.into_bytes();
    let input = RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash: hash_ml_dsa_pubkey(&ml_dsa_pk),
        network_id: stellar_network_id(network_passphrase),
        registry_id: stellar_registry_id(registry_c_addr),
        nonce,
    };
    let journal = compute_recovery_journal(&input);
    let journal_bytes = journal.to_bytes();
    let journal_digest = journal.digest();
    let ml_dsa_sig = sk
        .try_sign_with_seed(&[0x07u8; 32], &journal_bytes, context)
        .expect("ml-dsa-44 sign");

    RecoveryArtifacts {
        ed25519_pubkey: journal.ed25519_pubkey,
        ml_dsa_pk,
        ml_dsa_sk: sk,
        ml_dsa_sig,
        journal_bytes,
        journal_digest,
    }
}

#[test]
fn test_compute_challenge_matches_pq_recovery_core_exact_bytes() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0x11u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );

    let cfg = client.get_config();
    assert_eq!(cfg.registry_id.to_array(), stellar_registry_id(&reg_str));

    let onchain_challenge = client.compute_challenge(
        &BytesN::from_array(&env, &art.ed25519_pubkey),
        &BytesN::from_array(&env, &art.ml_dsa_pk),
    );
    assert_eq!(
        onchain_challenge,
        Bytes::from_slice(&env, &art.journal_bytes),
        "on-chain canonical journal must match off-chain pq-recovery-core byte-for-byte"
    );
}

#[test]
fn test_happy_path_bind_and_verify_bound_signature() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0x22u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal = make_test_seal(&env, &PINNED_IMAGE_ID, &art.journal_digest);
    let journal = Bytes::from_slice(&env, &art.journal_bytes);

    let pk = BytesN::from_array(&env, &art.ed25519_pubkey);
    assert_eq!(client.get_nonce(&pk), 0);
    assert_eq!(client.get_binding(&pk), None);
    assert_eq!(client.get_total_bindings(), 0);

    let record = client.register_recovery(
        &pk,
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &art.ml_dsa_sig),
        &journal,
        &seal,
    );

    assert_eq!(record.nonce, 0);
    assert_eq!(record.stellar_g_address.to_array(), VICTIM_G.as_bytes());
    assert_eq!(client.get_nonce(&pk), 1);
    assert_eq!(client.get_total_bindings(), 1);
    assert_eq!(client.get_binding(&pk), Some(record.clone()));

    let g_bytes = BytesN::from_array(&env, VICTIM_G.as_bytes().try_into().unwrap());
    assert_eq!(client.get_binding_by_g(&g_bytes), Some(record));

    let action_msg = b"authorize-transfer:100XLM:to=GABC";
    let action_ctx = b"stellar-pq-action-v1";
    let action_sig = art
        .ml_dsa_sk
        .try_sign_with_seed(&[0x09u8; 32], action_msg, action_ctx)
        .unwrap();
    let ok = client.verify_bound_signature(
        &pk,
        &Bytes::from_slice(&env, action_msg),
        &BytesN::from_array(&env, &action_sig),
        &Bytes::from_slice(&env, action_ctx),
    );
    assert!(ok);
}

#[test]
fn test_precheck_specific_errors_for_mismatched_bundles() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0x31u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal = make_test_seal(&env, &PINNED_IMAGE_ID, &art.journal_digest);
    let pk = BytesN::from_array(&env, &art.ed25519_pubkey);
    let ml_pk = BytesN::from_array(&env, &art.ml_dsa_pk);
    let ml_sig = BytesN::from_array(&env, &art.ml_dsa_sig);

    // 1. Malformed journal length -> MalformedJournal (#7)
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &[0u8; 10]),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::MalformedJournal)));

    // 2. Unsupported journal version -> UnsupportedJournalVersion (#8)
    let mut bad_ver = art.journal_bytes;
    bad_ver[3] = 99;
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &bad_ver),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::UnsupportedJournalVersion)));

    // 3. Account mismatch (claiming victim pubkey with attacker journal) -> AccountMismatch (#9)
    let mut bad_acct = art.journal_bytes;
    bad_acct[4] ^= 0x01;
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &bad_acct),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::AccountMismatch)));

    // 4. Naive front-running ML-DSA pubkey swap with original journal -> MlDsaKeyMismatch (#10)
    let mut swapped_ml_pk = art.ml_dsa_pk;
    swapped_ml_pk[0] ^= 0xFF;
    let res = client.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &swapped_ml_pk),
        &ml_sig,
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::MlDsaKeyMismatch)));

    // 5. Cross-network bundle submitted as-is -> NetworkMismatch (#11)
    let art_mainnet = build_artifacts(
        seed,
        [0x31u8; 32],
        MAINNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &BytesN::from_array(&env, &art_mainnet.ml_dsa_sig),
        &Bytes::from_slice(&env, &art_mainnet.journal_bytes),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::NetworkMismatch)));

    // 6. Cross-registry bundle submitted as-is -> RegistryMismatch (#12)
    let (other_reg, _) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let art_other = build_artifacts(
        seed,
        [0x31u8; 32],
        TESTNET_PASSPHRASE,
        &address_str(&other_reg),
        0,
        ML_DSA_44_CONTEXT,
    );
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &BytesN::from_array(&env, &art_other.ml_dsa_sig),
        &Bytes::from_slice(&env, &art_other.journal_bytes),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::RegistryMismatch)));

    // 7. Replayed bundle after nonce advances -> NonceMismatch (#13)
    client.register_recovery(
        &pk,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
    let res = client.try_register_recovery(
        &pk,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::NonceMismatch)));
}

#[test]
fn test_attack_front_running_with_forged_journal_and_valid_ml_dsa_sig_rejected_by_zk() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    // Victim generates valid proof bound to victim's ML-DSA-44 pubkey
    let victim_seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let victim = build_artifacts(
        victim_seed,
        [0x33u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let victim_seal = make_test_seal(&env, &PINNED_IMAGE_ID, &victim.journal_digest);

    // Sophisticated front-runner builds a matching journal for their own ML-DSA-44 key
    // (passing Step 0 pre-checks) AND signs it with their own ML-DSA-44 key (passing Step 1),
    // while reusing victim's Groth16 seal -> Step 2 ZK verifier MUST reject!
    let (atk_pk, atk_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x44u8; 32]);
    let atk_pk_bytes = atk_pk.into_bytes();
    let atk_challenge = client.compute_challenge(
        &BytesN::from_array(&env, &victim.ed25519_pubkey),
        &BytesN::from_array(&env, &atk_pk_bytes),
    );
    let mut atk_challenge_arr = [0u8; 196];
    atk_challenge.copy_into_slice(&mut atk_challenge_arr);
    let atk_sig = atk_sk
        .try_sign_with_seed(&[0x05u8; 32], &atk_challenge_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client.try_register_recovery(
        &BytesN::from_array(&env, &victim.ed25519_pubkey),
        &BytesN::from_array(&env, &atk_pk_bytes),
        &BytesN::from_array(&env, &atk_sig),
        &atk_challenge,
        &victim_seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    assert_eq!(
        client.get_binding(&BytesN::from_array(&env, &victim.ed25519_pubkey)),
        None
    );
}

#[test]
fn test_attack_replay_with_forged_nonce1_journal_rejected_by_zk() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0x55u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal = make_test_seal(&env, &PINNED_IMAGE_ID, &art.journal_digest);
    let pk = BytesN::from_array(&env, &art.ed25519_pubkey);

    client.register_recovery(
        &pk,
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &art.ml_dsa_sig),
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
    assert_eq!(client.get_nonce(&pk), 1);

    // Even if attacker crafts a nonce=1 journal + fresh ML-DSA sig, replayed nonce=0 seal fails ZK!
    let nonce1_challenge =
        client.compute_challenge(&pk, &BytesN::from_array(&env, &art.ml_dsa_pk));
    let mut nonce1_arr = [0u8; 196];
    nonce1_challenge.copy_into_slice(&mut nonce1_arr);
    let nonce1_sig = art
        .ml_dsa_sk
        .try_sign_with_seed(&[0x08u8; 32], &nonce1_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &nonce1_sig),
        &nonce1_challenge,
        &seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    assert_eq!(client.get_nonce(&pk), 1);
}

#[test]
fn test_attack_cross_registry_replay_with_forged_journal_rejected_by_zk() {
    let env = Env::default();
    let (registry_a, _client_a) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let (registry_b, client_b) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_a_str = address_str(&registry_a);
    let reg_b_str = address_str(&registry_b);
    assert_ne!(reg_a_str, reg_b_str);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art_a = build_artifacts(
        seed,
        [0x66u8; 32],
        TESTNET_PASSPHRASE,
        &reg_a_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal_a = make_test_seal(&env, &PINNED_IMAGE_ID, &art_a.journal_digest);

    let pk = BytesN::from_array(&env, &art_a.ed25519_pubkey);
    let challenge_b = client_b.compute_challenge(&pk, &BytesN::from_array(&env, &art_a.ml_dsa_pk));
    let mut challenge_b_arr = [0u8; 196];
    challenge_b.copy_into_slice(&mut challenge_b_arr);
    let sig_b = art_a
        .ml_dsa_sk
        .try_sign_with_seed(&[0x0Bu8; 32], &challenge_b_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client_b.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &art_a.ml_dsa_pk),
        &BytesN::from_array(&env, &sig_b),
        &challenge_b,
        &seal_a,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_attack_cross_network_replay_with_forged_journal_rejected_by_zk() {
    let env = Env::default();
    let (mainnet_reg, mainnet_client) = deploy_registry(&env, MAINNET_PASSPHRASE);
    let reg_str = address_str(&mainnet_reg);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art_testnet = build_artifacts(
        seed,
        [0x77u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal_testnet = make_test_seal(&env, &PINNED_IMAGE_ID, &art_testnet.journal_digest);

    let pk = BytesN::from_array(&env, &art_testnet.ed25519_pubkey);
    let mainnet_challenge =
        mainnet_client.compute_challenge(&pk, &BytesN::from_array(&env, &art_testnet.ml_dsa_pk));
    let mut challenge_arr = [0u8; 196];
    mainnet_challenge.copy_into_slice(&mut challenge_arr);
    let mainnet_sig = art_testnet
        .ml_dsa_sk
        .try_sign_with_seed(&[0x0Cu8; 32], &challenge_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = mainnet_client.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &art_testnet.ml_dsa_pk),
        &BytesN::from_array(&env, &mainnet_sig),
        &mainnet_challenge,
        &seal_testnet,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_attack_wrong_seed_account_spoofing_rejected() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let victim_seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let victim_pk = pq_recovery_core::derive_ed25519_pubkey_from_seed(&victim_seed);
    let attacker = build_artifacts(
        ATTACKER_SEED,
        [0x88u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let attacker_seal = make_test_seal(&env, &PINNED_IMAGE_ID, &attacker.journal_digest);

    let victim_pk_bn = BytesN::from_array(&env, &victim_pk);
    let challenge = client.compute_challenge(
        &victim_pk_bn,
        &BytesN::from_array(&env, &attacker.ml_dsa_pk),
    );
    let mut challenge_arr = [0u8; 196];
    challenge.copy_into_slice(&mut challenge_arr);
    let sig = attacker
        .ml_dsa_sk
        .try_sign_with_seed(&[0x0Du8; 32], &challenge_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client.try_register_recovery(
        &victim_pk_bn,
        &BytesN::from_array(&env, &attacker.ml_dsa_pk),
        &BytesN::from_array(&env, &sig),
        &challenge,
        &attacker_seal,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
#[should_panic]
fn test_attack_rogue_ml_dsa_key_invalid_signature_traps() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0xAAu8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal = make_test_seal(&env, &PINNED_IMAGE_ID, &art.journal_digest);

    let mut bad_sig = art.ml_dsa_sig;
    bad_sig[0] ^= 0xFF;

    client.register_recovery(
        &BytesN::from_array(&env, &art.ed25519_pubkey),
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &bad_sig),
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
}

#[test]
#[should_panic]
fn test_attack_wrong_ml_dsa_context_traps() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0xBBu8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        b"wrong-context",
    );
    let seal = make_test_seal(&env, &PINNED_IMAGE_ID, &art.journal_digest);

    client.register_recovery(
        &BytesN::from_array(&env, &art.ed25519_pubkey),
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &art.ml_dsa_sig),
        &Bytes::from_slice(&env, &art.journal_bytes),
        &seal,
    );
}

#[test]
fn test_attack_empty_seal_and_wrong_image_id_rejected() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);

    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();
    let art = build_artifacts(
        seed,
        [0xCCu8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let pk = BytesN::from_array(&env, &art.ed25519_pubkey);
    let journal = Bytes::from_slice(&env, &art.journal_bytes);

    let res_empty = client.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &art.ml_dsa_sig),
        &journal,
        &Bytes::new(&env),
    );
    assert_eq!(res_empty, Err(Ok(RegistryError::EmptySeal)));

    let wrong_image_id = [0x01u8; 32];
    let bad_seal = make_test_seal(&env, &wrong_image_id, &art.journal_digest);
    let res_img = client.try_register_recovery(
        &pk,
        &BytesN::from_array(&env, &art.ml_dsa_pk),
        &BytesN::from_array(&env, &art.ml_dsa_sig),
        &journal,
        &bad_seal,
    );
    assert_eq!(res_img, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_legitimate_key_rotation_with_nonce_1() {
    let env = Env::default();
    let (registry_addr, client) = deploy_registry(&env, TESTNET_PASSPHRASE);
    let reg_str = address_str(&registry_addr);
    let seed = decode_stellar_secret_seed(VICTIM_SECRET).unwrap();

    let art0 = build_artifacts(
        seed,
        [0xD1u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        0,
        ML_DSA_44_CONTEXT,
    );
    let seal0 = make_test_seal(&env, &PINNED_IMAGE_ID, &art0.journal_digest);
    let pk = BytesN::from_array(&env, &art0.ed25519_pubkey);
    client.register_recovery(
        &pk,
        &BytesN::from_array(&env, &art0.ml_dsa_pk),
        &BytesN::from_array(&env, &art0.ml_dsa_sig),
        &Bytes::from_slice(&env, &art0.journal_bytes),
        &seal0,
    );
    assert_eq!(client.get_nonce(&pk), 1);

    let art1 = build_artifacts(
        seed,
        [0xD2u8; 32],
        TESTNET_PASSPHRASE,
        &reg_str,
        1,
        ML_DSA_44_CONTEXT,
    );
    let seal1 = make_test_seal(&env, &PINNED_IMAGE_ID, &art1.journal_digest);
    let rec1 = client.register_recovery(
        &pk,
        &BytesN::from_array(&env, &art1.ml_dsa_pk),
        &BytesN::from_array(&env, &art1.ml_dsa_sig),
        &Bytes::from_slice(&env, &art1.journal_bytes),
        &seal1,
    );
    assert_eq!(rec1.nonce, 1);
    assert_eq!(client.get_nonce(&pk), 2);
    assert_eq!(client.get_total_bindings(), 2);
    assert_eq!(rec1.ml_dsa_pubkey.to_array(), art1.ml_dsa_pk);

    let msg = b"rotated-key-action";
    let ctx = b"stellar-pq-action-v1";
    let sig1 = art1
        .ml_dsa_sk
        .try_sign_with_seed(&[0x01u8; 32], msg, ctx)
        .unwrap();
    assert!(client.verify_bound_signature(
        &pk,
        &Bytes::from_slice(&env, msg),
        &BytesN::from_array(&env, &sig1),
        &Bytes::from_slice(&env, ctx),
    ));
}
