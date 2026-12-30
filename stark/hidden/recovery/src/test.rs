extern crate std;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::string::String;
use std::vec;
use std::vec::Vec;

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use pq_recovery_core::{
    JOURNAL_LEN, JOURNAL_VERSION, ML_DSA_44_CONTEXT, encode_journal_bytes,
    encode_stellar_g_address, hash_ml_dsa_pubkey, stellar_network_id, stellar_registry_id,
};
use serde::Deserialize;
use soroban_sdk::xdr::{
    ContractDataDurability, ContractId, DecoratedSignature, Hash, HostFunction, InvokeContractArgs,
    InvokeHostFunctionOp, LedgerFootprint, LedgerKey, LedgerKeyContractCode, LedgerKeyContractData,
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, ScAddress, ScBytes,
    ScSymbol, ScVal, SequenceNumber, Signature as XdrSignature, SignatureHint, SorobanResources,
    SorobanTransactionData, SorobanTransactionDataExt, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
};
use soroban_sdk::{Address, Bytes, BytesN, Env, IntoVal, Symbol, Val};
use stark_hidden_table::StarkHiddenTableContract;
use stark_hidden_verifier::{StarkHiddenVerifierContract, StarkHiddenVerifierContractClient};
use wasmparser::{Parser, Payload, ValType};

use crate::{RegistryError, StarkHiddenRecoveryContract, StarkHiddenRecoveryContractClient};

const TEST_RECOVERY_ADDR: &str = "CBNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFU7WI";
const REGISTRY_V2_ADDR: &str = "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

// Gate 3 limits (Step S3 tightened limits)
const GATE3_CPU_LIMIT: u64 = 290_000_000;
const GATE3_MEM_LIMIT: u64 = 33_000_000;
const GATE3_WASM_LIMIT: usize = 131_072;
const GATE3_PROOF_LIMIT: usize = 111_000;
const GATE3_TX_SIZE_LIMIT: usize = 117_000;

#[derive(Deserialize)]
struct HonestHiddenFixture {
    proof_system: String,
    stellar_g_address: String,
    ed25519_pubkey_hex: String,
    ml_dsa_pubkey_hex: String,
    ml_dsa_pubkey_hash_hex: String,
    ml_dsa_signature_hex: String,
    post_action_msg_hex: String,
    post_action_ctx_hex: String,
    post_action_sig_hex: String,
    proof_hex: String,
    journal_hex: String,
    registry_address: String,
    network_passphrase: String,
    nonce: u64,
}

#[derive(Deserialize)]
struct ForgedHiddenFixture {
    name: String,
    disabled_group: String,
    ed25519_pubkey_hex: String,
    context_hex: String,
    proof_hex: String,
}

fn load_honest_0() -> HonestHiddenFixture {
    let raw = include_str!("../tests/fixtures/honest_0.json");
    let f: HonestHiddenFixture = serde_json::from_str(raw).expect("valid honest_0.json");
    assert_eq!(f.proof_system, "s2-stark-hidden-b8_q21_p20_f3_l4-v2");
    assert_eq!(f.registry_address, TEST_RECOVERY_ADDR);
    assert_eq!(f.network_passphrase, TESTNET_PASSPHRASE);
    assert_eq!(f.nonce, 0);
    f
}

fn load_honest_0_nonce1() -> HonestHiddenFixture {
    let raw = include_str!("../tests/fixtures/honest_0_nonce1.json");
    let f: HonestHiddenFixture = serde_json::from_str(raw).expect("valid honest_0_nonce1.json");
    assert_eq!(f.proof_system, "s2-stark-hidden-b8_q21_p20_f3_l4-v2");
    assert_eq!(f.nonce, 1);
    f
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).expect("valid hex").try_into().expect("exact length")
}

fn deploy_trio<'a>(
    env: &'a Env,
) -> (Address, Address, Address, StarkHiddenRecoveryContractClient<'a>) {
    deploy_trio_for_network(env, TESTNET_PASSPHRASE)
}

fn deploy_trio_for_network<'a>(
    env: &'a Env,
    network_passphrase: &str,
) -> (Address, Address, Address, StarkHiddenRecoveryContractClient<'a>) {
    env.cost_estimate().budget().reset_unlimited();
    let table_id = env.register(StarkHiddenTableContract, ());
    let verifier_id = env.register(StarkHiddenVerifierContract, (table_id.clone(),));
    let recovery_addr = Address::from_str(env, TEST_RECOVERY_ADDR);
    let net_id = BytesN::from_array(env, &stellar_network_id(network_passphrase));
    env.register_at(
        &recovery_addr,
        StarkHiddenRecoveryContract,
        (verifier_id.clone(), net_id),
    );
    let client = StarkHiddenRecoveryContractClient::new(env, &recovery_addr);
    (table_id, verifier_id, recovery_addr, client)
}

fn fixture_args(
    env: &Env,
    f: &HonestHiddenFixture,
) -> (BytesN<32>, BytesN<1312>, BytesN<2420>, Bytes, Bytes) {
    (
        BytesN::from_array(env, &hex_arr::<32>(&f.ed25519_pubkey_hex)),
        BytesN::from_array(env, &hex_arr::<1312>(&f.ml_dsa_pubkey_hex)),
        BytesN::from_array(env, &hex_arr::<2420>(&f.ml_dsa_signature_hex)),
        Bytes::from_slice(env, &hex::decode(&f.journal_hex).unwrap()),
        Bytes::from_slice(env, &hex::decode(&f.proof_hex).unwrap()),
    )
}

#[test]
fn test_happy_path_recovery_rotation_and_verify_bound_signature() {
    let env = Env::default();
    let (_, verifier_id, _, client) = deploy_trio(&env);
    let f0 = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f0);

    let cfg = client.get_config();
    assert_eq!(cfg.verifier, verifier_id);
    assert_eq!(cfg.network_id.to_array(), stellar_network_id(TESTNET_PASSPHRASE));
    assert_eq!(cfg.registry_id.to_array(), stellar_registry_id(TEST_RECOVERY_ADDR));

    assert_eq!(client.get_nonce(&pk), 0);
    assert_eq!(client.get_binding(&pk), None);
    assert_eq!(client.get_total_bindings(), 0);
    assert_eq!(client.compute_challenge(&pk, &ml_pk), journal);

    let record0 = client.register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(record0.nonce, 0);
    assert_eq!(record0.ed25519_pubkey, pk);
    assert_eq!(record0.stellar_g_address.to_array(), f0.stellar_g_address.as_bytes());
    assert_eq!(
        record0.ml_dsa_pubkey_hash.to_array(),
        hex_arr::<32>(&f0.ml_dsa_pubkey_hash_hex)
    );
    assert_eq!(client.get_nonce(&pk), 1);
    assert_eq!(client.get_total_bindings(), 1);
    assert_eq!(client.get_binding(&pk), Some(record0.clone()));

    let g_bn = BytesN::from_array(&env, f0.stellar_g_address.as_bytes().try_into().unwrap());
    assert_eq!(client.get_binding_by_g(&g_bn), Some(record0));

    let msg = Bytes::from_slice(&env, &hex::decode(&f0.post_action_msg_hex).unwrap());
    let ctx = Bytes::from_slice(&env, &hex::decode(&f0.post_action_ctx_hex).unwrap());
    let sig = BytesN::from_array(&env, &hex_arr::<2420>(&f0.post_action_sig_hex));
    assert!(client.verify_bound_signature(&pk, &msg, &sig, &ctx));

    // Rotate to nonce 1 with a second real scalar-hiding proof!
    let f1 = load_honest_0_nonce1();
    let (pk1, ml_pk1, ml_sig1, journal1, proof1) = fixture_args(&env, &f1);
    assert_eq!(pk1, pk);
    let record1 = client.register_recovery(&pk1, &ml_pk1, &ml_sig1, &journal1, &proof1);
    assert_eq!(record1.nonce, 1);
    assert_eq!(client.get_nonce(&pk), 2);
    assert_eq!(client.get_total_bindings(), 2);

    let msg1 = Bytes::from_slice(&env, &hex::decode(&f1.post_action_msg_hex).unwrap());
    let ctx1 = Bytes::from_slice(&env, &hex::decode(&f1.post_action_ctx_hex).unwrap());
    let sig1 = BytesN::from_array(&env, &hex_arr::<2420>(&f1.post_action_sig_hex));
    assert!(client.verify_bound_signature(&pk1, &msg1, &sig1, &ctx1));
}

#[test]
fn test_verify_bound_signature_unregistered_returns_error_4() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, _, _, _, _) = fixture_args(&env, &f);
    let msg = Bytes::from_slice(&env, b"test");
    let ctx = Bytes::from_slice(&env, b"ctx");
    let sig = BytesN::from_array(&env, &[0u8; 2420]);
    assert_eq!(
        client.try_verify_bound_signature(&pk, &msg, &sig, &ctx),
        Err(Ok(RegistryError::NotBound))
    );
}

#[test]
#[should_panic]
fn test_verify_bound_signature_tampered_1_byte_traps() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);
    client.register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof);

    let msg = Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap());
    let ctx = Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap());
    let mut bad_sig = hex_arr::<2420>(&f.post_action_sig_hex);
    bad_sig[100] ^= 0x01;
    let _ = client.verify_bound_signature(&pk, &msg, &BytesN::from_array(&env, &bad_sig), &ctx);
}

#[test]
fn test_empty_proof_returns_error_6() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);
    let res = client.try_register_recovery(&pk, &ml_pk, &ml_sig, &journal, &Bytes::new(&env));
    assert_eq!(res, Err(Ok(RegistryError::EmptyProof)));
}

#[test]
fn test_journal_precheck_errors_3_7_8_9_10_11_12_13() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);
    let orig_j = hex::decode(&f.journal_hex).unwrap();

    // #7 MalformedJournal
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &[0u8; 10]), &proof),
        Err(Ok(RegistryError::MalformedJournal))
    );
    // #8 UnsupportedJournalVersion
    let mut j8 = orig_j.clone();
    j8[3] = 99;
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j8), &proof),
        Err(Ok(RegistryError::UnsupportedJournalVersion))
    );
    // #9 AccountMismatch
    let mut j9 = orig_j.clone();
    j9[4] ^= 0x01;
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j9), &proof),
        Err(Ok(RegistryError::AccountMismatch))
    );
    // #3 InvalidStellarAddress
    let mut j3 = orig_j.clone();
    j3[36] ^= 0x01;
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j3), &proof),
        Err(Ok(RegistryError::InvalidStellarAddress))
    );
    // #10 MlDsaKeyMismatch
    let mut swapped_ml_pk = hex_arr::<1312>(&f.ml_dsa_pubkey_hex);
    swapped_ml_pk[0] ^= 0xFF;
    assert_eq!(
        client.try_register_recovery(
            &pk,
            &BytesN::from_array(&env, &swapped_ml_pk),
            &ml_sig,
            &journal,
            &proof
        ),
        Err(Ok(RegistryError::MlDsaKeyMismatch))
    );
    // #11 NetworkMismatch
    let mut j11 = orig_j.clone();
    j11[124..156].copy_from_slice(&stellar_network_id(MAINNET_PASSPHRASE));
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j11), &proof),
        Err(Ok(RegistryError::NetworkMismatch))
    );
    // #12 RegistryMismatch (Registry v2 ID)
    let mut j12 = orig_j.clone();
    j12[156..188].copy_from_slice(&stellar_registry_id(REGISTRY_V2_ADDR));
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j12), &proof),
        Err(Ok(RegistryError::RegistryMismatch))
    );
    // #13 NonceMismatch
    let mut j13 = orig_j.clone();
    j13[188..196].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &Bytes::from_slice(&env, &j13), &proof),
        Err(Ok(RegistryError::NonceMismatch))
    );
}

#[test]
fn test_replay_after_success_returns_error_13() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);
    client.register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(client.get_nonce(&pk), 1);
    assert_eq!(
        client.try_register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof),
        Err(Ok(RegistryError::NonceMismatch))
    );
}

#[test]
#[should_panic]
fn test_corrupted_ml_dsa_signature_traps() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, _, journal, proof) = fixture_args(&env, &f);
    let mut bad_sig = hex_arr::<2420>(&f.ml_dsa_signature_hex);
    bad_sig[0] ^= 0xFF;
    client.register_recovery(&pk, &ml_pk, &BytesN::from_array(&env, &bad_sig), &journal, &proof);
}

#[test]
fn test_v0001_proof_rejected_error_2() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);

    // Load real v0001 proof from stark/recovery/tests/fixtures/honest_nonce0.json
    #[derive(Deserialize)]
    struct V1ProofOnly {
        proof_hex: String,
    }
    let v1: V1ProofOnly =
        serde_json::from_str(include_str!("../../../recovery/tests/fixtures/honest_nonce0.json"))
            .expect("valid v0001 fixture");
    let v1_proof = Bytes::from_slice(&env, &hex::decode(&v1.proof_hex).unwrap());

    let res = client.try_register_recovery(&pk, &ml_pk, &ml_sig, &journal, &v1_proof);
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_wrong_account_context_nonce_and_network_rejected_error_2() {
    let f0 = load_honest_0();
    let f1 = load_honest_0_nonce1();
    let proof0_vec = hex::decode(&f0.proof_hex).unwrap();

    // 1. Proof for another account (valid journal + ML-DSA sig for account B, proof for account A)
    {
        let env = Env::default();
        let (_, _, _, client) = deploy_trio(&env);
        let other_pk = pq_recovery_core::derive_ed25519_pubkey_from_seed(&[0x77u8; 32]);
        let other_g = encode_stellar_g_address(&other_pk);
        let (ml_pk_obj, ml_sk_obj) = ml_dsa_44::KG::keygen_from_seed(&[0x33u8; 32]);
        let ml_pk_b = ml_pk_obj.into_bytes();
        let ml_pk_h = hash_ml_dsa_pubkey(&ml_pk_b);
        let j = encode_journal_bytes(
            JOURNAL_VERSION,
            &other_pk,
            &other_g,
            &ml_pk_h,
            &stellar_network_id(TESTNET_PASSPHRASE),
            &stellar_registry_id(TEST_RECOVERY_ADDR),
            0,
        );
        let sig = ml_sk_obj.try_sign_with_seed(&[0x01u8; 32], &j, ML_DSA_44_CONTEXT).unwrap();
        let res = client.try_register_recovery(
            &BytesN::from_array(&env, &other_pk),
            &BytesN::from_array(&env, &ml_pk_b),
            &BytesN::from_array(&env, &sig),
            &Bytes::from_slice(&env, &j),
            &Bytes::from_slice(&env, &proof0_vec),
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    }

    // 2. Proof for another context (front-runner uses new ML-DSA key + valid journal + sig for same account)
    {
        let env = Env::default();
        let (_, _, _, client) = deploy_trio(&env);
        let pk = BytesN::from_array(&env, &hex_arr::<32>(&f0.ed25519_pubkey_hex));
        let (atk_pk, atk_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x44u8; 32]);
        let atk_pk_b = atk_pk.into_bytes();
        let atk_ml_pk = BytesN::from_array(&env, &atk_pk_b);
        let atk_j = client.compute_challenge(&pk, &atk_ml_pk);
        let mut atk_j_arr = [0u8; JOURNAL_LEN];
        atk_j.copy_into_slice(&mut atk_j_arr);
        let atk_sig =
            atk_sk.try_sign_with_seed(&[0x05u8; 32], &atk_j_arr, ML_DSA_44_CONTEXT).unwrap();
        let res = client.try_register_recovery(
            &pk,
            &atk_ml_pk,
            &BytesN::from_array(&env, &atk_sig),
            &atk_j,
            &Bytes::from_slice(&env, &proof0_vec),
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    }

    // 3. Proof for another nonce (after nonce 0 succeeds, pair nonce-1 valid journal+sig with nonce-0 proof)
    {
        let env = Env::default();
        let (_, _, _, client) = deploy_trio(&env);
        let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f0);
        client.register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof);

        let (pk1, ml_pk1, ml_sig1, journal1, _) = fixture_args(&env, &f1);
        let res = client.try_register_recovery(&pk1, &ml_pk1, &ml_sig1, &journal1, &proof);
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    }

    // 4. Proof for another network (registry deployed for Mainnet, valid Mainnet journal+sig, Testnet proof)
    {
        let env = Env::default();
        let (_, _, _, client) = deploy_trio_for_network(&env, MAINNET_PASSPHRASE);
        let pk_arr = hex_arr::<32>(&f0.ed25519_pubkey_hex);
        let pk = BytesN::from_array(&env, &pk_arr);
        let (ml_pk_obj, ml_sk_obj) = ml_dsa_44::KG::keygen_from_seed(&[0x55u8; 32]);
        let ml_pk_b = ml_pk_obj.into_bytes();
        let ml_pk = BytesN::from_array(&env, &ml_pk_b);
        let mainnet_j = client.compute_challenge(&pk, &ml_pk);
        let mut mj_arr = [0u8; JOURNAL_LEN];
        mainnet_j.copy_into_slice(&mut mj_arr);
        let sig = ml_sk_obj.try_sign_with_seed(&[0x07u8; 32], &mj_arr, ML_DSA_44_CONTEXT).unwrap();
        let res = client.try_register_recovery(
            &pk,
            &ml_pk,
            &BytesN::from_array(&env, &sig),
            &mainnet_j,
            &Bytes::from_slice(&env, &proof0_vec),
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
    }
}

#[test]
fn test_truncated_extended_noncanonical_and_forged_proofs_rejected() {
    let env = Env::default();
    let (_, verifier_id, _, client) = deploy_trio(&env);
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);
    let orig_proof = hex::decode(&f.proof_hex).unwrap();

    // Truncated proofs (1 B and 100 B shorter) -> #2
    for cut in [1usize, 100usize] {
        let trunc = &orig_proof[..orig_proof.len() - cut];
        let res = client.try_register_recovery(
            &pk,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, trunc),
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)), "truncated by {cut} B");
    }

    // Extended proofs (1 B and 32 B trailing bytes) -> #2
    for extra in [1usize, 32usize] {
        let mut ext = orig_proof.clone();
        ext.extend(core::iter::repeat(0xAAu8).take(extra));
        let res = client.try_register_recovery(
            &pk,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, &ext),
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)), "extended by {extra} B");
    }

    // Non-canonical Ed25519 pubkey y == q = 2^255 - 19 -> verifier rejects with InvalidPublicKey
    let mut non_canon_pk = [0xFFu8; 32];
    non_canon_pk[0] = 0xED; // 2^255 - 19 in little-endian
    non_canon_pk[31] = 0x7F;
    let v_client = StarkHiddenVerifierContractClient::new(&env, &verifier_id);
    let v_res = v_client.try_verify_full(
        &Bytes::from_slice(&env, &orig_proof),
        &BytesN::from_array(&env, &non_canon_pk),
        &BytesN::from_array(&env, &[0u8; 32]),
    );
    assert!(v_res.is_err(), "non-canonical y == q pubkey must be rejected");

    // Step 3 forged proofs (each generated with one disabled constraint group) -> rejected!
    for raw in [
        include_str!("../tests/fixtures/forged_flipped_sign.json"),
        include_str!("../tests/fixtures/forged_changed_pad.json"),
        include_str!("../tests/fixtures/forged_wrong_digit_sign.json"),
    ] {
        let ff: ForgedHiddenFixture = serde_json::from_str(raw).expect("valid forged fixture");
        let f_pk = BytesN::from_array(&env, &hex_arr::<32>(&ff.ed25519_pubkey_hex));
        let f_ctx = BytesN::from_array(&env, &hex_arr::<32>(&ff.context_hex));
        let f_proof = Bytes::from_slice(&env, &hex::decode(&ff.proof_hex).unwrap());
        let vr = v_client.try_verify_full(&f_proof, &f_pk, &f_ctx);
        assert!(
            vr.is_err(),
            "forged proof {} (disabled {}) must fail full verifier",
            ff.name,
            ff.disabled_group
        );
    }
}

#[test]
fn test_prev_params_pow16_and_last_layer_mutations_rejected() {
    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);

    // 1. Previous parameters proof (q=22, pow=16, log_last_layer=1) -> #2
    {
        let prev: HonestHiddenFixture = serde_json::from_str(include_str!(
            "../tests/fixtures/prev_params_q22_p16_l1.json"
        ))
        .expect("valid prev_params_q22_p16_l1.json");
        assert_eq!(prev.proof_system, "s2-stark-hidden-b8_q22_p16_f3-v2");
        let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &prev);
        assert_eq!(
            client.try_register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof),
            Err(Ok(RegistryError::InvalidZkProof)),
            "previous-parameters (q=22, pow=16, l=1) proof must be rejected with #2"
        );
    }

    // 2. Proof with only 16 bits of grinding (q=21, pow=16, log_last_layer=4) -> #2
    {
        let p16: HonestHiddenFixture =
            serde_json::from_str(include_str!("../tests/fixtures/forged_pow16.json"))
                .expect("valid forged_pow16.json");
        let (pk, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &p16);
        assert_eq!(
            client.try_register_recovery(&pk, &ml_pk, &ml_sig, &journal, &proof),
            Err(Ok(RegistryError::InvalidZkProof)),
            "pow_bits=16 proof must be rejected by pow_bits=20 verifier with #2"
        );
    }

    // 3. Last layer with 15 coefficients, 17 coefficients, and 1 changed last-layer coefficient -> #2
    let f = load_honest_0();
    let (pk, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);
    let orig_proof = hex::decode(&f.proof_hex).unwrap();
    let n_last_bytes = 16 * 16; // 16 QM31 coeffs = 256 bytes at tail of proof

    // 15 coefficients (remove 16 bytes from tail)
    let last_15 = &orig_proof[..orig_proof.len() - 16];
    assert_eq!(
        client.try_register_recovery(
            &pk,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, last_15)
        ),
        Err(Ok(RegistryError::InvalidZkProof)),
        "last layer with 15 coefficients must be rejected with #2"
    );

    // 17 coefficients (append 16 canonical zero bytes = 1 extra QM31 coeff)
    let mut last_17 = orig_proof.clone();
    last_17.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        client.try_register_recovery(
            &pk,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, &last_17)
        ),
        Err(Ok(RegistryError::InvalidZkProof)),
        "last layer with 17 coefficients must be rejected with #2"
    );

    // One changed last-layer coefficient (flip LSB of coeff #0 and coeff #15, keeping canonical M31)
    for coeff_idx in [0usize, 15usize] {
        let mut mutated = orig_proof.clone();
        let off = mutated.len() - n_last_bytes + coeff_idx * 16;
        mutated[off] ^= 0x01;
        assert_eq!(
            client.try_register_recovery(
                &pk,
                &ml_pk,
                &ml_sig,
                &journal,
                &Bytes::from_slice(&env, &mutated)
            ),
            Err(Ok(RegistryError::InvalidZkProof)),
            "mutated last-layer coefficient #{coeff_idx} must be rejected with #2"
        );
    }
}

#[test]
fn test_recovery_pin_wasm_covers_hidden_recovery() {
    let pin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target")
        .join("wasm32v1-none")
        .join("release")
        .join("recovery_pin.wasm");
    if !pin_path.exists() {
        if std::env::var("STARK_REQUIRE_WASM").is_ok() {
            panic!("STARK_REQUIRE_WASM set, but recovery_pin.wasm missing at {}", pin_path.display());
        }
        std::eprintln!("Skipping Recovery Pin WASM test (fetch recovery_pin.wasm first)");
        return;
    }
    let pin_wasm = fs::read(&pin_path).expect("read recovery_pin.wasm");
    assert_eq!(pin_wasm.len(), 8278, "unexpected deployed recovery_pin.wasm size");

    let env = Env::default();
    let (_, _, recovery_addr, client) = deploy_trio(&env);
    let pin_id = env.register(pin_wasm.as_slice(), (recovery_addr.clone(),));

    let f0 = load_honest_0();
    let (pk, ml_pk0, ml_sig0, journal0, proof0) = fixture_args(&env, &f0);
    let msg0 = Bytes::from_slice(&env, &hex::decode(&f0.post_action_msg_hex).unwrap());
    let ctx0 = Bytes::from_slice(&env, &hex::decode(&f0.post_action_ctx_hex).unwrap());
    let sig0 = BytesN::from_array(&env, &hex_arr::<2420>(&f0.post_action_sig_hex));

    let status = || {
        env.invoke_contract::<soroban_sdk::Vec<Symbol>>(
            &pin_id,
            &Symbol::new(&env, "status"),
            (pk.clone(),).into_val(&env),
        )
    };
    let expect_status = |name: &str| soroban_sdk::vec![&env, Symbol::new(&env, name)];
    let verify_pinned = |msg: &Bytes, sig: &BytesN<2420>, ctx: &Bytes| {
        env.try_invoke_contract::<bool, soroban_sdk::InvokeError>(
            &pin_id,
            &Symbol::new(&env, "verify_pinned_signature"),
            (pk.clone(), msg.clone(), sig.clone(), ctx.clone()).into_val(&env),
        )
    };

    // 1. First binding (nonce 0) -> status Unpinned -> pin -> status Pinned
    let rec0 = client.register_recovery(&pk, &ml_pk0, &ml_sig0, &journal0, &proof0);
    assert_eq!(rec0.nonce, 0);
    assert_eq!(status(), expect_status("Unpinned"));
    let _: Val = env.invoke_contract(&pin_id, &Symbol::new(&env, "pin"), (pk.clone(),).into_val(&env));
    assert_eq!(status(), expect_status("Pinned"));

    // 2. Valid signature accepted through pin
    assert_eq!(verify_pinned(&msg0, &sig0, &ctx0), Ok(Ok(true)));

    // 3. 1-byte changed signature rejected through pin (CAP-87 host trap)
    let mut bad_sig_arr = hex_arr::<2420>(&f0.post_action_sig_hex);
    bad_sig_arr[42] ^= 0x01;
    let bad_sig = BytesN::from_array(&env, &bad_sig_arr);
    assert!(
        verify_pinned(&msg0, &bad_sig, &ctx0).is_err(),
        "changed signature must be rejected through Recovery Pin"
    );

    // 4. Second real recovery with nonce 1 -> status Rebound, both new & old keys rejected with #6
    let f1 = load_honest_0_nonce1();
    let (pk1, ml_pk1, ml_sig1, journal1, proof1) = fixture_args(&env, &f1);
    assert_eq!(pk1, pk);
    let rec1 = client.register_recovery(&pk1, &ml_pk1, &ml_sig1, &journal1, &proof1);
    assert_eq!(rec1.nonce, 1);
    assert_eq!(status(), expect_status("Rebound"));

    let msg1 = Bytes::from_slice(&env, &hex::decode(&f1.post_action_msg_hex).unwrap());
    let ctx1 = Bytes::from_slice(&env, &hex::decode(&f1.post_action_ctx_hex).unwrap());
    let sig1 = BytesN::from_array(&env, &hex_arr::<2420>(&f1.post_action_sig_hex));
    assert_eq!(
        verify_pinned(&msg1, &sig1, &ctx1),
        Err(Ok(soroban_sdk::InvokeError::Contract(6)))
    );
    assert_eq!(
        verify_pinned(&msg0, &sig0, &ctx0),
        Err(Ok(soroban_sdk::InvokeError::Contract(6)))
    );
    std::println!("[RECOVERY PIN WASM] PASS: nonce-0 bind -> pin -> Pinned -> valid sig ok -> tampered sig rejected -> nonce-1 rebind -> Rebound (#6)");
}

#[test]
fn test_200_random_1byte_proof_flips_all_return_error_2() {
    const RANDOM_FLIP_SEED: u64 = 0x5EED_0002_2026_0200;
    const NUM_FLIPS: usize = 200;

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    let f = load_honest_0();
    let orig_proof = hex::decode(&f.proof_hex).unwrap();
    let proof_len = orig_proof.len();

    let mut state = RANDOM_FLIP_SEED;
    let mut used = BTreeSet::new();
    let mut positions = Vec::with_capacity(NUM_FLIPS);
    while positions.len() < NUM_FLIPS {
        let pos = (splitmix64(&mut state) as usize) % proof_len;
        if used.insert(pos) {
            let mask = ((splitmix64(&mut state) % 255) + 1) as u8;
            positions.push((pos, mask));
        }
    }

    let env = Env::default();
    let (_, _, _, client) = deploy_trio(&env);
    let (pk, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);

    for (idx, &(pos, mask)) in positions.iter().enumerate() {
        let mut bad = orig_proof.clone();
        bad[pos] ^= mask;
        let res = client.try_register_recovery(
            &pk,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, &bad),
        );
        assert_eq!(
            res,
            Err(Ok(RegistryError::InvalidZkProof)),
            "flip #{idx} at byte {pos} (xor 0x{mask:02x}) was not rejected with #2"
        );
    }
    std::println!(
        "200 random 1-byte proof flips (seed=0x{RANDOM_FLIP_SEED:016x}, proof_len={proof_len}): 200/200 rejected with #2"
    );
}

fn count_wasm_fp_items(wasm: &[u8]) -> usize {
    let mut fp_count = 0usize;
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.expect("valid wasm") {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    for sub_ty in rec_group.expect("rec group").into_types() {
                        if let wasmparser::CompositeInnerType::Func(ft) =
                            sub_ty.composite_type.inner
                        {
                            for vt in ft.params().iter().chain(ft.results().iter()) {
                                if matches!(vt, ValType::F32 | ValType::F64) {
                                    fp_count += 1;
                                }
                            }
                        }
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                for g in reader {
                    if matches!(g.expect("global").ty.content_type, ValType::F32 | ValType::F64) {
                        fp_count += 1;
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                for local in body.get_locals_reader().expect("locals") {
                    let (_, vt) = local.expect("local");
                    if matches!(vt, ValType::F32 | ValType::F64) {
                        fp_count += 1;
                    }
                }
                for op in body.get_operators_reader().expect("ops") {
                    let s = std::format!("{:?}", op.expect("op"));
                    if s.starts_with("F32") || s.starts_with("F64") {
                        fp_count += 1;
                    }
                }
            }
            _ => {}
        }
    }
    fp_count
}

fn list_wasm_func_exports(wasm: &[u8]) -> Vec<String> {
    let mut exports = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        if let Payload::ExportSection(reader) = payload.expect("valid wasm") {
            for exp in reader {
                let exp = exp.expect("export");
                if exp.kind == wasmparser::ExternalKind::Func {
                    exports.push(String::from(exp.name));
                }
            }
        }
    }
    exports
}

fn estimate_hidden_register_recovery_tx_xdr_bytes(
    ed25519_pubkey: &[u8; 32],
    ml_dsa_pubkey: &[u8; 1312],
    ml_dsa_signature: &[u8; 2420],
    journal: &[u8],
    proof: &[u8],
) -> usize {
    let args = InvokeContractArgs {
        contract_address: ScAddress::Contract(ContractId(Hash([0x5A; 32]))),
        function_name: ScSymbol("register_recovery".try_into().unwrap()),
        args: vec![
            ScVal::Bytes(ScBytes(ed25519_pubkey.to_vec().try_into().unwrap())),
            ScVal::Bytes(ScBytes(ml_dsa_pubkey.to_vec().try_into().unwrap())),
            ScVal::Bytes(ScBytes(ml_dsa_signature.to_vec().try_into().unwrap())),
            ScVal::Bytes(ScBytes(journal.to_vec().try_into().unwrap())),
            ScVal::Bytes(ScBytes(proof.to_vec().try_into().unwrap())),
        ]
        .try_into()
        .unwrap(),
    };
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(args),
            auth: vec![].try_into().unwrap(),
        }),
    };
    // Footprint covers ALL 3 contracts: recovery (RW instance + Binding + Nonce),
    // verifier (RO instance + code), table (RO instance + code), recovery code (RO).
    let soroban_data = SorobanTransactionData {
        ext: SorobanTransactionDataExt::V0,
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: vec![
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x11; 32]))),
                        key: ScVal::LedgerKeyContractInstance,
                        durability: ContractDataDurability::Persistent,
                    }),
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x12; 32]))),
                        key: ScVal::LedgerKeyContractInstance,
                        durability: ContractDataDurability::Persistent,
                    }),
                    LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash([0x22; 32]) }),
                    LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash([0x23; 32]) }),
                    LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash([0x33; 32]) }),
                ]
                .try_into()
                .unwrap(),
                read_write: vec![
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x5A; 32]))),
                        key: ScVal::LedgerKeyContractInstance,
                        durability: ContractDataDurability::Persistent,
                    }),
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x5A; 32]))),
                        key: ScVal::Vec(Some(
                            vec![
                                ScVal::Symbol(ScSymbol("Binding".try_into().unwrap())),
                                ScVal::Bytes(ScBytes(ed25519_pubkey.to_vec().try_into().unwrap())),
                            ]
                            .try_into()
                            .unwrap(),
                        )),
                        durability: ContractDataDurability::Persistent,
                    }),
                    LedgerKey::ContractData(LedgerKeyContractData {
                        contract: ScAddress::Contract(ContractId(Hash([0x5A; 32]))),
                        key: ScVal::Vec(Some(
                            vec![
                                ScVal::Symbol(ScSymbol("Nonce".try_into().unwrap())),
                                ScVal::Bytes(ScBytes(ed25519_pubkey.to_vec().try_into().unwrap())),
                            ]
                            .try_into()
                            .unwrap(),
                        )),
                        durability: ContractDataDurability::Persistent,
                    }),
                ]
                .try_into()
                .unwrap(),
            },
            instructions: 340_000_000,
            disk_read_bytes: 300_000,
            write_bytes: 3_000,
        },
        resource_fee: 10_000_000,
    };
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([0x44; 32])),
        fee: 10_000_100,
        seq_num: SequenceNumber(1),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![op].try_into().unwrap(),
        ext: TransactionExt::V1(soroban_data),
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: vec![DecoratedSignature {
            hint: SignatureHint([0x55; 4]),
            signature: XdrSignature(vec![0x66; 64].try_into().unwrap()),
        }]
        .try_into()
        .unwrap(),
    });
    env.to_xdr(Limits::none()).expect("xdr encode").len()
}

/// Gate 3: Real 3-contract compiled WASM measurement across 10 real proofs
/// (`stark_hidden_recovery.wasm` -> `stark_hidden_verifier.wasm` -> `stark_hidden_table.wasm`).
#[test]
fn test_gate3_real_wasm_10_proofs_and_binary_checks() {
    let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target");
    let wasm_dir = target_dir.join("wasm32v1-none").join("release");
    let fixtures_dir = target_dir.join("step5-fixtures");

    let table_path = wasm_dir.join("stark_hidden_table.opt.wasm");
    let verifier_path = wasm_dir.join("stark_hidden_verifier.opt.wasm");
    let recovery_path = wasm_dir.join("stark_hidden_recovery.opt.wasm");

    if !table_path.exists() || !verifier_path.exists() || !recovery_path.exists() {
        if std::env::var("STARK_REQUIRE_WASM").is_ok() {
            panic!("STARK_REQUIRE_WASM set, but opt WASMs missing in {}", wasm_dir.display());
        }
        std::eprintln!("Skipping Gate 3 real-WASM benchmark (build opt WASMs first)");
        return;
    }

    let table_wasm = fs::read(&table_path).expect("read table wasm");
    let verifier_wasm = fs::read(&verifier_path).expect("read verifier wasm");
    let recovery_wasm = fs::read(&recovery_path).expect("read recovery wasm");

    for (name, bytes) in [
        ("stark_hidden_table.opt.wasm", &table_wasm),
        ("stark_hidden_verifier.opt.wasm", &verifier_wasm),
        ("stark_hidden_recovery.opt.wasm", &recovery_wasm),
    ] {
        assert!(
            bytes.len() <= GATE3_WASM_LIMIT,
            "{name} {} B > {} B limit",
            bytes.len(),
            GATE3_WASM_LIMIT
        );
        let fp = count_wasm_fp_items(bytes);
        assert_eq!(fp, 0, "{name} contains {fp} FP items");
    }

    let table_exports = list_wasm_func_exports(&table_wasm);
    let verifier_exports = list_wasm_func_exports(&verifier_wasm);
    let recovery_exports = list_wasm_func_exports(&recovery_wasm);
    assert_eq!(table_exports, vec![String::from("eval_table")]);
    assert_eq!(
        verifier_exports,
        vec![String::from("__constructor"), String::from("verify_full")]
    );
    assert!(recovery_exports.contains(&String::from("register_recovery")));
    assert!(recovery_exports.contains(&String::from("verify_bound_signature")));

    // Load 10 real proofs (from target/step5-fixtures/honest_0..9.json; fallback to honest_0 if absent)
    let mut bundles: Vec<HonestHiddenFixture> = Vec::with_capacity(10);
    for i in 0..10 {
        let p = fixtures_dir.join(std::format!("honest_{i}.json"));
        if p.exists() {
            let raw = fs::read_to_string(&p).unwrap();
            bundles.push(serde_json::from_str(&raw).unwrap());
        }
    }
    assert_eq!(
        bundles.len(),
        10,
        "Gate 3 requires 10 real proofs in {}",
        fixtures_dir.display()
    );

    let mut cpus = Vec::with_capacity(10);
    let mut mems = Vec::with_capacity(10);
    let mut proof_sizes = Vec::with_capacity(10);
    let mut tx_sizes = Vec::with_capacity(10);

    for (idx, f) in bundles.iter().enumerate() {
        let pk_arr = hex_arr::<32>(&f.ed25519_pubkey_hex);
        let ml_pk_arr = hex_arr::<1312>(&f.ml_dsa_pubkey_hex);
        let ml_sig_arr = hex_arr::<2420>(&f.ml_dsa_signature_hex);
        let journal_vec = hex::decode(&f.journal_hex).unwrap();
        let proof_vec = hex::decode(&f.proof_hex).unwrap();

        let tx_bytes = estimate_hidden_register_recovery_tx_xdr_bytes(
            &pk_arr,
            &ml_pk_arr,
            &ml_sig_arr,
            &journal_vec,
            &proof_vec,
        );

        let env = Env::default();
        let table_id = env.register(table_wasm.as_slice(), ());
        let verifier_id = env.register(verifier_wasm.as_slice(), (table_id.clone(),));
        let recovery_addr = Address::from_str(&env, TEST_RECOVERY_ADDR);
        let net_id = BytesN::from_array(&env, &stellar_network_id(TESTNET_PASSPHRASE));
        env.register_at(
            &recovery_addr,
            recovery_wasm.as_slice(),
            (verifier_id.clone(), net_id),
        );

        let args: soroban_sdk::Vec<Val> = (
            BytesN::from_array(&env, &pk_arr),
            BytesN::from_array(&env, &ml_pk_arr),
            BytesN::from_array(&env, &ml_sig_arr),
            Bytes::from_slice(&env, &journal_vec),
            Bytes::from_slice(&env, &proof_vec),
        )
            .into_val(&env);

        // Measure exact Soroban host CPU & memory (resetting counters after contract registration
        // so registration cost is excluded, then asserting strictly against Gate 3 limits).
        env.cost_estimate().budget().reset_unlimited();
        let rec = env
            .try_invoke_contract::<crate::RecoveryRecord, soroban_sdk::InvokeError>(
                &recovery_addr,
                &Symbol::new(&env, "register_recovery"),
                args,
            )
            .unwrap_or_else(|e| panic!("proof #{idx} real WASM register_recovery failed: {e:?}"))
            .expect("decode RecoveryRecord");
        let cpu = env.cost_estimate().budget().cpu_instruction_cost();
        let mem = env.cost_estimate().budget().memory_bytes_cost();

        std::println!(
            "  [Gate 3 proof #{idx}] proof={:6} B | TX={:6} B | CPU={:10} | MEM={:8} B",
            proof_vec.len(),
            tx_bytes,
            cpu,
            mem
        );
        assert_eq!(rec.nonce, 0);
        assert!(
            proof_vec.len() <= GATE3_PROOF_LIMIT,
            "proof #{idx} size {} B > {GATE3_PROOF_LIMIT} B",
            proof_vec.len()
        );
        assert!(cpu <= GATE3_CPU_LIMIT, "proof #{idx} CPU {cpu} > {GATE3_CPU_LIMIT}");
        assert!(mem <= GATE3_MEM_LIMIT, "proof #{idx} MEM {mem} > {GATE3_MEM_LIMIT}");
        assert!(
            tx_bytes <= GATE3_TX_SIZE_LIMIT,
            "proof #{idx} TX {tx_bytes} B > {GATE3_TX_SIZE_LIMIT} B"
        );
        cpus.push(cpu);
        mems.push(mem);
        proof_sizes.push(proof_vec.len());
        tx_sizes.push(tx_bytes);

        // Verify post-recovery verify_bound_signature on proof #0 in real WASM
        if idx == 0 {
            let vbs_args: soroban_sdk::Vec<Val> = (
                BytesN::from_array(&env, &pk_arr),
                Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap()),
                BytesN::from_array(&env, &hex_arr::<2420>(&f.post_action_sig_hex)),
                Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap()),
            )
                .into_val(&env);
            let ok = env
                .try_invoke_contract::<bool, soroban_sdk::InvokeError>(
                    &recovery_addr,
                    &Symbol::new(&env, "verify_bound_signature"),
                    vbs_args,
                )
                .expect("real WASM verify_bound_signature")
                .expect("bool");
            assert!(ok);
        }
    }

    // Also verify all 3 forged proofs are rejected by real compiled WASM verifier!
    for raw in [
        include_str!("../tests/fixtures/forged_flipped_sign.json"),
        include_str!("../tests/fixtures/forged_changed_pad.json"),
        include_str!("../tests/fixtures/forged_wrong_digit_sign.json"),
    ] {
        let ff: ForgedHiddenFixture = serde_json::from_str(raw).unwrap();
        let env_f = Env::default();
        let t_id = env_f.register(table_wasm.as_slice(), ());
        let v_id = env_f.register(verifier_wasm.as_slice(), (t_id,));
        let args: soroban_sdk::Vec<Val> = (
            Bytes::from_slice(&env_f, &hex::decode(&ff.proof_hex).unwrap()),
            BytesN::from_array(&env_f, &hex_arr::<32>(&ff.ed25519_pubkey_hex)),
            BytesN::from_array(&env_f, &hex_arr::<32>(&ff.context_hex)),
        )
            .into_val(&env_f);
        let res = env_f.try_invoke_contract::<(), soroban_sdk::InvokeError>(
            &v_id,
            &Symbol::new(&env_f, "verify_full"),
            args,
        );
        assert!(res.is_err(), "real WASM verifier must reject forged proof {}", ff.name);
    }

    // Real WASM negative checks for Step S3: prev params, pow16, 15/17 last-layer coeffs, 1 changed coeff
    {
        let f0 = &bundles[0];
        let pk0 = hex_arr::<32>(&f0.ed25519_pubkey_hex);
        let j0 = hex::decode(&f0.journal_hex).unwrap();
        let p0 = hex::decode(&f0.proof_hex).unwrap();
        let prev: HonestHiddenFixture =
            serde_json::from_str(include_str!("../tests/fixtures/prev_params_q22_p16_l1.json"))
                .unwrap();
        let pow16: HonestHiddenFixture =
            serde_json::from_str(include_str!("../tests/fixtures/forged_pow16.json")).unwrap();
        let mut p_17 = p0.clone();
        p_17.extend_from_slice(&[0u8; 16]);
        let mut p_mut = p0.clone();
        let off = p_mut.len() - 16 * 16;
        p_mut[off] ^= 0x01;

        let neg_cases: [(&str, [u8; 32], Vec<u8>, Vec<u8>); 5] = [
            (
                "prev_params_q22_p16_l1",
                hex_arr::<32>(&prev.ed25519_pubkey_hex),
                hex::decode(&prev.journal_hex).unwrap(),
                hex::decode(&prev.proof_hex).unwrap(),
            ),
            (
                "forged_pow16",
                hex_arr::<32>(&pow16.ed25519_pubkey_hex),
                hex::decode(&pow16.journal_hex).unwrap(),
                hex::decode(&pow16.proof_hex).unwrap(),
            ),
            ("last_layer_15_coeffs", pk0, j0.clone(), p0[..p0.len() - 16].to_vec()),
            ("last_layer_17_coeffs", pk0, j0.clone(), p_17),
            ("last_layer_1_coeff_changed", pk0, j0, p_mut),
        ];
        for (label, pk_a, j_v, p_v) in neg_cases {
            let env_n = Env::default();
            let t_id = env_n.register(table_wasm.as_slice(), ());
            let v_id = env_n.register(verifier_wasm.as_slice(), (t_id,));
            let ctx: BytesN<32> = env_n.crypto().sha256(&Bytes::from_slice(&env_n, &j_v)).into();
            env_n.cost_estimate().budget().reset_unlimited();
            let res = env_n.try_invoke_contract::<(), soroban_sdk::InvokeError>(
                &v_id,
                &Symbol::new(&env_n, "verify_full"),
                (
                    Bytes::from_slice(&env_n, &p_v),
                    BytesN::from_array(&env_n, &pk_a),
                    ctx,
                )
                    .into_val(&env_n),
            );
            assert!(res.is_err(), "real WASM verifier must reject {label}");
        }
    }

    cpus.sort_unstable();
    mems.sort_unstable();
    proof_sizes.sort_unstable();
    tx_sizes.sort_unstable();

    std::println!("=== GATE 3 REAL 3-CONTRACT WASM SUMMARY (10 real proofs) ===");
    std::println!(
        "  stark_hidden_table.opt.wasm    : {:6} B (limit <= {GATE3_WASM_LIMIT} B, 0 FP, exports={table_exports:?})",
        table_wasm.len()
    );
    std::println!(
        "  stark_hidden_verifier.opt.wasm : {:6} B (limit <= {GATE3_WASM_LIMIT} B, 0 FP, exports={verifier_exports:?})",
        verifier_wasm.len()
    );
    std::println!(
        "  stark_hidden_recovery.opt.wasm : {:6} B (limit <= {GATE3_WASM_LIMIT} B, 0 FP, exports={recovery_exports:?})",
        recovery_wasm.len()
    );
    std::println!(
        "  CPU (local real WASM) : min={} | median={} | max={} (limit <= {GATE3_CPU_LIMIT})",
        cpus[0],
        (cpus[4] + cpus[5]) / 2,
        cpus[9]
    );
    std::println!(
        "  MEM (local real WASM) : min={} B | median={} B | max={} B (limit <= {GATE3_MEM_LIMIT} B)",
        mems[0],
        (mems[4] + mems[5]) / 2,
        mems[9]
    );
    std::println!(
        "  Proof bytes           : min={} B | median={} B | max={} B",
        proof_sizes[0],
        (proof_sizes[4] + proof_sizes[5]) / 2,
        proof_sizes[9]
    );
    std::println!(
        "  TX XDR bytes          : min={} B | median={} B | max={} B (limit <= {GATE3_TX_SIZE_LIMIT} B)",
        tx_sizes[0],
        (tx_sizes[4] + tx_sizes[5]) / 2,
        tx_sizes[9]
    );
}
