extern crate std;

use std::fs;
use std::path::PathBuf;
use std::string::String;
use std::vec;

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use pq_recovery_core::{
    JOURNAL_LEN, JOURNAL_VERSION, ML_DSA_44_CONTEXT, compute_recovery_journal,
    decode_stellar_secret_seed, encode_journal_bytes, encode_stellar_g_address,
    hash_ml_dsa_pubkey, stellar_network_id, stellar_registry_id, RecoveryGuestInput,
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
use stark_verifier::StarkVerifierContract;
use wasmparser::{Parser, Payload, ValType};

use crate::{RegistryError, StarkRecoveryContract, StarkRecoveryContractClient};

const TEST_RECOVERY_ADDR: &str = "CBNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFU7WI";
const REGISTRY_V2_ADDR: &str = "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

// Public SEP-0005 Test Vector 1 (not a real key; matches honest_nonce0.json fixture).
const FIXTURE_SECRET: &str = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
const FIXTURE_ML_DSA_SEED: [u8; 32] = [0x11u8; 32];

const TX_SIZE_LIMIT: usize = 132_096;
const CPU_LIMIT: u64 = 400_000_000;
const MEM_LIMIT: u64 = 41_943_040;
const WASM_LIMIT: usize = 131_072;

#[derive(Deserialize)]
struct HonestFixture {
    proof_system: String,
    stellar_g_address: String,
    ed25519_pubkey_hex: String,
    scalar_hex: String,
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
struct ForgedFixture {
    attack_id: usize,
    violated_group: String,
    ed25519_pubkey_hex: String,
    scalar_hex: String,
    ml_dsa_pubkey_hex: String,
    ml_dsa_signature_hex: String,
    journal_hex: String,
    proof_hex: String,
    registry_address: String,
    network_passphrase: String,
}

fn load_honest_fixture() -> HonestFixture {
    let raw = include_str!("../tests/fixtures/honest_nonce0.json");
    let f: HonestFixture = serde_json::from_str(raw).expect("valid honest_nonce0.json");
    assert_eq!(f.proof_system, "s2-stark-j96_b8_q22_p16-v1");
    assert_eq!(f.registry_address, TEST_RECOVERY_ADDR);
    assert_eq!(f.network_passphrase, TESTNET_PASSPHRASE);
    assert_eq!(f.nonce, 0);
    f
}

fn load_forged_fixture(raw: &str) -> ForgedFixture {
    let f: ForgedFixture = serde_json::from_str(raw).expect("valid forged fixture");
    assert_eq!(f.registry_address, TEST_RECOVERY_ADDR);
    assert_eq!(f.network_passphrase, TESTNET_PASSPHRASE);
    f
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("exact length")
}

fn deploy_pair<'a>(env: &'a Env) -> (Address, Address, StarkRecoveryContractClient<'a>) {
    env.cost_estimate().budget().reset_unlimited();
    let verifier_id = env.register(StarkVerifierContract, ());
    let recovery_addr = Address::from_str(env, TEST_RECOVERY_ADDR);
    let net_id = BytesN::from_array(env, &stellar_network_id(TESTNET_PASSPHRASE));
    env.register_at(
        &recovery_addr,
        StarkRecoveryContract,
        (verifier_id.clone(), net_id),
    );
    let client = StarkRecoveryContractClient::new(env, &recovery_addr);
    (verifier_id, recovery_addr, client)
}

fn fixture_args(
    env: &Env,
    f: &HonestFixture,
) -> (
    BytesN<32>,
    BytesN<32>,
    BytesN<1312>,
    BytesN<2420>,
    Bytes,
    Bytes,
) {
    (
        BytesN::from_array(env, &hex_arr::<32>(&f.ed25519_pubkey_hex)),
        BytesN::from_array(env, &hex_arr::<32>(&f.scalar_hex)),
        BytesN::from_array(env, &hex_arr::<1312>(&f.ml_dsa_pubkey_hex)),
        BytesN::from_array(env, &hex_arr::<2420>(&f.ml_dsa_signature_hex)),
        Bytes::from_slice(env, &hex::decode(&f.journal_hex).unwrap()),
        Bytes::from_slice(env, &hex::decode(&f.proof_hex).unwrap()),
    )
}

#[test]
fn test_happy_path_recovery_and_verify_bound_signature() {
    let env = Env::default();
    let (verifier_id, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);

    let cfg = client.get_config();
    assert_eq!(cfg.verifier, verifier_id);
    assert_eq!(cfg.network_id.to_array(), stellar_network_id(TESTNET_PASSPHRASE));
    assert_eq!(cfg.registry_id.to_array(), stellar_registry_id(TEST_RECOVERY_ADDR));

    assert_eq!(client.get_nonce(&pk), 0);
    assert_eq!(client.get_binding(&pk), None);
    assert_eq!(client.get_total_bindings(), 0);
    assert_eq!(client.compute_challenge(&pk, &ml_pk), journal);

    let record = client.register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(record.nonce, 0);
    assert_eq!(record.ed25519_pubkey, pk);
    assert_eq!(record.stellar_g_address.to_array(), f.stellar_g_address.as_bytes());
    assert_eq!(
        record.ml_dsa_pubkey_hash.to_array(),
        hex_arr::<32>(&f.ml_dsa_pubkey_hash_hex)
    );
    assert_eq!(client.get_nonce(&pk), 1);
    assert_eq!(client.get_total_bindings(), 1);
    assert_eq!(client.get_binding(&pk), Some(record.clone()));

    let g_bn = BytesN::from_array(&env, f.stellar_g_address.as_bytes().try_into().unwrap());
    assert_eq!(client.get_binding_by_g(&g_bn), Some(record));

    let msg = Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap());
    let ctx = Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap());
    let sig = BytesN::from_array(&env, &hex_arr::<2420>(&f.post_action_sig_hex));
    assert!(client.verify_bound_signature(&pk, &msg, &sig, &ctx));
}

#[test]
#[should_panic]
fn test_verify_bound_signature_tampered_1_byte_traps() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);
    client.register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);

    let msg = Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap());
    let ctx = Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap());
    let mut bad_sig = hex_arr::<2420>(&f.post_action_sig_hex);
    bad_sig[100] ^= 0x01;
    let _ = client.verify_bound_signature(&pk, &msg, &BytesN::from_array(&env, &bad_sig), &ctx);
}

#[test]
fn test_empty_proof_returns_error_6() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);

    let res = client.try_register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &Bytes::new(&env));
    assert_eq!(res, Err(Ok(RegistryError::EmptyProof)));
}

#[test]
fn test_precheck_malformed_journal_error_7() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &[0u8; 10]),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::MalformedJournal)));
}

#[test]
fn test_precheck_unsupported_version_error_8() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    let mut bad_j = hex::decode(&f.journal_hex).unwrap();
    bad_j[3] = 99;
    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &bad_j),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::UnsupportedJournalVersion)));
}

#[test]
fn test_precheck_account_mismatch_error_9() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    let mut bad_j = hex::decode(&f.journal_hex).unwrap();
    bad_j[4] ^= 0x01;
    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &bad_j),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::AccountMismatch)));
}

#[test]
fn test_precheck_ml_dsa_key_mismatch_error_10() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, _, ml_sig, journal, proof) = fixture_args(&env, &f);

    let mut swapped_ml_pk = hex_arr::<1312>(&f.ml_dsa_pubkey_hex);
    swapped_ml_pk[0] ^= 0xFF;
    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &BytesN::from_array(&env, &swapped_ml_pk),
        &ml_sig,
        &journal,
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::MlDsaKeyMismatch)));
}

#[test]
fn test_precheck_network_mismatch_error_11() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    let seed = decode_stellar_secret_seed(FIXTURE_SECRET).unwrap();
    let mainnet_j = compute_recovery_journal(&RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash: hex_arr::<32>(&f.ml_dsa_pubkey_hash_hex),
        network_id: stellar_network_id(MAINNET_PASSPHRASE),
        registry_id: stellar_registry_id(TEST_RECOVERY_ADDR),
        nonce: 0,
    })
    .to_bytes();

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &mainnet_j),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::NetworkMismatch)));
}

#[test]
fn test_precheck_registry_mismatch_and_registry_v2_journal_error_12() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    // Journal explicitly built for Registry v2's `registry_id` -> #12 (RegistryMismatch)
    let seed = decode_stellar_secret_seed(FIXTURE_SECRET).unwrap();
    let v2_journal = compute_recovery_journal(&RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash: hex_arr::<32>(&f.ml_dsa_pubkey_hash_hex),
        network_id: stellar_network_id(TESTNET_PASSPHRASE),
        registry_id: stellar_registry_id(REGISTRY_V2_ADDR),
        nonce: 0,
    })
    .to_bytes();

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &v2_journal),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::RegistryMismatch)));
}

#[test]
fn test_precheck_nonce_mismatch_error_13() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, _, proof) = fixture_args(&env, &f);

    let seed = decode_stellar_secret_seed(FIXTURE_SECRET).unwrap();
    let nonce1_j = compute_recovery_journal(&RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash: hex_arr::<32>(&f.ml_dsa_pubkey_hash_hex),
        network_id: stellar_network_id(TESTNET_PASSPHRASE),
        registry_id: stellar_registry_id(TEST_RECOVERY_ADDR),
        nonce: 1,
    })
    .to_bytes();

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &Bytes::from_slice(&env, &nonce1_j),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::NonceMismatch)));
}

#[test]
fn test_replay_after_success_returns_error_13() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);

    client.register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(client.get_nonce(&pk), 1);

    let replay = client.try_register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(replay, Err(Ok(RegistryError::NonceMismatch)));
}

#[test]
#[should_panic]
fn test_corrupted_ml_dsa_signature_traps() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, _, journal, proof) = fixture_args(&env, &f);

    let mut bad_sig = hex_arr::<2420>(&f.ml_dsa_signature_hex);
    bad_sig[0] ^= 0xFF;
    client.register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &BytesN::from_array(&env, &bad_sig),
        &journal,
        &proof,
    );
}

#[test]
fn test_proof_1_byte_flip_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);

    let mut bad_proof = hex::decode(&f.proof_hex).unwrap();
    let mid = bad_proof.len() / 2;
    bad_proof[mid] ^= 0x01;

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &ml_pk,
        &ml_sig,
        &journal,
        &Bytes::from_slice(&env, &bad_proof),
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_different_journal_wrong_context_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, scalar, _, _, _, proof) = fixture_args(&env, &f);

    // Front-runner uses a fresh ML-DSA keypair, builds a matching journal, and signs it properly
    // (so Steps 1-3 pass!), while reusing the victim's STARK proof bound to the original journal digest.
    let (atk_pk, atk_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x44u8; 32]);
    let atk_pk_bytes = atk_pk.into_bytes();
    let atk_ml_pk = BytesN::from_array(&env, &atk_pk_bytes);
    let atk_journal = client.compute_challenge(&pk, &atk_ml_pk);
    let mut atk_j_arr = [0u8; JOURNAL_LEN];
    atk_journal.copy_into_slice(&mut atk_j_arr);
    let atk_sig = atk_sk
        .try_sign_with_seed(&[0x05u8; 32], &atk_j_arr, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client.try_register_recovery(
        &pk,
        &scalar,
        &atk_ml_pk,
        &BytesN::from_array(&env, &atk_sig),
        &atk_journal,
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_unclamped_scalar_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (pk, _, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);

    let orig_scalar = hex_arr::<32>(&f.scalar_hex);
    for (label, mutate) in [
        ("low3_nonzero", (|s: &mut [u8; 32]| s[0] |= 0x01) as fn(&mut [u8; 32])),
        ("bit255_set", |s: &mut [u8; 32]| s[31] |= 0x80),
        ("bit254_clear", |s: &mut [u8; 32]| s[31] &= !0x40),
    ] {
        let mut bad_sc = orig_scalar;
        mutate(&mut bad_sc);
        let res = client.try_register_recovery(
            &pk,
            &BytesN::from_array(&env, &bad_sc),
            &ml_pk,
            &ml_sig,
            &journal,
            &proof,
        );
        assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)), "unclamped case {label}");
    }
}

#[test]
fn test_different_public_key_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_honest_fixture();
    let (_, scalar, _, _, _, proof) = fixture_args(&env, &f);

    // Different Ed25519 account with matching journal + valid ML-DSA sig -> Steps 1-3 pass,
    // StarkVerifierContract::verify_full traps on ed25519_verify and StarkRecoveryContract maps to #2!
    let other_seed = [0x77u8; 32];
    let other_pk = pq_recovery_core::derive_ed25519_pubkey_from_seed(&other_seed);
    let other_g = encode_stellar_g_address(&other_pk);
    let (ml_pk_obj, ml_sk_obj) = ml_dsa_44::KG::keygen_from_seed(&FIXTURE_ML_DSA_SEED);
    let ml_pk_bytes = ml_pk_obj.into_bytes();
    let ml_pk_hash = hash_ml_dsa_pubkey(&ml_pk_bytes);

    let other_j = encode_journal_bytes(
        JOURNAL_VERSION,
        &other_pk,
        &other_g,
        &ml_pk_hash,
        &stellar_network_id(TESTNET_PASSPHRASE),
        &stellar_registry_id(TEST_RECOVERY_ADDR),
        0,
    );
    let other_sig = ml_sk_obj
        .try_sign_with_seed(&[0x09u8; 32], &other_j, ML_DSA_44_CONTEXT)
        .unwrap();

    let res = client.try_register_recovery(
        &BytesN::from_array(&env, &other_pk),
        &scalar,
        &BytesN::from_array(&env, &ml_pk_bytes),
        &BytesN::from_array(&env, &other_sig),
        &Bytes::from_slice(&env, &other_j),
        &proof,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_forged_full_air_attack_01_sched_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_forged_fixture(include_str!("../tests/fixtures/forged_attack_01_sched.json"));
    assert_eq!(f.attack_id, 1);
    assert_eq!(f.violated_group, "sched");

    let res = client.try_register_recovery(
        &BytesN::from_array(&env, &hex_arr::<32>(&f.ed25519_pubkey_hex)),
        &BytesN::from_array(&env, &hex_arr::<32>(&f.scalar_hex)),
        &BytesN::from_array(&env, &hex_arr::<1312>(&f.ml_dsa_pubkey_hex)),
        &BytesN::from_array(&env, &hex_arr::<2420>(&f.ml_dsa_signature_hex)),
        &Bytes::from_slice(&env, &hex::decode(&f.journal_hex).unwrap()),
        &Bytes::from_slice(&env, &hex::decode(&f.proof_hex).unwrap()),
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

#[test]
fn test_forged_full_air_attack_12_aux_returns_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let f = load_forged_fixture(include_str!("../tests/fixtures/forged_attack_12_aux.json"));
    assert_eq!(f.attack_id, 12);
    assert_eq!(f.violated_group, "aux");

    let res = client.try_register_recovery(
        &BytesN::from_array(&env, &hex_arr::<32>(&f.ed25519_pubkey_hex)),
        &BytesN::from_array(&env, &hex_arr::<32>(&f.scalar_hex)),
        &BytesN::from_array(&env, &hex_arr::<1312>(&f.ml_dsa_pubkey_hex)),
        &BytesN::from_array(&env, &hex_arr::<2420>(&f.ml_dsa_signature_hex)),
        &Bytes::from_slice(&env, &hex::decode(&f.journal_hex).unwrap()),
        &Bytes::from_slice(&env, &hex::decode(&f.proof_hex).unwrap()),
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidZkProof)));
}

fn count_wasm_fp_items(wasm: &[u8]) -> usize {
    let mut fp_count = 0usize;
    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.expect("valid wasm payload");
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group.expect("rec group");
                    for sub in rec_group.types() {
                        if let wasmparser::CompositeInnerType::Func(ft) = &sub.composite_type.inner {
                            for vt in ft.params().iter().chain(ft.results().iter()) {
                                if matches!(vt, ValType::F32 | ValType::F64) {
                                    fp_count += 1;
                                }
                            }
                        }
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut locals = body.get_locals_reader().expect("locals");
                for _ in 0..locals.get_count() {
                    let (_, vt) = locals.read().expect("local");
                    if matches!(vt, ValType::F32 | ValType::F64) {
                        fp_count += 1;
                    }
                }
                let mut ops = body.get_operators_reader().expect("ops");
                while !ops.eof() {
                    let op = ops.read().expect("op");
                    let name = std::format!("{op:?}");
                    if name.starts_with("F32") || name.starts_with("F64") {
                        fp_count += 1;
                    }
                }
            }
            _ => {}
        }
    }
    fp_count
}

fn list_wasm_func_exports(wasm: &[u8]) -> std::vec::Vec<String> {
    let mut exports = std::vec::Vec::new();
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

fn estimate_register_recovery_tx_xdr_bytes(
    ed25519_pubkey: &[u8; 32],
    scalar: &[u8; 32],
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
            ScVal::Bytes(ScBytes(scalar.to_vec().try_into().unwrap())),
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
                    LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash([0x22; 32]) }),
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
            instructions: 250_000_000,
            disk_read_bytes: 150_000,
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

/// Section 3 (Checkpoint 1): Real compiled WASM cross-contract measurement (`stark_recovery.wasm`
/// invoking `stark_verifier.wasm` under default Soroban Protocol 30 limits).
#[test]
fn test_real_wasm_cross_contract_benchmark_and_security() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target")
        .join("wasm-out");
    let verifier_path = wasm_dir.join("stark_verifier.wasm");
    let recovery_path = wasm_dir.join("stark_recovery.wasm");
    if !verifier_path.exists() || !recovery_path.exists() {
        if std::env::var("STARK_REQUIRE_WASM").is_ok() {
            panic!(
                "STARK_REQUIRE_WASM is set, but WASMs are missing at {}",
                wasm_dir.display()
            );
        }
        std::eprintln!(
            "Skipping real-WASM benchmark (build stark_verifier.wasm & stark_recovery.wasm into {} first)",
            wasm_dir.display()
        );
        return;
    }

    let verifier_wasm = fs::read(&verifier_path).expect("read stark_verifier.wasm");
    let recovery_wasm = fs::read(&recovery_path).expect("read stark_recovery.wasm");

    assert!(
        verifier_wasm.len() <= WASM_LIMIT,
        "stark_verifier.wasm {} B > {} B limit",
        verifier_wasm.len(),
        WASM_LIMIT
    );
    assert!(
        recovery_wasm.len() <= WASM_LIMIT,
        "stark_recovery.wasm {} B > {} B limit",
        recovery_wasm.len(),
        WASM_LIMIT
    );
    let verifier_fp = count_wasm_fp_items(&verifier_wasm);
    let recovery_fp = count_wasm_fp_items(&recovery_wasm);
    assert_eq!(verifier_fp, 0, "stark_verifier.wasm has FP items");
    assert_eq!(recovery_fp, 0, "stark_recovery.wasm has FP items");

    let verifier_exports = list_wasm_func_exports(&verifier_wasm);
    assert_eq!(
        verifier_exports,
        vec![String::from("verify_full")],
        "production stark_verifier.wasm must export ONLY verify_full, got {verifier_exports:?}"
    );

    let f = load_honest_fixture();
    let pk_arr = hex_arr::<32>(&f.ed25519_pubkey_hex);
    let sc_arr = hex_arr::<32>(&f.scalar_hex);
    let ml_pk_arr = hex_arr::<1312>(&f.ml_dsa_pubkey_hex);
    let ml_sig_arr = hex_arr::<2420>(&f.ml_dsa_signature_hex);
    let journal_vec = hex::decode(&f.journal_hex).unwrap();
    let proof_vec = hex::decode(&f.proof_hex).unwrap();

    let tx_bytes = estimate_register_recovery_tx_xdr_bytes(
        &pk_arr,
        &sc_arr,
        &ml_pk_arr,
        &ml_sig_arr,
        &journal_vec,
        &proof_vec,
    );
    assert!(
        tx_bytes <= TX_SIZE_LIMIT,
        "estimated register_recovery TX {} B > {} B limit",
        tx_bytes,
        TX_SIZE_LIMIT
    );

    // 1. Honest cross-contract `register_recovery` under DEFAULT Soroban Protocol 30 limits (`Env::default()`)
    let env = Env::default();
    let verifier_id = env.register(verifier_wasm.as_slice(), ());
    let recovery_addr = Address::from_str(&env, TEST_RECOVERY_ADDR);
    let net_id = BytesN::from_array(&env, &stellar_network_id(TESTNET_PASSPHRASE));
    env.register_at(
        &recovery_addr,
        recovery_wasm.as_slice(),
        (verifier_id.clone(), net_id),
    );

    let args: soroban_sdk::Vec<Val> = (
        BytesN::from_array(&env, &pk_arr),
        BytesN::from_array(&env, &sc_arr),
        BytesN::from_array(&env, &ml_pk_arr),
        BytesN::from_array(&env, &ml_sig_arr),
        Bytes::from_slice(&env, &journal_vec),
        Bytes::from_slice(&env, &proof_vec),
    )
        .into_val(&env);

    let call_res = env.try_invoke_contract::<crate::RecoveryRecord, soroban_sdk::InvokeError>(
        &recovery_addr,
        &Symbol::new(&env, "register_recovery"),
        args,
    );
    let record = call_res
        .expect("real WASM register_recovery must succeed under default Soroban limits")
        .expect("decode RecoveryRecord");
    let cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let mem = env.cost_estimate().budget().memory_bytes_cost();

    assert_eq!(record.nonce, 0);
    assert!(cpu <= CPU_LIMIT, "CPU {cpu} > {CPU_LIMIT}");
    assert!(mem <= MEM_LIMIT, "MEM {mem} > {MEM_LIMIT}");

    // 2. Real WASM `verify_bound_signature` passes (fresh invocation budget via separate Env or post-register)
    let vbs_args: soroban_sdk::Vec<Val> = (
        BytesN::from_array(&env, &pk_arr),
        Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap()),
        BytesN::from_array(&env, &hex_arr::<2420>(&f.post_action_sig_hex)),
        Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap()),
    )
        .into_val(&env);
    let vbs_ok = env
        .try_invoke_contract::<bool, soroban_sdk::InvokeError>(
            &recovery_addr,
            &Symbol::new(&env, "verify_bound_signature"),
            vbs_args,
        )
        .expect("real WASM verify_bound_signature must pass")
        .expect("bool");
    let vbs_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let vbs_mem = env.cost_estimate().budget().memory_bytes_cost();
    assert!(vbs_ok);

    // 3. Real WASM rejects full-AIR forged Attack #1 and Attack #12 with Contract(2) (#2 InvalidZkProof)
    for (label, raw) in [
        ("attack_01_sched", include_str!("../tests/fixtures/forged_attack_01_sched.json")),
        ("attack_12_aux", include_str!("../tests/fixtures/forged_attack_12_aux.json")),
    ] {
        let env_atk = Env::default();
        let v_id = env_atk.register(verifier_wasm.as_slice(), ());
        let r_addr = Address::from_str(&env_atk, TEST_RECOVERY_ADDR);
        let n_id = BytesN::from_array(&env_atk, &stellar_network_id(TESTNET_PASSPHRASE));
        env_atk.register_at(&r_addr, recovery_wasm.as_slice(), (v_id, n_id));

        let ff = load_forged_fixture(raw);
        let f_args: soroban_sdk::Vec<Val> = (
            BytesN::from_array(&env_atk, &hex_arr::<32>(&ff.ed25519_pubkey_hex)),
            BytesN::from_array(&env_atk, &hex_arr::<32>(&ff.scalar_hex)),
            BytesN::from_array(&env_atk, &hex_arr::<1312>(&ff.ml_dsa_pubkey_hex)),
            BytesN::from_array(&env_atk, &hex_arr::<2420>(&ff.ml_dsa_signature_hex)),
            Bytes::from_slice(&env_atk, &hex::decode(&ff.journal_hex).unwrap()),
            Bytes::from_slice(&env_atk, &hex::decode(&ff.proof_hex).unwrap()),
        )
            .into_val(&env_atk);
        let f_res = env_atk.try_invoke_contract::<crate::RecoveryRecord, soroban_sdk::InvokeError>(
            &r_addr,
            &Symbol::new(&env_atk, "register_recovery"),
            f_args,
        );
        assert_eq!(
            f_res,
            Err(Ok(soroban_sdk::InvokeError::Contract(2))),
            "real WASM must reject {label} with Contract(2)"
        );
    }

    // 4. Real WASM rejects wrong public key (verifier ed25519_verify trap caught -> Contract(2))
    {
        let env_w = Env::default();
        let v_id = env_w.register(verifier_wasm.as_slice(), ());
        let r_addr = Address::from_str(&env_w, TEST_RECOVERY_ADDR);
        let n_id = BytesN::from_array(&env_w, &stellar_network_id(TESTNET_PASSPHRASE));
        env_w.register_at(&r_addr, recovery_wasm.as_slice(), (v_id, n_id));

        let other_seed = [0x77u8; 32];
        let other_pk = pq_recovery_core::derive_ed25519_pubkey_from_seed(&other_seed);
        let other_g = encode_stellar_g_address(&other_pk);
        let (ml_pk_obj, ml_sk_obj) = ml_dsa_44::KG::keygen_from_seed(&FIXTURE_ML_DSA_SEED);
        let ml_pk_b = ml_pk_obj.into_bytes();
        let ml_pk_h = hash_ml_dsa_pubkey(&ml_pk_b);
        let other_j = encode_journal_bytes(
            JOURNAL_VERSION,
            &other_pk,
            &other_g,
            &ml_pk_h,
            &stellar_network_id(TESTNET_PASSPHRASE),
            &stellar_registry_id(TEST_RECOVERY_ADDR),
            0,
        );
        let other_sig = ml_sk_obj
            .try_sign_with_seed(&[0x09u8; 32], &other_j, ML_DSA_44_CONTEXT)
            .unwrap();
        let w_args: soroban_sdk::Vec<Val> = (
            BytesN::from_array(&env_w, &other_pk),
            BytesN::from_array(&env_w, &sc_arr),
            BytesN::from_array(&env_w, &ml_pk_b),
            BytesN::from_array(&env_w, &other_sig),
            Bytes::from_slice(&env_w, &other_j),
            Bytes::from_slice(&env_w, &proof_vec),
        )
            .into_val(&env_w);
        let w_res = env_w.try_invoke_contract::<crate::RecoveryRecord, soroban_sdk::InvokeError>(
            &r_addr,
            &Symbol::new(&env_w, "register_recovery"),
            w_args,
        );
        assert_eq!(
            w_res,
            Err(Ok(soroban_sdk::InvokeError::Contract(2))),
            "real WASM must reject wrong public key with Contract(2)"
        );
    }

    // 5. Real WASM rejects legacy k96_b6_q13_p18 proof with Contract(2)
    {
        let env_leg = Env::default();
        let v_id = env_leg.register(verifier_wasm.as_slice(), ());
        let r_addr = Address::from_str(&env_leg, TEST_RECOVERY_ADDR);
        let n_id = BytesN::from_array(&env_leg, &stellar_network_id(TESTNET_PASSPHRASE));
        env_leg.register_at(&r_addr, recovery_wasm.as_slice(), (v_id, n_id));

        let leg: HonestFixture = serde_json::from_str(include_str!(
            "../tests/fixtures/legacy_k96_b6_q13_p18.json"
        ))
        .expect("valid legacy_k96_b6_q13_p18.json");
        assert_eq!(leg.proof_system, "s2-stark-k96-v1");
        let l_args: soroban_sdk::Vec<Val> = (
            BytesN::from_array(&env_leg, &hex_arr::<32>(&leg.ed25519_pubkey_hex)),
            BytesN::from_array(&env_leg, &hex_arr::<32>(&leg.scalar_hex)),
            BytesN::from_array(&env_leg, &hex_arr::<1312>(&leg.ml_dsa_pubkey_hex)),
            BytesN::from_array(&env_leg, &hex_arr::<2420>(&leg.ml_dsa_signature_hex)),
            Bytes::from_slice(&env_leg, &hex::decode(&leg.journal_hex).unwrap()),
            Bytes::from_slice(&env_leg, &hex::decode(&leg.proof_hex).unwrap()),
        )
            .into_val(&env_leg);
        let l_res = env_leg.try_invoke_contract::<crate::RecoveryRecord, soroban_sdk::InvokeError>(
            &r_addr,
            &Symbol::new(&env_leg, "register_recovery"),
            l_args,
        );
        assert_eq!(
            l_res,
            Err(Ok(soroban_sdk::InvokeError::Contract(2))),
            "real WASM must reject legacy k96_b6_q13_p18 proof with Contract(2)"
        );
    }

    std::println!("=== REAL WASM CROSS-CONTRACT MEASUREMENT (soroban-sdk 30.0.0) ===");
    std::println!(
        "stark_verifier.wasm: {} B ({:.1}% of {} B), fp_items={}, exports={:?}",
        verifier_wasm.len(),
        verifier_wasm.len() as f64 / WASM_LIMIT as f64 * 100.0,
        WASM_LIMIT,
        verifier_fp,
        verifier_exports
    );
    std::println!(
        "stark_recovery.wasm: {} B ({:.1}% of {} B), fp_items={}",
        recovery_wasm.len(),
        recovery_wasm.len() as f64 / WASM_LIMIT as f64 * 100.0,
        WASM_LIMIT,
        recovery_fp
    );
    std::println!(
        "register_recovery (2-contract WASM): CPU={} ({:.1}% of {}), MEM={} B ({:.1}% of {} B)",
        cpu,
        cpu as f64 / CPU_LIMIT as f64 * 100.0,
        CPU_LIMIT,
        mem,
        mem as f64 / MEM_LIMIT as f64 * 100.0,
        MEM_LIMIT
    );
    std::println!(
        "verify_bound_signature (WASM):       CPU={}, MEM={} B",
        vbs_cpu,
        vbs_mem
    );
    std::println!(
        "TX XDR estimate (proof={} B + scalar=32 B + ml_dsa_pk=1312 B + ml_dsa_sig=2420 B + journal=196 B): {} B ({:.1}% of {} B)",
        proof_vec.len(),
        tx_bytes,
        tx_bytes as f64 / TX_SIZE_LIMIT as f64 * 100.0,
        TX_SIZE_LIMIT
    );
}

/// The deployed `RecoveryPinContract` WASM reads its registry through `get_binding`, so it also
/// covers `StarkRecoveryContract`, whose `RecoveryRecord` has the same fields as Registry v2.
#[test]
fn test_recovery_pin_wasm_covers_stark_bindings() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target")
        .join("wasm-out");
    let pin_path = wasm_dir.join("recovery_pin.wasm");
    if !pin_path.exists() {
        if std::env::var("STARK_REQUIRE_WASM").is_ok() {
            panic!(
                "STARK_REQUIRE_WASM is set, but recovery_pin.wasm is missing at {}",
                wasm_dir.display()
            );
        }
        std::eprintln!(
            "Skipping Recovery Pin WASM test (fetch recovery_pin.wasm into {} first)",
            wasm_dir.display()
        );
        return;
    }
    let pin_wasm = fs::read(&pin_path).expect("read recovery_pin.wasm");

    let env = Env::default();
    let (_, recovery_addr, client) = deploy_pair(&env);
    let pin_id = env.register(pin_wasm.as_slice(), (recovery_addr.clone(),));

    let f = load_honest_fixture();
    let (pk, scalar, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &f);
    let msg = Bytes::from_slice(&env, &hex::decode(&f.post_action_msg_hex).unwrap());
    let ctx = Bytes::from_slice(&env, &hex::decode(&f.post_action_ctx_hex).unwrap());
    let sig = BytesN::from_array(&env, &hex_arr::<2420>(&f.post_action_sig_hex));

    // A unit-variant `PinStatus` is encoded as a one-element vector holding its name.
    let status = || {
        env.invoke_contract::<soroban_sdk::Vec<Symbol>>(
            &pin_id,
            &Symbol::new(&env, "status"),
            (pk.clone(),).into_val(&env),
        )
    };
    let expect_status = |name: &str| soroban_sdk::vec![&env, Symbol::new(&env, name)];
    let verify_pinned = || {
        env.try_invoke_contract::<bool, soroban_sdk::InvokeError>(
            &pin_id,
            &Symbol::new(&env, "verify_pinned_signature"),
            (pk.clone(), msg.clone(), sig.clone(), ctx.clone()).into_val(&env),
        )
    };

    // 1. Nonce-0 STARK binding -> pin -> Pinned
    let record = client.register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(record.nonce, 0);
    assert_eq!(status(), expect_status("Unpinned"));
    let _: Val = env.invoke_contract(
        &pin_id,
        &Symbol::new(&env, "pin"),
        (pk.clone(),).into_val(&env),
    );
    assert_eq!(status(), expect_status("Pinned"));

    // 2. The bound key can sign through the pin
    assert_eq!(verify_pinned(), Ok(Ok(true)));

    // 3. A different ML-DSA key at nonce 1 (as after a second seed proof) -> Rebound, #6
    let (other_pk, _) = ml_dsa_44::KG::keygen_from_seed(&[0x22u8; 32]);
    let other_pk = other_pk.into_bytes();
    let rebound = crate::RecoveryRecord {
        ml_dsa_pubkey: BytesN::from_array(&env, &other_pk),
        ml_dsa_pubkey_hash: BytesN::from_array(&env, &hash_ml_dsa_pubkey(&other_pk)),
        nonce: 1,
        ..record.clone()
    };
    assert_ne!(rebound.ml_dsa_pubkey_hash, record.ml_dsa_pubkey_hash);
    env.as_contract(&recovery_addr, || {
        env.storage()
            .persistent()
            .set(&crate::DataKey::Binding(pk.clone()), &rebound);
    });
    assert_eq!(client.get_binding(&pk), Some(rebound));
    assert_eq!(status(), expect_status("Rebound"));
    assert_eq!(
        verify_pinned(),
        Err(Ok(soroban_sdk::InvokeError::Contract(6)))
    );
}

#[test]
fn test_legacy_k96_b6_q13_p18_proof_rejected_error_2() {
    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let raw = include_str!("../tests/fixtures/legacy_k96_b6_q13_p18.json");
    let leg: HonestFixture = serde_json::from_str(raw).expect("valid legacy_k96_b6_q13_p18.json");
    assert_eq!(leg.proof_system, "s2-stark-k96-v1");
    let (pk, scalar, ml_pk, ml_sig, journal, proof) = fixture_args(&env, &leg);

    let res = client.try_register_recovery(&pk, &scalar, &ml_pk, &ml_sig, &journal, &proof);
    assert_eq!(
        res,
        Err(Ok(RegistryError::InvalidZkProof)),
        "legacy k96_b6_q13_p18 proof must be rejected with #2 (InvalidZkProof)"
    );
}

#[test]
fn test_proof_200_random_byte_flips_all_return_error_2() {
    // Recorded deterministic PRNG seed (SplitMix64) for reproducible 200 random 1-byte flip test.
    const RANDOM_FLIP_SEED: u64 = 0x5EED_1B22_2026_0001;
    const NUM_FLIPS: usize = 200;

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    let f = load_honest_fixture();
    let orig_proof = hex::decode(&f.proof_hex).unwrap();
    let proof_len = orig_proof.len();

    let mut state = RANDOM_FLIP_SEED;
    let mut used = std::collections::BTreeSet::new();
    let mut positions = std::vec::Vec::with_capacity(NUM_FLIPS);
    while positions.len() < NUM_FLIPS {
        let pos = (splitmix64(&mut state) as usize) % proof_len;
        if used.insert(pos) {
            let mask = ((splitmix64(&mut state) % 255) + 1) as u8;
            positions.push((pos, mask));
        }
    }

    let env = Env::default();
    let (_, _, client) = deploy_pair(&env);
    let (pk, scalar, ml_pk, ml_sig, journal, _) = fixture_args(&env, &f);

    for (idx, &(pos, mask)) in positions.iter().enumerate() {
        let mut bad_proof = orig_proof.clone();
        bad_proof[pos] ^= mask;
        let res = client.try_register_recovery(
            &pk,
            &scalar,
            &ml_pk,
            &ml_sig,
            &journal,
            &Bytes::from_slice(&env, &bad_proof),
        );
        assert_eq!(
            res,
            Err(Ok(RegistryError::InvalidZkProof)),
            "flip #{idx} at byte {pos} (xor 0x{mask:02x}) was not rejected with #2"
        );
    }
    std::println!(
        "200 random 1-byte proof flips (seed=0x{RANDOM_FLIP_SEED:016x}, proof_len={proof_len}): {NUM_FLIPS}/{NUM_FLIPS} rejected with #2"
    );
}
