//! Dormouse Scalar-Hiding S-two Circle STARK Prover (`dormouse-stark-hidden-prover`).
//!
//! Proves `encode(clamp(SHA-512(seed)[0..32]) * B) == ed25519_pubkey` bound to a 32-byte
//! `context = SHA-256(canonical 196-byte journal)` WITHOUT revealing `seed` or `scalar`.
//!
//! Hiding note: Every proof masks all free cells and `rho` columns with fresh uniform M31
//! randomness from the OS CSPRNG (`getrandom`). Hiding is tested empirically (B.1–B.5), but
//! there is no formal zero-knowledge proof and no independent cryptographic review.
//! Use ONLY with disposable Testnet accounts; Mainnet passphrases are refused.

mod air_component;
mod trace_gen;

#[cfg(test)]
mod blinding_tests;
#[cfg(test)]
mod circuit_tests;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use pq_recovery_core::{
    ML_DSA_44_CONTEXT, RecoveryGuestInput, compute_recovery_journal, decode_stellar_g_address,
    decode_stellar_secret_seed, hash_ml_dsa_pubkey, stellar_network_id, stellar_registry_id,
};
use serde::{Deserialize, Serialize};
use stark_hidden_air::constraints::ConstraintMask;
use stark_hidden_air::params::{CIRCUIT_CONSTANTS_DIGEST, DOMAIN_TAG_V2};

use crate::air_component::{
    pinned_pcs_config_v2, precompute_public_polys, prove_hidden_trace, verify_hidden_proof_bytes,
};
use crate::trace_gen::generate_trace;

pub const PROOF_SYSTEM_ID: &str = "s2-stark-hidden-b8_q21_p20_f3_l4-v2";
const KEY_FILE_FORMAT: &str = "dormouse-ml-dsa-44-key-v1";
const DEFAULT_ACTION_CONTEXT: &str = "stellar-pq-action-v1";
const KEY_FILE_WARNING: &str =
    "SECRET ML-DSA-44 RECOVERY KEY — NEVER SHARE OR COMMIT THIS FILE. Without this file the recovered account cannot sign.";

/// JSON request read from stdin (keeps raw Ed25519 seed out of CLI args, env vars, and logs).
#[derive(Deserialize)]
pub(crate) struct ProverRequest {
    /// 32-byte raw Ed25519 seed as 64-char hex OR Stellar `S...` 56-char secret seed.
    pub seed: String,
    pub network_passphrase: String,
    pub registry_address: String,
    pub nonce: u64,
    /// Path to create a new `.pq-key.json` file or load an existing one when `use_existing_pq_key = true`.
    pub pq_key_path: String,
    #[serde(default)]
    pub use_existing_pq_key: bool,
    /// Optional output path for the public recovery bundle JSON. If omitted or `"-"`, prints to stdout.
    #[serde(default)]
    pub out_path: Option<String>,
    /// Optional 32-byte deterministic ML-DSA-44 keygen seed hex (fixtures/tests only; default: OS CSPRNG).
    #[serde(default)]
    pub ml_dsa_keygen_seed_hex: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct StarkHiddenBenchmarks {
    pub stark_time_secs: f64,
    pub verify_native_ms: f64,
    pub proof_bytes: usize,
}

/// Public scalar-hiding STARK recovery bundle.
/// Contains NO Ed25519 seed, NO `scalar_hex`, and NO ML-DSA-44 secret seed.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct StarkHiddenRecoveryBundle {
    pub proof_system: String,
    pub stellar_g_address: String,
    pub ed25519_pubkey_hex: String,
    pub ml_dsa_pubkey_hex: String,
    pub ml_dsa_pubkey_hash_hex: String,
    pub ml_dsa_signature_hex: String,
    pub ml_dsa_context_hex: String,
    pub post_action_msg_hex: String,
    pub post_action_ctx_hex: String,
    pub post_action_sig_hex: String,
    pub proof_hex: String,
    pub journal_hex: String,
    pub journal_digest_hex: String,
    pub registry_address: String,
    pub registry_id_hex: String,
    pub network_passphrase: String,
    pub network_id_hex: String,
    pub nonce: u64,
    pub benchmarks: StarkHiddenBenchmarks,
}

/// Exact same `.pq-key.json` schema as `zkvm/host` and `stark/prover`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct MlDsaKeyFile {
    format: String,
    ml_dsa_seed_hex: String,
    ml_dsa_pubkey_hash_hex: String,
    stellar_g_address: String,
    registry_address: String,
    network_passphrase: String,
    nonce: u64,
    warning: String,
}

fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| anyhow!("OS CSPRNG getrandom failed: {e}"))
}

fn derive_clamped_scalar(seed: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha512};
    let digest = Sha512::digest(seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

/// Guard: reject any finished JSON payload that contains the raw seed or clamped scalar
/// in hex in either byte order (case-insensitive). Never prints the seed or scalar.
fn assert_no_secret_leak_in_json(label: &str, json: &str, seed: &[u8; 32]) -> Result<()> {
    let lower = json.to_ascii_lowercase();
    let scalar = derive_clamped_scalar(seed);
    let mut seed_rev = *seed;
    seed_rev.reverse();
    let mut scalar_rev = scalar;
    scalar_rev.reverse();

    for (kind, bytes) in [
        ("seed (normal byte order)", seed),
        ("seed (reversed byte order)", &seed_rev),
        ("clamped scalar (normal byte order)", &scalar),
        ("clamped scalar (reversed byte order)", &scalar_rev),
    ] {
        let needle = hex::encode(bytes);
        if lower.contains(&needle) {
            bail!("REFUSED: {kind} appeared in output JSON ({label})");
        }
    }
    Ok(())
}

fn parse_seed_input(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() == 56 && trimmed.starts_with('S') {
        decode_stellar_secret_seed(trimmed)
            .map_err(|e| anyhow!("Invalid Stellar S... secret seed: {e}"))
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).map_err(|_| anyhow!("Invalid hex Ed25519 seed"))?;
        bytes
            .try_into()
            .map_err(|_| anyhow!("Hex Ed25519 seed must be 32 bytes"))
    } else {
        bail!("Seed must be a 56-char Stellar S... StrKey or 64-char hex string");
    }
}

fn save_key_file(path: &Path, key_file: &MlDsaKeyFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create parent directory for PQ key file {}", path.display())
            })?;
        }
    }

    let payload = format!("{}\n", serde_json::to_string_pretty(key_file)?);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow!(
                "Refusing to overwrite existing PQ key file at {}. Choose a new path or pass use_existing_pq_key=true.",
                path.display()
            )
        } else {
            anyhow!("Failed to create PQ key file at {}: {e}", path.display())
        }
    })?;

    file.write_all(payload.as_bytes())
        .with_context(|| format!("Failed to write PQ key file at {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to flush PQ key file at {}", path.display()))?;
    Ok(())
}

fn load_and_verify_key_file(
    path: &Path,
) -> Result<(MlDsaKeyFile, ml_dsa_44::PublicKey, ml_dsa_44::PrivateKey, [u8; 32])> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read PQ key file at {}", path.display()))?;
    let key_file: MlDsaKeyFile = serde_json::from_str(&raw)
        .with_context(|| format!("Invalid JSON in PQ key file at {}", path.display()))?;

    if key_file.format != KEY_FILE_FORMAT {
        bail!(
            "Unsupported PQ key file format '{}'; expected '{}'",
            key_file.format,
            KEY_FILE_FORMAT
        );
    }

    let seed_vec = hex::decode(key_file.ml_dsa_seed_hex.trim())
        .map_err(|_| anyhow!("PQ key file contains invalid hex in ml_dsa_seed_hex"))?;
    if seed_vec.len() != 32 {
        bail!("PQ key file ml_dsa_seed_hex must decode to 32 bytes (got {})", seed_vec.len());
    }
    let mut ml_dsa_seed = [0u8; 32];
    ml_dsa_seed.copy_from_slice(&seed_vec);

    let expected_hash_vec = hex::decode(key_file.ml_dsa_pubkey_hash_hex.trim())
        .map_err(|_| anyhow!("PQ key file contains invalid hex in ml_dsa_pubkey_hash_hex"))?;
    if expected_hash_vec.len() != 32 {
        bail!(
            "PQ key file ml_dsa_pubkey_hash_hex must decode to 32 bytes (got {})",
            expected_hash_vec.len()
        );
    }

    let (pk_obj, sk_obj) = ml_dsa_44::KG::keygen_from_seed(&ml_dsa_seed);
    let pk_bytes = pk_obj.clone().into_bytes();
    let derived_hash = hash_ml_dsa_pubkey(&pk_bytes);
    if derived_hash.as_slice() != expected_hash_vec.as_slice() {
        bail!(
            "PQ key file integrity check failed: derived ML-DSA-44 public key hash ({}) does not match ml_dsa_pubkey_hash_hex ({})",
            hex::encode(derived_hash),
            key_file.ml_dsa_pubkey_hash_hex.trim()
        );
    }

    let ed25519_pubkey = decode_stellar_g_address(&key_file.stellar_g_address)
        .map_err(|e| anyhow!("Invalid stellar_g_address in PQ key file: {e}"))?;

    Ok((key_file, pk_obj, sk_obj, ed25519_pubkey))
}

pub(crate) fn run_prove_request(req: ProverRequest) -> Result<StarkHiddenRecoveryBundle> {
    if req.network_passphrase.contains("Public Global Stellar Network") {
        bail!(
            "REFUSED: Stellar Mainnet passphrase detected. This scalar-hiding STARK path has no formal ZK proof or independent review and is strictly for disposable Testnet accounts."
        );
    }

    let seed = parse_seed_input(&req.seed)?;
    let network_id = stellar_network_id(&req.network_passphrase);
    let registry_id = stellar_registry_id(&req.registry_address);

    // Derive ML-DSA-44 keypair (load existing or generate fresh + save BEFORE proving)
    let pq_key_path = Path::new(&req.pq_key_path);
    let (ml_dsa_pk_obj, ml_dsa_sk_obj, ml_dsa_pk_bytes, ml_dsa_pubkey_hash, existing_key_g) =
        if req.use_existing_pq_key {
            let (kf, pk_obj, sk_obj, _ed_pk) = load_and_verify_key_file(pq_key_path)?;
            let pk_bytes = pk_obj.clone().into_bytes();
            let pk_hash = hash_ml_dsa_pubkey(&pk_bytes);
            (pk_obj, sk_obj, pk_bytes, pk_hash, Some(kf.stellar_g_address))
        } else {
            let mut ml_dsa_seed = [0u8; 32];
            if let Some(hex_seed) = &req.ml_dsa_keygen_seed_hex {
                let decoded = hex::decode(hex_seed.trim())
                    .map_err(|_| anyhow!("ml_dsa_keygen_seed_hex must be 64 hex chars"))?;
                if decoded.len() != 32 {
                    bail!("ml_dsa_keygen_seed_hex must decode to 32 bytes");
                }
                ml_dsa_seed.copy_from_slice(&decoded);
            } else {
                fill_os_random(&mut ml_dsa_seed)?;
            }
            let (pk_obj, sk_obj) = ml_dsa_44::KG::keygen_from_seed(&ml_dsa_seed);
            let pk_bytes = pk_obj.clone().into_bytes();
            let pk_hash = hash_ml_dsa_pubkey(&pk_bytes);

            let input_tmp = RecoveryGuestInput {
                seed,
                ml_dsa_pubkey_hash: pk_hash,
                network_id,
                registry_id,
                nonce: req.nonce,
            };
            let journal_tmp = compute_recovery_journal(&input_tmp);
            let key_file = MlDsaKeyFile {
                format: KEY_FILE_FORMAT.to_string(),
                ml_dsa_seed_hex: hex::encode(ml_dsa_seed),
                ml_dsa_pubkey_hash_hex: hex::encode(pk_hash),
                stellar_g_address: journal_tmp.g_address_str().to_string(),
                registry_address: req.registry_address.clone(),
                network_passphrase: req.network_passphrase.clone(),
                nonce: req.nonce,
                warning: KEY_FILE_WARNING.to_string(),
            };
            save_key_file(pq_key_path, &key_file)?;
            eprintln!("Saved secret ML-DSA-44 key file to {}", pq_key_path.display());
            (pk_obj, sk_obj, pk_bytes, pk_hash, None)
        };

    let input = RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash,
        network_id,
        registry_id,
        nonce: req.nonce,
    };
    let journal = compute_recovery_journal(&input);
    let journal_bytes = journal.to_bytes();
    let journal_digest = journal.digest();

    if let Some(key_g) = existing_key_g {
        if key_g != journal.g_address_str() {
            bail!(
                "Existing PQ key file is for {}, but provided seed derives {}",
                key_g,
                journal.g_address_str()
            );
        }
    }

    // Sign canonical 196-byte journal under FIPS 204 context ML_DSA_44_CONTEXT
    let mut sign_rnd = [0u8; 32];
    fill_os_random(&mut sign_rnd)?;
    let ml_dsa_sig = ml_dsa_sk_obj
        .try_sign_with_seed(&sign_rnd, &journal_bytes, ML_DSA_44_CONTEXT)
        .map_err(|e| anyhow!("ML-DSA-44 challenge signing failed: {e}"))?;
    if !ml_dsa_pk_obj.verify(&journal_bytes, &ml_dsa_sig, ML_DSA_44_CONTEXT) {
        bail!("Local ML-DSA-44 challenge signature self-verification failed");
    }

    // Sign sample post-recovery action for `verify_bound_signature`
    let post_action_msg = format!(
        "stellar-pq-recovery:verify-bound-control:{}:nonce={}",
        journal.g_address_str(),
        req.nonce
    );
    let post_action_ctx = DEFAULT_ACTION_CONTEXT.as_bytes();
    let mut action_rnd = [0u8; 32];
    fill_os_random(&mut action_rnd)?;
    let post_action_sig = ml_dsa_sk_obj
        .try_sign_with_seed(&action_rnd, post_action_msg.as_bytes(), post_action_ctx)
        .map_err(|e| anyhow!("ML-DSA-44 post-action signing failed: {e}"))?;
    if !ml_dsa_pk_obj.verify(post_action_msg.as_bytes(), &post_action_sig, post_action_ctx) {
        bail!("Local ML-DSA-44 post-action signature self-verification failed");
    }

    // Generate blinded scalar-hiding S-two Circle STARK proof (mandatory OS CSPRNG blinding)
    let public_polys = precompute_public_polys();
    let (trace, trace_pk) = generate_trace(&seed, true);
    if trace_pk != journal.ed25519_pubkey {
        bail!("Internal mismatch: trace pubkey != journal Ed25519 pubkey");
    }
    let cfg = pinned_pcs_config_v2();
    let (_proof, proof_bytes, stark_secs) = prove_hidden_trace(
        &trace,
        &journal.ed25519_pubkey,
        &journal_digest,
        cfg,
        ConstraintMask::ALL,
        &public_polys,
    )?;
    let verify_ms = verify_hidden_proof_bytes(
        &proof_bytes,
        &journal.ed25519_pubkey,
        &journal_digest,
        cfg,
        &public_polys,
    )?;

    eprintln!(
        "[STARK-HIDDEN] G={} proof_system={} proof_bytes={} prove_secs={:.3} verify_native_ms={:.2}",
        journal.g_address_str(),
        PROOF_SYSTEM_ID,
        proof_bytes.len(),
        stark_secs,
        verify_ms
    );

    let bundle = StarkHiddenRecoveryBundle {
        proof_system: PROOF_SYSTEM_ID.to_string(),
        stellar_g_address: journal.g_address_str().to_string(),
        ed25519_pubkey_hex: hex::encode(journal.ed25519_pubkey),
        ml_dsa_pubkey_hex: hex::encode(ml_dsa_pk_bytes),
        ml_dsa_pubkey_hash_hex: hex::encode(ml_dsa_pubkey_hash),
        ml_dsa_signature_hex: hex::encode(ml_dsa_sig),
        ml_dsa_context_hex: hex::encode(ML_DSA_44_CONTEXT),
        post_action_msg_hex: hex::encode(post_action_msg.as_bytes()),
        post_action_ctx_hex: hex::encode(post_action_ctx),
        post_action_sig_hex: hex::encode(post_action_sig),
        proof_hex: hex::encode(&proof_bytes),
        journal_hex: hex::encode(journal_bytes),
        journal_digest_hex: hex::encode(journal_digest),
        registry_address: req.registry_address,
        registry_id_hex: hex::encode(registry_id),
        network_passphrase: req.network_passphrase,
        network_id_hex: hex::encode(network_id),
        nonce: req.nonce,
        benchmarks: StarkHiddenBenchmarks {
            stark_time_secs: stark_secs,
            verify_native_ms: verify_ms,
            proof_bytes: proof_bytes.len(),
        },
    };
    assert_no_secret_leak_in_json("run_prove_request", &serde_json::to_string(&bundle)?, &seed)?;
    Ok(bundle)
}

/// Generate real Gate 3 test fixtures (10 random honest proofs + forged proofs with a disabled
/// constraint group + deterministic nonce-0/1 proofs) for `stark/hidden/recovery` WASM tests.
fn generate_step5_fixtures(out_dir: &Path, registry_address: &str) -> Result<()> {
    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    std::fs::create_dir_all(out_dir)?;
    let public_polys = precompute_public_polys();
    let cfg = pinned_pcs_config_v2();
    let network_passphrase = "Test SDF Network ; September 2015";
    let network_id = stellar_network_id(network_passphrase);
    let registry_id = stellar_registry_id(registry_address);

    // 1. 10 real proofs from 10 random seeds (for Gate 3 10-proof WASM benchmark)
    let mut rng = StdRng::from_os_rng();
    for i in 0..10usize {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut ml_seed = [0u8; 32];
        rng.fill_bytes(&mut ml_seed);
        let (ml_pk, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&ml_seed);
        let ml_pk_bytes = ml_pk.clone().into_bytes();
        let ml_pk_hash = hash_ml_dsa_pubkey(&ml_pk_bytes);

        let input = RecoveryGuestInput {
            seed,
            ml_dsa_pubkey_hash: ml_pk_hash,
            network_id,
            registry_id,
            nonce: 0,
        };
        let journal = compute_recovery_journal(&input);
        let journal_bytes = journal.to_bytes();
        let journal_digest = journal.digest();

        let mut sign_rnd = [0u8; 32];
        fill_os_random(&mut sign_rnd)?;
        let ml_sig = ml_sk
            .try_sign_with_seed(&sign_rnd, &journal_bytes, ML_DSA_44_CONTEXT)
            .map_err(|e| anyhow!("ML-DSA sign failed: {e}"))?;

        let post_msg = format!(
            "stellar-pq-recovery:verify-bound-control:{}:nonce=0",
            journal.g_address_str()
        );
        let mut action_rnd = [0u8; 32];
        fill_os_random(&mut action_rnd)?;
        let post_sig = ml_sk
            .try_sign_with_seed(&action_rnd, post_msg.as_bytes(), DEFAULT_ACTION_CONTEXT.as_bytes())
            .map_err(|e| anyhow!("ML-DSA post-action sign failed: {e}"))?;

        let (trace, pk) = generate_trace(&seed, true);
        assert_eq!(pk, journal.ed25519_pubkey);
        let (_proof, proof_bytes, prove_secs) = prove_hidden_trace(
            &trace,
            &pk,
            &journal_digest,
            cfg,
            ConstraintMask::ALL,
            &public_polys,
        )?;
        let verif_ms = verify_hidden_proof_bytes(&proof_bytes, &pk, &journal_digest, cfg, &public_polys)?;

        let bundle = StarkHiddenRecoveryBundle {
            proof_system: PROOF_SYSTEM_ID.to_string(),
            stellar_g_address: journal.g_address_str().to_string(),
            ed25519_pubkey_hex: hex::encode(journal.ed25519_pubkey),
            ml_dsa_pubkey_hex: hex::encode(ml_pk_bytes),
            ml_dsa_pubkey_hash_hex: hex::encode(ml_pk_hash),
            ml_dsa_signature_hex: hex::encode(ml_sig),
            ml_dsa_context_hex: hex::encode(ML_DSA_44_CONTEXT),
            post_action_msg_hex: hex::encode(post_msg.as_bytes()),
            post_action_ctx_hex: hex::encode(DEFAULT_ACTION_CONTEXT.as_bytes()),
            post_action_sig_hex: hex::encode(post_sig),
            proof_hex: hex::encode(&proof_bytes),
            journal_hex: hex::encode(journal_bytes),
            journal_digest_hex: hex::encode(journal_digest),
            registry_address: registry_address.to_string(),
            registry_id_hex: hex::encode(registry_id),
            network_passphrase: network_passphrase.to_string(),
            network_id_hex: hex::encode(network_id),
            nonce: 0,
            benchmarks: StarkHiddenBenchmarks {
                stark_time_secs: prove_secs,
                verify_native_ms: verif_ms,
                proof_bytes: proof_bytes.len(),
            },
        };
        let json_str = serde_json::to_string(&bundle)?;
        assert_no_secret_leak_in_json(&format!("honest_{i}.json"), &json_str, &seed)?;
        std::fs::write(out_dir.join(format!("honest_{i}.json")), &json_str)?;

        // Also generate a nonce=1 bundle AND a pow_bits=16 negative fixture for seed 0
        if i == 0 {
            let mut ml_seed1 = [0u8; 32];
            rng.fill_bytes(&mut ml_seed1);
            let (ml_pk1, ml_sk1) = ml_dsa_44::KG::keygen_from_seed(&ml_seed1);
            let ml_pk1_bytes = ml_pk1.clone().into_bytes();
            let ml_pk1_hash = hash_ml_dsa_pubkey(&ml_pk1_bytes);
            let input1 = RecoveryGuestInput {
                seed,
                ml_dsa_pubkey_hash: ml_pk1_hash,
                network_id,
                registry_id,
                nonce: 1,
            };
            let j1 = compute_recovery_journal(&input1);
            let j1_bytes = j1.to_bytes();
            let j1_digest = j1.digest();
            let mut sr1 = [0u8; 32];
            fill_os_random(&mut sr1)?;
            let sig1 = ml_sk1
                .try_sign_with_seed(&sr1, &j1_bytes, ML_DSA_44_CONTEXT)
                .map_err(|e| anyhow!("ML-DSA sign failed: {e}"))?;
            let pm1 = format!(
                "stellar-pq-recovery:verify-bound-control:{}:nonce=1",
                j1.g_address_str()
            );
            let mut ar1 = [0u8; 32];
            fill_os_random(&mut ar1)?;
            let ps1 = ml_sk1
                .try_sign_with_seed(&ar1, pm1.as_bytes(), DEFAULT_ACTION_CONTEXT.as_bytes())
                .map_err(|e| anyhow!("ML-DSA post-action sign failed: {e}"))?;
            let (tr1, pk1) = generate_trace(&seed, true);
            let (_p1, pb1, t1) =
                prove_hidden_trace(&tr1, &pk1, &j1_digest, cfg, ConstraintMask::ALL, &public_polys)?;
            let v1 = verify_hidden_proof_bytes(&pb1, &pk1, &j1_digest, cfg, &public_polys)?;
            let b1 = StarkHiddenRecoveryBundle {
                proof_system: PROOF_SYSTEM_ID.to_string(),
                stellar_g_address: j1.g_address_str().to_string(),
                ed25519_pubkey_hex: hex::encode(j1.ed25519_pubkey),
                ml_dsa_pubkey_hex: hex::encode(ml_pk1_bytes),
                ml_dsa_pubkey_hash_hex: hex::encode(ml_pk1_hash),
                ml_dsa_signature_hex: hex::encode(sig1),
                ml_dsa_context_hex: hex::encode(ML_DSA_44_CONTEXT),
                post_action_msg_hex: hex::encode(pm1.as_bytes()),
                post_action_ctx_hex: hex::encode(DEFAULT_ACTION_CONTEXT.as_bytes()),
                post_action_sig_hex: hex::encode(ps1),
                proof_hex: hex::encode(&pb1),
                journal_hex: hex::encode(j1_bytes),
                journal_digest_hex: hex::encode(j1_digest),
                registry_address: registry_address.to_string(),
                registry_id_hex: hex::encode(registry_id),
                network_passphrase: network_passphrase.to_string(),
                network_id_hex: hex::encode(network_id),
                nonce: 1,
                benchmarks: StarkHiddenBenchmarks {
                    stark_time_secs: t1,
                    verify_native_ms: v1,
                    proof_bytes: pb1.len(),
                },
            };
            let b1_json = serde_json::to_string(&b1)?;
            assert_no_secret_leak_in_json("honest_0_nonce1.json", &b1_json, &seed)?;
            std::fs::write(out_dir.join("honest_0_nonce1.json"), &b1_json)?;

            // Negative fixture: valid proof with only 16 bits of grinding (pow_bits=16) for honest_0's journal
            let mut pow16_cfg = cfg;
            pow16_cfg.pow_bits = 16;
            let (tr_p16, pk_p16) = generate_trace(&seed, true);
            let (_pp16, pb_p16, _) = prove_hidden_trace(
                &tr_p16,
                &pk_p16,
                &journal_digest,
                pow16_cfg,
                ConstraintMask::ALL,
                &public_polys,
            )?;
            assert!(
                verify_hidden_proof_bytes(&pb_p16, &pk_p16, &journal_digest, cfg, &public_polys)
                    .is_err(),
                "pow_bits=16 proof MUST fail pow_bits=20 verifier"
            );
            let mut b_p16 = bundle.clone();
            b_p16.proof_hex = hex::encode(&pb_p16);
            b_p16.benchmarks.proof_bytes = pb_p16.len();
            let p16_json = serde_json::to_string(&b_p16)?;
            assert_no_secret_leak_in_json("forged_pow16.json", &p16_json, &seed)?;
            std::fs::write(out_dir.join("forged_pow16.json"), &p16_json)?;
            eprintln!("[FIXTURE] forged_pow16.json -> {} B (rejected by pow_bits=20 verifier)", pb_p16.len());
        }
        eprintln!("[FIXTURE] honest_{i}.json -> {} B ({prove_secs:.2}s)", proof_bytes.len());
    }

    // 2. Forged proofs from Step 3 (generated with a single disabled constraint group) -> MUST FAIL full verifier!
    let rfc_seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let forged_cases: [(&str, &str); 3] = [
        ("forged_flipped_sign", "final_canon"),
        ("forged_changed_pad", "sha_pad"),
        ("forged_wrong_digit_sign", "digit_recode"),
    ];
    for (fname, disabled_group) in forged_cases {
        let (mut trace, mut pk) = generate_trace(&rfc_seed, true);
        match fname {
            "forged_flipped_sign" => {
                pk[31] ^= 0x80;
            }
            "forged_changed_pad" => {
                let mut w = [0u64; 80];
                for i in 0..4 {
                    w[i] = u64::from_be_bytes(rfc_seed[i * 8..(i + 1) * 8].try_into().unwrap());
                }
                w[4] = 0x8000_0000_0000_0000u64;
                w[5] = 1u64; // corrupted padding word
                w[15] = 256u64;
                let (mut t, p) = crate::trace_gen::generate_trace_from_sha_inputs(
                    stark_hidden_air::sha512_consts::SHA512_IV,
                    &mut w,
                    true,
                );
                crate::trace_gen::apply_blinding(&mut t);
                trace = t;
                pk = p;
            }
            "forged_wrong_digit_sign" => {
                // Swap pos <-> neg on window 1 row 100 (violates digit_recode, passes without it)
                // Simpler: mutate dc_next on row 100 and prove without digit_recode
                trace[stark_hidden_air::params::COL_DC][100] ^= 1;
            }
            _ => unreachable!(),
        }
        let ctx = *b"dormouse-forged-fixture-test-v02";
        let weak_mask = ConstraintMask::without(disabled_group);
        let (_fp, fbytes, _) =
            prove_hidden_trace(&trace, &pk, &ctx, cfg, weak_mask, &public_polys)?;
        assert!(
            verify_hidden_proof_bytes(&fbytes, &pk, &ctx, cfg, &public_polys).is_err(),
            "forged proof {fname} MUST fail full verifier!"
        );
        let obj = serde_json::json!({
            "name": fname,
            "disabled_group": disabled_group,
            "ed25519_pubkey_hex": hex::encode(pk),
            "context_hex": hex::encode(ctx),
            "proof_hex": hex::encode(&fbytes),
        });
        let f_json = serde_json::to_string(&obj)?;
        assert_no_secret_leak_in_json(&format!("{fname}.json"), &f_json, &rfc_seed)?;
        std::fs::write(out_dir.join(format!("{fname}.json")), &f_json)?;
        eprintln!("[FIXTURE] {fname}.json (disabled={disabled_group}) -> {} B (rejected by full verifier)", fbytes.len());
    }

    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--print-config") {
        println!("PROOF_SYSTEM={PROOF_SYSTEM_ID}");
        println!(
            "DOMAIN_TAG={}",
            std::str::from_utf8(&DOMAIN_TAG_V2).expect("ASCII domain tag")
        );
        println!("CIRCUIT_CONSTANTS_DIGEST={}", hex::encode(CIRCUIT_CONSTANTS_DIGEST));
        return Ok(());
    }
    if let Some(pos) = args.iter().position(|a| a == "--gen-step5-fixtures") {
        let out_dir = PathBuf::from(
            args.get(pos + 1)
                .ok_or_else(|| anyhow!("--gen-step5-fixtures requires <out_dir> <registry_addr>"))?,
        );
        let reg_addr = args
            .get(pos + 2)
            .ok_or_else(|| anyhow!("--gen-step5-fixtures requires <out_dir> <registry_addr>"))?;
        return generate_step5_fixtures(&out_dir, reg_addr);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "Usage: dormouse-stark-hidden-prover [--print-config]\n\
             Reads JSON request from stdin (NEVER pass seeds via CLI args).\n\
             Output bundle contains NO scalar_hex and NO secret fields.\n\
             NOTE: Hiding is empirically tested (B.1-B.5), with no formal ZK proof or independent review.\n\
             Strictly for disposable Testnet accounts."
        );
        return Ok(());
    }

    let mut stdin_buf = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin_buf)
        .context("Failed to read JSON request from stdin")?;
    let req: ProverRequest =
        serde_json::from_str(&stdin_buf).context("Invalid JSON request on stdin")?;
    let out_path = req.out_path.clone();

    let bundle = run_prove_request(req)?;
    let out_json = format!("{}\n", serde_json::to_string_pretty(&bundle)?);

    match out_path.as_deref() {
        Some(p) if !p.is_empty() && p != "-" => {
            if let Some(parent) = Path::new(p).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(p, out_json.as_bytes())
                .with_context(|| format!("Failed to write recovery bundle to {p}"))?;
            eprintln!("Wrote public scalar-hiding STARK recovery bundle to {p}");
        }
        _ => {
            std::io::stdout().write_all(out_json.as_bytes())?;
            std::io::stdout().flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use stark_hidden_air::generate_public_columns_natural;
    use stark_hidden_air::params::N_PUBLIC_COLS;
    use stwo::core::channel::{Channel, Keccak256Channel};
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;

    use crate::air_component::{eval_public_columns_sparse, natural_cols_to_circle_evals};

    #[test]
    fn test_secret_leak_guard_detects_seed_and_scalar_both_byte_orders() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let scalar = crate::derive_clamped_scalar(&seed);
        let mut seed_rev = seed;
        seed_rev.reverse();
        let mut scalar_rev = scalar;
        scalar_rev.reverse();

        assert!(crate::assert_no_secret_leak_in_json("clean", "{\"ok\":true}", &seed).is_ok());
        for leaked in [
            hex::encode(seed),
            hex::encode(seed_rev),
            hex::encode(scalar),
            hex::encode(scalar_rev),
        ] {
            let payload = format!("{{\"field\":\"{}\"}}", leaked);
            assert!(crate::assert_no_secret_leak_in_json("leak", &payload, &seed).is_err());
        }
    }

    #[test]
    fn test_sparse_lagrange_matches_stwo_interpolation_20_random_points() {
        let pub_cols = generate_public_columns_natural();
        assert_eq!(pub_cols.len(), N_PUBLIC_COLS);

        let evals = natural_cols_to_circle_evals(&pub_cols);
        let polys: Vec<_> = evals.into_iter().map(|e| e.interpolate()).collect();

        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0xD04A_0002u32, 0xCAFE_BABEu32]);
        for pt_idx in 0..20 {
            let z = CirclePoint::<SecureField>::get_random_point(&mut ch);
            let sparse = eval_public_columns_sparse(z);
            assert_eq!(sparse.len(), N_PUBLIC_COLS);
            for c in 0..N_PUBLIC_COLS {
                let stwo_val = polys[c].eval_at_point(z);
                assert_eq!(
                    sparse[c], stwo_val,
                    "sparse Lagrange mismatch at point #{pt_idx}, public col #{c}"
                );
            }
        }
    }
}
