use anyhow::{anyhow, bail, Context, Result};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use pq_recovery_core::{
    compute_recovery_journal, decode_stellar_g_address, decode_stellar_secret_seed,
    hash_ml_dsa_pubkey, stellar_network_id, stellar_registry_id, RecoveryGuestInput,
    ML_DSA_44_CONTEXT,
};
use rand::RngCore;
use risc0_zkvm::{compute_image_id, default_prover, Digest as Risc0Digest, ExecutorEnv, ProverOpts};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

const KEY_FILE_FORMAT: &str = "dormouse-ml-dsa-44-key-v1";
const DEFAULT_ACTION_CONTEXT: &str = "stellar-pq-action-v1";
const KEY_FILE_WARNING: &str =
    "SECRET ML-DSA-44 RECOVERY KEY — NEVER SHARE OR COMMIT THIS FILE. Without this file the recovered account cannot sign.";
const PINNED_GUEST_BIN: &[u8] = include_bytes!("../../artifacts/pq-recovery-guest.bin");
const EXPECTED_IMAGE_ID_HEX: &str =
    "2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8";

fn pinned_guest_image_id() -> Result<Risc0Digest> {
    let computed = compute_image_id(PINNED_GUEST_BIN)
        .context("Failed to compute RISC Zero IMAGE_ID from pinned zkvm/artifacts/pq-recovery-guest.bin")?;
    let computed_hex = hex::encode(computed.as_bytes());
    if computed_hex != EXPECTED_IMAGE_ID_HEX {
        bail!(
            "Pinned guest binary zkvm/artifacts/pq-recovery-guest.bin IMAGE_ID mismatch: computed {} != expected {}. Refusing to proceed.",
            computed_hex,
            EXPECTED_IMAGE_ID_HEX
        );
    }
    Ok(computed)
}

fn encode_groth16_seal(receipt: &risc0_zkvm::Receipt) -> Result<Vec<u8>> {
    let groth16 = receipt.inner.groth16()?;
    let selector = &groth16.verifier_parameters.as_bytes()[..4];
    let mut out = Vec::with_capacity(selector.len() + groth16.seal.len());
    out.extend_from_slice(selector);
    out.extend_from_slice(&groth16.seal);
    Ok(out)
}

#[derive(Serialize)]
struct Benchmarks {
    stark_time_secs: f64,
    groth16_wrap_time_secs: f64,
    total_time_secs: f64,
    segments: usize,
    user_cycles: u64,
    total_cycles: u64,
    stark_seal_bytes: usize,
    groth16_seal_bytes: usize,
}

/// Public recovery submission bundle (contains NO private Ed25519 seed or ML-DSA secret key).
#[derive(Serialize)]
struct RecoveryBundle {
    stellar_g_address: String,
    ed25519_pubkey_hex: String,
    ml_dsa_pubkey_hex: String,
    ml_dsa_pubkey_hash_hex: String,
    ml_dsa_signature_hex: String,
    ml_dsa_context_hex: String,
    post_action_msg_hex: String,
    post_action_ctx_hex: String,
    post_action_sig_hex: String,
    seal_hex: String,
    image_id_hex: String,
    journal_hex: String,
    journal_digest_hex: String,
    registry_address: String,
    registry_id_hex: String,
    network_passphrase: String,
    network_id_hex: String,
    nonce: u64,
    benchmarks: Benchmarks,
}

/// Private ML-DSA-44 key file persisted BEFORE proving so the owner retains control of the bound key.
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

/// Public signed post-recovery action payload (contains NO secret material).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct SignedActionOutput {
    stellar_g_address: String,
    ed25519_pubkey_hex: String,
    message_hex: String,
    context_hex: String,
    signature_hex: String,
}

/// Creates a new key file exclusively (`create_new(true)`), setting mode `0600` on Unix at creation.
/// Refuses to overwrite an existing file.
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
                "Refusing to overwrite existing PQ key file at {}. Choose a new path via PQ_KEY_OUT_PATH / --pq-key-out.",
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

/// Loads a saved `dormouse-ml-dsa-44-key-v1` file, rebuilds the ML-DSA-44 keypair from its seed,
/// and verifies that `SHA-256(ml_dsa_pubkey)` matches `ml_dsa_pubkey_hash_hex`.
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
        bail!(
            "PQ key file ml_dsa_seed_hex must decode to 32 bytes (got {})",
            seed_vec.len()
        );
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

/// Signs an arbitrary message under `context` using a saved PQ key file, verifies the signature
/// locally against the rebuilt ML-DSA-44 public key, and returns the public signed payload.
fn sign_action_with_key_file(
    key_path: &Path,
    message: &[u8],
    context: &[u8],
) -> Result<SignedActionOutput> {
    let (key_file, pk_obj, sk_obj, ed25519_pubkey) = load_and_verify_key_file(key_path)?;

    let mut sign_rnd = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut sign_rnd);
    let sig = sk_obj
        .try_sign_with_seed(&sign_rnd, message, context)
        .map_err(|e| anyhow!("ML-DSA-44 action signing failed: {e}"))?;

    if !pk_obj.verify(message, &sig, context) {
        bail!("Local ML-DSA-44 signature self-verification failed");
    }

    Ok(SignedActionOutput {
        stellar_g_address: key_file.stellar_g_address,
        ed25519_pubkey_hex: hex::encode(ed25519_pubkey),
        message_hex: hex::encode(message),
        context_hex: hex::encode(context),
        signature_hex: hex::encode(sig),
    })
}

fn run_sign_action_mode() -> Result<()> {
    let key_path_str = std::env::var("PQ_KEY_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("PQ_KEY_PATH env var is required in sign mode"))?;

    let msg_hex = std::env::var("SIGN_MESSAGE_HEX")
        .map_err(|_| anyhow!("SIGN_MESSAGE_HEX env var (hex-encoded message) is required in sign mode"))?;
    let message = hex::decode(msg_hex.trim())
        .map_err(|e| anyhow!("SIGN_MESSAGE_HEX is not valid hex: {e}"))?;

    let context_str = std::env::var("SIGN_CONTEXT")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ACTION_CONTEXT.to_string());

    let out_path = std::env::var("SIGN_OUT_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("SIGN_OUT_PATH env var is required in sign mode (use '-' for stdout)"))?;

    let signed = sign_action_with_key_file(Path::new(&key_path_str), &message, context_str.as_bytes())?;
    let json = format!("{}\n", serde_json::to_string_pretty(&signed)?);

    if out_path == "-" {
        print!("{json}");
    } else {
        let out = Path::new(&out_path);
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(out, &json)?;
        eprintln!("Wrote public signed action to {}", out.display());
    }
    Ok(())
}

fn main() -> Result<()> {
    // Print IMAGE_ID mode (zero proving) for deterministic contract deployment
    if std::env::var("PRINT_IMAGE_ID_ONLY").as_deref() == Ok("1") {
        let image_id = pinned_guest_image_id()?;
        println!("IMAGE_ID_HEX={}", hex::encode(image_id.as_bytes()));
        return Ok(());
    }

    // Post-recovery sign mode (zero proving): signs a message using a saved ML-DSA-44 key file
    if std::env::var("SIGN_ACTION_MODE").as_deref() == Ok("1") {
        return run_sign_action_mode();
    }

    // Verify pinned guest binary IMAGE_ID BEFORE creating any ML-DSA-44 key file.
    let pinned_image_id = pinned_guest_image_id()?;

    // Require PQ_KEY_OUT_PATH BEFORE proving so the new ML-DSA-44 key can never be discarded.
    let pq_key_out_path = std::env::var("PQ_KEY_OUT_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "PQ_KEY_OUT_PATH env var is required. Refusing to prove without saving the new ML-DSA-44 key."
            )
        })?;

    let secret = std::env::var("STELLAR_TEST_SECRET")
        .map_err(|_| anyhow!("STELLAR_TEST_SECRET env var (Stellar S... seed) is required"))?;
    let seed = decode_stellar_secret_seed(&secret).map_err(|e| anyhow!(e))?;

    let network_passphrase = std::env::var("STELLAR_NETWORK_PASSPHRASE")
        .unwrap_or_else(|_| "Test SDF Network ; September 2015".to_string());
    let network_id = stellar_network_id(&network_passphrase);

    let registry_address = std::env::var("STELLAR_REGISTRY_ADDRESS")
        .map_err(|_| anyhow!("STELLAR_REGISTRY_ADDRESS env var (Soroban C... address) is required"))?;
    let registry_id = stellar_registry_id(&registry_address);

    let nonce: u64 = std::env::var("STELLAR_NONCE")
        .unwrap_or_else(|_| "0".to_string())
        .parse()?;

    let out_path = std::env::var("OUTPUT_BUNDLE_PATH")
        .unwrap_or_else(|_| "recovery-bundle.json".to_string());

    // Generate FIPS 204 ML-DSA-44 keypair (deterministic if ML_DSA_KEYGEN_SEED_HEX is set, else OsRng)
    let mut ml_dsa_seed = [0u8; 32];
    if let Ok(seed_hex) = std::env::var("ML_DSA_KEYGEN_SEED_HEX") {
        let decoded = hex::decode(seed_hex.trim())
            .map_err(|_| anyhow!("ML_DSA_KEYGEN_SEED_HEX must be valid hex (64 hex chars)"))?;
        if decoded.len() != 32 {
            return Err(anyhow!("ML_DSA_KEYGEN_SEED_HEX must be 32 bytes (64 hex chars)"));
        }
        ml_dsa_seed.copy_from_slice(&decoded);
    } else {
        rand::rngs::OsRng.fill_bytes(&mut ml_dsa_seed);
    }
    let (ml_dsa_pk_obj, ml_dsa_sk_obj) = ml_dsa_44::KG::keygen_from_seed(&ml_dsa_seed);
    let ml_dsa_pk_bytes = ml_dsa_pk_obj.into_bytes();
    let ml_dsa_pubkey_hash = hash_ml_dsa_pubkey(&ml_dsa_pk_bytes);

    let input = RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash,
        network_id,
        registry_id,
        nonce,
    };
    let expected = compute_recovery_journal(&input);
    let expected_bytes = expected.to_bytes();

    // Persist the ML-DSA-44 key file BEFORE starting STARK proving (refuses if file already exists).
    let key_file = MlDsaKeyFile {
        format: KEY_FILE_FORMAT.to_string(),
        ml_dsa_seed_hex: hex::encode(ml_dsa_seed),
        ml_dsa_pubkey_hash_hex: hex::encode(ml_dsa_pubkey_hash),
        stellar_g_address: expected.g_address_str().to_string(),
        registry_address: registry_address.clone(),
        network_passphrase: network_passphrase.clone(),
        nonce,
        warning: KEY_FILE_WARNING.to_string(),
    };
    save_key_file(Path::new(&pq_key_out_path), &key_file)?;
    println!("Saved secret ML-DSA-44 key file to {}", pq_key_out_path);

    // Sign the exact 196-byte canonical journal with ML-DSA-44 (proves key possession)
    let mut sign_rnd = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut sign_rnd);
    let ml_dsa_sig = ml_dsa_sk_obj
        .try_sign_with_seed(&sign_rnd, &expected_bytes, ML_DSA_44_CONTEXT)
        .map_err(|e| anyhow!("ML-DSA-44 challenge signing failed: {e}"))?;

    // Sign a sample post-recovery action so on-chain `verify_bound_signature` can be verified too
    let post_action_msg = format!(
        "stellar-pq-recovery:verify-bound-control:{}:nonce={}",
        expected.g_address_str(),
        nonce
    );
    let post_action_ctx = DEFAULT_ACTION_CONTEXT.as_bytes();
    let mut action_rnd = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut action_rnd);
    let post_action_sig = ml_dsa_sk_obj
        .try_sign_with_seed(&action_rnd, post_action_msg.as_bytes(), post_action_ctx)
        .map_err(|e| anyhow!("ML-DSA-44 post-action signing failed: {e}"))?;

    // 1) STARK (succinct) proof
    let env_stark = ExecutorEnv::builder().write(&input)?.build()?;
    let prover = default_prover();

    let t0 = Instant::now();
    let stark_info = prover.prove_with_opts(
        env_stark,
        PINNED_GUEST_BIN,
        &ProverOpts::succinct(),
    )?;
    let stark_elapsed = t0.elapsed();
    let stark_receipt = stark_info.receipt;
    stark_receipt.verify(pinned_image_id)?;
    assert_eq!(stark_receipt.journal.bytes, expected_bytes);

    let guest_g = std::str::from_utf8(&stark_receipt.journal.bytes[36..92])?;
    if let Ok(expected_sdk_g) = std::env::var("STELLAR_EXPECTED_PUBLIC") {
        assert_eq!(
            guest_g, expected_sdk_g,
            "Guest-derived G-address does not match stellar-sdk!"
        );
    }

    let stark_seal_bytes = stark_receipt
        .inner
        .succinct()
        .map(|s| s.seal_size())
        .unwrap_or(0);
    println!(
        "[STARK] G={} time_secs={:.2} segments={} user_cycles={} total_cycles={} seal_bytes={}",
        guest_g,
        stark_elapsed.as_secs_f64(),
        stark_info.stats.segments,
        stark_info.stats.user_cycles,
        stark_info.stats.total_cycles,
        stark_seal_bytes
    );

    // 2) Compress succinct STARK receipt -> Groth16 SNARK (Docker x86_64)
    let t1 = Instant::now();
    let g16_receipt = prover.compress(&ProverOpts::groth16(), &stark_receipt)?;
    let g16_wrap_elapsed = t1.elapsed();
    let total_elapsed = t0.elapsed();

    g16_receipt.verify(pinned_image_id)?;
    assert_eq!(g16_receipt.journal.bytes, expected_bytes);

    let seal = encode_groth16_seal(&g16_receipt)?;
    let journal_digest: [u8; 32] = Sha256::digest(&g16_receipt.journal.bytes).into();
    let image_id_hex = hex::encode(pinned_image_id.as_bytes());

    println!(
        "[GROTH16] wrap_time_secs={:.2} total_time_secs={:.2} seal_bytes={} journal_bytes={}",
        g16_wrap_elapsed.as_secs_f64(),
        total_elapsed.as_secs_f64(),
        seal.len(),
        g16_receipt.journal.bytes.len()
    );

    let bundle = RecoveryBundle {
        stellar_g_address: guest_g.to_string(),
        ed25519_pubkey_hex: hex::encode(expected.ed25519_pubkey),
        ml_dsa_pubkey_hex: hex::encode(ml_dsa_pk_bytes),
        ml_dsa_pubkey_hash_hex: hex::encode(ml_dsa_pubkey_hash),
        ml_dsa_signature_hex: hex::encode(ml_dsa_sig),
        ml_dsa_context_hex: hex::encode(ML_DSA_44_CONTEXT),
        post_action_msg_hex: hex::encode(post_action_msg.as_bytes()),
        post_action_ctx_hex: hex::encode(post_action_ctx),
        post_action_sig_hex: hex::encode(post_action_sig),
        seal_hex: hex::encode(&seal),
        image_id_hex,
        journal_hex: hex::encode(&g16_receipt.journal.bytes),
        journal_digest_hex: hex::encode(journal_digest),
        registry_address,
        registry_id_hex: hex::encode(registry_id),
        network_passphrase,
        network_id_hex: hex::encode(network_id),
        nonce,
        benchmarks: Benchmarks {
            stark_time_secs: stark_elapsed.as_secs_f64(),
            groth16_wrap_time_secs: g16_wrap_elapsed.as_secs_f64(),
            total_time_secs: total_elapsed.as_secs_f64(),
            segments: stark_info.stats.segments,
            user_cycles: stark_info.stats.user_cycles,
            total_cycles: stark_info.stats.total_cycles,
            stark_seal_bytes,
            groth16_seal_bytes: seal.len(),
        },
    };

    std::fs::write(&out_path, serde_json::to_string_pretty(&bundle)?)?;
    println!("Wrote public recovery bundle to {}", out_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_recovery_methods::PQ_RECOVERY_GUEST_ELF;
    use risc0_zkvm::default_executor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "dormouse-host-test-{}-{}-{}.pq-key.json",
            std::process::id(),
            label,
            n
        ))
    }

    fn sample_key_file(ml_dsa_seed: [u8; 32]) -> (MlDsaKeyFile, ml_dsa_44::PublicKey) {
        let (pk_obj, _sk_obj) = ml_dsa_44::KG::keygen_from_seed(&ml_dsa_seed);
        let pk_bytes = pk_obj.clone().into_bytes();
        let pk_hash = hash_ml_dsa_pubkey(&pk_bytes);
        let key_file = MlDsaKeyFile {
            format: KEY_FILE_FORMAT.to_string(),
            ml_dsa_seed_hex: hex::encode(ml_dsa_seed),
            ml_dsa_pubkey_hash_hex: hex::encode(pk_hash),
            // Public SEP-0005 Test Vector 1 G-address, not a real key.
            stellar_g_address: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
                .to_string(),
            registry_address: "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V"
                .to_string(),
            network_passphrase: "Test SDF Network ; September 2015".to_string(),
            nonce: 0,
            warning: KEY_FILE_WARNING.to_string(),
        };
        (key_file, pk_obj)
    }

    #[test]
    fn test_save_load_and_sign_verifies_under_original_pubkey() {
        let path = unique_temp_path("roundtrip");
        let _ = std::fs::remove_file(&path);

        let seed = [0x42u8; 32];
        let (key_file, orig_pk) = sample_key_file(seed);
        save_key_file(&path, &key_file).expect("save_key_file should succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "PQ key file must be created with mode 0600 on Unix");
        }

        let message = b"post-recovery-payment:100-XLM";
        let context = DEFAULT_ACTION_CONTEXT.as_bytes();
        let signed = sign_action_with_key_file(&path, message, context)
            .expect("sign_action_with_key_file should succeed");

        assert_eq!(signed.stellar_g_address, key_file.stellar_g_address);
        assert_eq!(signed.message_hex, hex::encode(message));
        assert_eq!(signed.context_hex, hex::encode(context));

        let sig_vec = hex::decode(&signed.signature_hex).expect("valid signature hex");
        let sig_arr: [u8; 2420] = sig_vec
            .try_into()
            .expect("ML-DSA-44 signature must be 2420 bytes");
        assert!(
            orig_pk.verify(message, &sig_arr, context),
            "signature produced from saved key file must verify under original public key"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_save_key_file_refuses_existing_and_leaves_unchanged() {
        let path = unique_temp_path("no-overwrite");
        let sentinel = "DO-NOT-OVERWRITE-SENTINEL\n";
        std::fs::write(&path, sentinel).expect("create sentinel file");

        let (key_file, _) = sample_key_file([0x55u8; 32]);
        let err = save_key_file(&path, &key_file)
            .expect_err("save_key_file must refuse to overwrite existing file");
        assert!(
            err.to_string().contains("Refusing to overwrite"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            sentinel,
            "existing key file must remain byte-identical"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_load_key_file_refuses_wrong_pubkey_hash() {
        let path = unique_temp_path("bad-hash");
        let _ = std::fs::remove_file(&path);

        let (mut key_file, _) = sample_key_file([0x66u8; 32]);
        key_file.ml_dsa_pubkey_hash_hex = hex::encode([0xFFu8; 32]);
        save_key_file(&path, &key_file).expect("save tampered fixture");

        let err = sign_action_with_key_file(&path, b"hello", DEFAULT_ACTION_CONTEXT.as_bytes())
            .expect_err("wrong ml_dsa_pubkey_hash_hex must be refused");
        assert!(
            err.to_string().contains("does not match ml_dsa_pubkey_hash_hex"),
            "unexpected error: {err}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_serialized_public_bundle_has_no_key_seed_field() {
        let secret_seed_hex = hex::encode([0xABu8; 32]);
        let bundle = RecoveryBundle {
            stellar_g_address: "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
                .to_string(),
            ed25519_pubkey_hex: hex::encode([0x01u8; 32]),
            ml_dsa_pubkey_hex: hex::encode([0x02u8; 32]),
            ml_dsa_pubkey_hash_hex: hex::encode([0x03u8; 32]),
            ml_dsa_signature_hex: hex::encode([0x04u8; 32]),
            ml_dsa_context_hex: hex::encode(ML_DSA_44_CONTEXT),
            post_action_msg_hex: hex::encode(b"sample"),
            post_action_ctx_hex: hex::encode(DEFAULT_ACTION_CONTEXT.as_bytes()),
            post_action_sig_hex: hex::encode([0x05u8; 32]),
            seal_hex: hex::encode([0x06u8; 32]),
            image_id_hex: hex::encode([0x07u8; 32]),
            journal_hex: hex::encode([0x08u8; 32]),
            journal_digest_hex: hex::encode([0x09u8; 32]),
            registry_address: "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V"
                .to_string(),
            registry_id_hex: hex::encode([0x0Au8; 32]),
            network_passphrase: "Test SDF Network ; September 2015".to_string(),
            network_id_hex: hex::encode([0x0Bu8; 32]),
            nonce: 0,
            benchmarks: Benchmarks {
                stark_time_secs: 1.0,
                groth16_wrap_time_secs: 1.0,
                total_time_secs: 2.0,
                segments: 1,
                user_cycles: 100,
                total_cycles: 200,
                stark_seal_bytes: 10,
                groth16_seal_bytes: 260,
            },
        };

        let val = serde_json::to_value(&bundle).expect("serialize bundle");
        let obj = val.as_object().expect("bundle must be a JSON object");
        for key in obj.keys() {
            assert!(
                !key.contains("seed") && !key.contains("secret") && !key.contains("private"),
                "public RecoveryBundle must not have secret/seed field: {key}"
            );
        }
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(!json.contains("ml_dsa_seed_hex"));
        assert!(!json.contains(&secret_seed_hex));
    }

    #[test]
    fn test_pinned_guest_bin_image_id_matches_constant() {
        let computed = pinned_guest_image_id()
            .expect("pinned zkvm/artifacts/pq-recovery-guest.bin IMAGE_ID must match constant");
        assert_eq!(hex::encode(computed.as_bytes()), EXPECTED_IMAGE_ID_HEX);
    }

    #[test]
    fn test_guest_elf_journal_matches_compute_recovery_journal() {
        // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
        // Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0005.md
        let seed = decode_stellar_secret_seed(
            "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN",
        )
        .expect("valid SEP-0005 test seed");

        let input = RecoveryGuestInput {
            seed,
            ml_dsa_pubkey_hash: hash_ml_dsa_pubkey(&[0x42u8; pq_recovery_core::ML_DSA_44_PK_LEN]),
            network_id: stellar_network_id("Test SDF Network ; September 2015"),
            registry_id: stellar_registry_id(
                "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V",
            ),
            nonce: 0,
        };

        let expected = compute_recovery_journal(&input);

        for (label, guest_bin) in [
            ("pinned zkvm/artifacts/pq-recovery-guest.bin", PINNED_GUEST_BIN),
            ("freshly compiled PQ_RECOVERY_GUEST_ELF", PQ_RECOVERY_GUEST_ELF),
        ] {
            let env = ExecutorEnv::builder()
                .write(&input)
                .expect("serialize guest input")
                .build()
                .expect("build executor env");

            let session = default_executor()
                .execute(env, guest_bin)
                .unwrap_or_else(|e| panic!("execute RISC Zero guest ({label}) failed: {e}"));

            assert_eq!(
                session.journal.bytes.len(),
                pq_recovery_core::JOURNAL_LEN,
                "{label}: unexpected journal length"
            );
            assert_eq!(
                session.journal.bytes,
                expected.to_bytes(),
                "{label}: guest-committed journal must match pq_recovery_core::compute_recovery_journal byte-for-byte"
            );
            assert_eq!(
                std::str::from_utf8(&session.journal.bytes[36..92]).unwrap(),
                "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
                "{label}: unexpected Stellar G-address"
            );
        }
    }

    #[test]
    fn test_guest_elf_public_input_binding_sensitivity() {
        // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
        let seed = decode_stellar_secret_seed(
            "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN",
        )
        .unwrap();

        let base = RecoveryGuestInput {
            seed,
            ml_dsa_pubkey_hash: [0x11u8; 32],
            network_id: stellar_network_id("Test SDF Network ; September 2015"),
            registry_id: stellar_registry_id(
                "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V",
            ),
            nonce: 0,
        };

        for (label, guest_bin) in [
            ("pinned zkvm/artifacts/pq-recovery-guest.bin", PINNED_GUEST_BIN),
            ("freshly compiled PQ_RECOVERY_GUEST_ELF", PQ_RECOVERY_GUEST_ELF),
        ] {
            let run_guest = |inp: &RecoveryGuestInput| -> Vec<u8> {
                let env = ExecutorEnv::builder().write(inp).unwrap().build().unwrap();
                default_executor()
                    .execute(env, guest_bin)
                    .unwrap_or_else(|e| panic!("execute RISC Zero guest ({label}) failed: {e}"))
                    .journal
                    .bytes
            };

            let base_journal = run_guest(&base);
            assert_eq!(
                base_journal,
                compute_recovery_journal(&base).to_bytes(),
                "{label}: base journal mismatch"
            );

            let mut next_nonce = base.clone();
            next_nonce.nonce = 1;
            let next_journal = run_guest(&next_nonce);
            assert_eq!(
                next_journal,
                compute_recovery_journal(&next_nonce).to_bytes(),
                "{label}: nonce=1 journal mismatch"
            );
            assert_ne!(base_journal, next_journal, "{label}: nonce must change journal");

            let mut swapped_pq = base.clone();
            swapped_pq.ml_dsa_pubkey_hash[0] ^= 0xFF;
            let swapped_journal = run_guest(&swapped_pq);
            assert_eq!(
                swapped_journal,
                compute_recovery_journal(&swapped_pq).to_bytes(),
                "{label}: swapped ML-DSA hash journal mismatch"
            );
            assert_ne!(
                base_journal, swapped_journal,
                "{label}: ML-DSA pubkey hash must change journal"
            );
        }
    }
}
