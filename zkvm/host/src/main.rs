use anyhow::{anyhow, Result};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use pq_recovery_core::{
    compute_recovery_journal, decode_stellar_secret_seed, hash_ml_dsa_pubkey, stellar_network_id,
    stellar_registry_id, RecoveryGuestInput, ML_DSA_44_CONTEXT,
};
use pq_recovery_methods::{PQ_RECOVERY_GUEST_ELF, PQ_RECOVERY_GUEST_ID};
use rand::RngCore;
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Instant;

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

fn main() -> Result<()> {
    // Print IMAGE_ID mode (zero proving) for deterministic contract deployment
    if std::env::var("PRINT_IMAGE_ID_ONLY").as_deref() == Ok("1") {
        let image_id_bytes: [u8; 32] = bytemuck::cast(PQ_RECOVERY_GUEST_ID);
        println!("IMAGE_ID_HEX={}", hex::encode(image_id_bytes));
        return Ok(());
    }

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
        let decoded = hex::decode(seed_hex)?;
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
    let post_action_ctx = b"stellar-pq-action-v1";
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
        PQ_RECOVERY_GUEST_ELF,
        &ProverOpts::succinct(),
    )?;
    let stark_elapsed = t0.elapsed();
    let stark_receipt = stark_info.receipt;
    stark_receipt.verify(PQ_RECOVERY_GUEST_ID)?;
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

    g16_receipt.verify(PQ_RECOVERY_GUEST_ID)?;
    assert_eq!(g16_receipt.journal.bytes, expected_bytes);

    let seal = encode_groth16_seal(&g16_receipt)?;
    let journal_digest: [u8; 32] = Sha256::digest(&g16_receipt.journal.bytes).into();
    let image_id_bytes: [u8; 32] = bytemuck::cast(PQ_RECOVERY_GUEST_ID);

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
        image_id_hex: hex::encode(image_id_bytes),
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
    use risc0_zkvm::default_executor;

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
        let env = ExecutorEnv::builder()
            .write(&input)
            .expect("serialize guest input")
            .build()
            .expect("build executor env");

        let session = default_executor()
            .execute(env, PQ_RECOVERY_GUEST_ELF)
            .expect("execute RISC Zero guest ELF");

        assert_eq!(session.journal.bytes.len(), pq_recovery_core::JOURNAL_LEN);
        assert_eq!(
            session.journal.bytes,
            expected.to_bytes(),
            "guest-committed journal must match pq_recovery_core::compute_recovery_journal byte-for-byte"
        );
        assert_eq!(
            std::str::from_utf8(&session.journal.bytes[36..92]).unwrap(),
            "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
        );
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

        let run_guest = |inp: &RecoveryGuestInput| -> Vec<u8> {
            let env = ExecutorEnv::builder().write(inp).unwrap().build().unwrap();
            default_executor()
                .execute(env, PQ_RECOVERY_GUEST_ELF)
                .unwrap()
                .journal
                .bytes
        };

        let base_journal = run_guest(&base);
        assert_eq!(base_journal, compute_recovery_journal(&base).to_bytes());

        let mut next_nonce = base.clone();
        next_nonce.nonce = 1;
        let next_journal = run_guest(&next_nonce);
        assert_eq!(next_journal, compute_recovery_journal(&next_nonce).to_bytes());
        assert_ne!(base_journal, next_journal);

        let mut swapped_pq = base.clone();
        swapped_pq.ml_dsa_pubkey_hash[0] ^= 0xFF;
        let swapped_journal = run_guest(&swapped_pq);
        assert_eq!(swapped_journal, compute_recovery_journal(&swapped_pq).to_bytes());
        assert_ne!(base_journal, swapped_journal);
    }
}
