use anyhow::Result;
use pq_recovery_core::{
    compute_recovery_journal, decode_stellar_secret_seed, stellar_network_id, RecoveryGuestInput,
};
use pq_recovery_methods::{PQ_RECOVERY_GUEST_ELF, PQ_RECOVERY_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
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

fn main() -> Result<()> {
    let secret = std::env::var("STELLAR_TEST_SECRET")
        .unwrap_or_else(|_| "SDJHRQF4GCMIIKAAAQ6IHY42X73FQFLHUULAPSKKD4DFDM7UXWWCRHBE".to_string());
    let seed = decode_stellar_secret_seed(&secret).map_err(|e| anyhow::anyhow!(e))?;

    let input = RecoveryGuestInput {
        seed,
        ml_dsa_pubkey_hash: [0x11u8; 32],
        network_id: stellar_network_id("Test SDF Network ; September 2015"),
        registry_id: [0x22u8; 32],
        nonce: 1,
    };
    let expected = compute_recovery_journal(&input);
    let expected_bytes = expected.to_bytes();

    // 1) STARK (succinct) proof benchmark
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

    let stark_receipt_bytes = bincode::serialize(&stark_receipt)?.len();
    let stark_seal_bytes = stark_receipt
        .inner
        .succinct()
        .map(|s| s.seal_size())
        .unwrap_or(0);
    println!(
        "[STARK] G={} time_secs={:.2} segments={} user_cycles={} total_cycles={} receipt_bytes={} seal_bytes={}",
        guest_g,
        stark_elapsed.as_secs_f64(),
        stark_info.stats.segments,
        stark_info.stats.user_cycles,
        stark_info.stats.total_cycles,
        stark_receipt_bytes,
        stark_seal_bytes
    );

    // Optional: skip Groth16 wrap if RISC0_STARK_ONLY=1 (for isolated RAM measurement)
    if std::env::var("RISC0_STARK_ONLY").as_deref() == Ok("1") {
        return Ok(());
    }

    // 2) Compress succinct STARK receipt -> Groth16 SNARK (requires Docker x86_64)
    let t1 = Instant::now();
    let g16_receipt = prover.compress(&ProverOpts::groth16(), &stark_receipt)?;
    let g16_wrap_elapsed = t1.elapsed();
    let total_elapsed = t0.elapsed();

    g16_receipt.verify(PQ_RECOVERY_GUEST_ID)?;
    assert_eq!(g16_receipt.journal.bytes, expected_bytes);

    let seal = encode_groth16_seal(&g16_receipt)?;
    let journal_digest: [u8; 32] = Sha256::digest(&g16_receipt.journal.bytes).into();
    let image_id_bytes: [u8; 32] = bytemuck::cast(PQ_RECOVERY_GUEST_ID);
    let g16_receipt_bytes = bincode::serialize(&g16_receipt)?.len();

    println!(
        "[GROTH16] wrap_time_secs={:.2} total_time_secs={:.2} seal_bytes={} receipt_bytes={} journal_bytes={}",
        g16_wrap_elapsed.as_secs_f64(),
        total_elapsed.as_secs_f64(),
        seal.len(),
        g16_receipt_bytes,
        g16_receipt.journal.bytes.len()
    );
    println!("GUEST_G_ADDRESS={}", guest_g);
    println!("SEAL_HEX={}", hex::encode(&seal));
    println!("IMAGE_ID_HEX={}", hex::encode(image_id_bytes));
    println!("JOURNAL_DIGEST_HEX={}", hex::encode(journal_digest));

    let out = format!(
        "{}\n{}\n{}\n{}\n",
        hex::encode(&seal),
        hex::encode(image_id_bytes),
        hex::encode(journal_digest),
        guest_g
    );
    std::fs::write("proof.txt", out)?;
    Ok(())
}
