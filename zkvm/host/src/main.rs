use anyhow::Result;
use pq_recovery_core::{
    compute_recovery_journal, decode_stellar_secret_seed, stellar_network_id, RecoveryGuestInput,
};
use pq_recovery_methods::{PQ_RECOVERY_GUEST_ELF, PQ_RECOVERY_GUEST_ID};
use risc0_ethereum_contracts::encode_seal;
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use sha2::{Digest, Sha256};
use std::time::Instant;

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
    assert_eq!(stark_receipt.journal.bytes, expected.to_bytes());
    let stark_bytes = bincode::serialize(&stark_receipt).map(|b| b.len()).unwrap_or(0);
    println!(
        "[STARK] G={} time={:.2?} segments={} user_cycles={} total_cycles={} receipt_bytes={}",
        expected.g_address_str(),
        stark_elapsed,
        stark_info.stats.segments,
        stark_info.stats.user_cycles,
        stark_info.stats.total_cycles,
        stark_bytes
    );

    // 2) Groth16 shrink-wrap benchmark (requires Docker + x86_64 Linux container)
    let env_g16 = ExecutorEnv::builder().write(&input)?.build()?;
    let t1 = Instant::now();
    let g16_info = prover.prove_with_opts(
        env_g16,
        PQ_RECOVERY_GUEST_ELF,
        &ProverOpts::groth16(),
    )?;
    let g16_elapsed = t1.elapsed();
    let g16_receipt = g16_info.receipt;
    g16_receipt.verify(PQ_RECOVERY_GUEST_ID)?;
    assert_eq!(g16_receipt.journal.bytes, expected.to_bytes());

    let seal = encode_seal(&g16_receipt)?;
    let journal_digest: [u8; 32] = Sha256::digest(&g16_receipt.journal.bytes).into();
    let image_id_bytes: [u8; 32] = bytemuck::cast(PQ_RECOVERY_GUEST_ID);

    println!(
        "[GROTH16] time={:.2?} seal_bytes={} journal_bytes={}",
        g16_elapsed,
        seal.len(),
        g16_receipt.journal.bytes.len()
    );
    println!("SEAL_HEX={}", hex::encode(&seal));
    println!("IMAGE_ID_HEX={}", hex::encode(image_id_bytes));
    println!("JOURNAL_DIGEST_HEX={}", hex::encode(journal_digest));

    let out = format!(
        "{}\n{}\n{}\n",
        hex::encode(&seal),
        hex::encode(image_id_bytes),
        hex::encode(journal_digest)
    );
    std::fs::write("proof.txt", out)?;
    Ok(())
}
