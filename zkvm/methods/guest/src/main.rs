use pq_recovery_core::{compute_recovery_journal, RecoveryGuestInput};
use risc0_zkvm::guest::env;

fn main() {
    // Private witness + public binding fields supplied by the host.
    // `input.seed` NEVER leaves the guest; only the derived Ed25519 pubkey / G-address
    // and public binding commitments are written to the journal.
    let input: RecoveryGuestInput = env::read();

    let journal = compute_recovery_journal(&input);

    // Commit exact 196-byte canonical journal so Soroban verifies
    // `journal_digest = SHA-256(journal_bytes)` deterministically.
    env::commit_slice(&journal.to_bytes());
}
