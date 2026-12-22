//! Dormouse Stage 3 Prototype — S-two Circle STARK Prover (`dormouse-stark-prover`).
//!
//! WARNING — SCALAR DISCLOSURE (STAGE 3 / POST-ED25519 RETIREMENT ONLY):
//! The generated bundle intentionally reveals `scalar_hex` (the clamped Ed25519 private scalar).
//! Use ONLY after Ed25519 is retired on Stellar, or with disposable Testnet accounts in this
//! prototype. NEVER pass a real Mainnet seed or active account key.
//!
//! Blinding note:
//! Every proof masks the trace with fresh uniform M31 randomness from the OS CSPRNG (`getrandom`),
//! using the same principle as StarkWare's `zk_blinding` plus `rho` columns. No formal
//! zero-knowledge proof or cryptographic audit has been completed.

mod compact;
mod sha512_air;
mod trace_gen;

#[cfg(test)]
mod blinding_tests;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use num_traits::Zero;
use pq_recovery_core::{
    ML_DSA_44_CONTEXT, RecoveryGuestInput, compute_recovery_journal, decode_stellar_g_address,
    decode_stellar_secret_seed, hash_ml_dsa_pubkey, stellar_network_id, stellar_registry_id,
};
use serde::{Deserialize, Serialize};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::channel::Keccak256Channel;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::utils::bit_reverse_coset_to_circle_domain_order;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::verify as stwo_verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::{CommitmentSchemeProver, prove};
use stwo_constraint_framework::FrameworkComponent;

use crate::compact::{decode_compact, encode_compact};
use crate::sha512_air::{
    ConstraintMask, DOMAIN_TAG, LOG_N_ROWS, N_ROWS, Sha512SeedEval, init_channel,
    make_trace_allocator,
};
use crate::trace_gen::{generate_preprocessed_natural, generate_trace_natural_with_blinding};

pub const PROOF_SYSTEM_ID: &str = "s2-stark-j96_b8_q22_p16-v1";
const KEY_FILE_FORMAT: &str = "dormouse-ml-dsa-44-key-v1";
const DEFAULT_ACTION_CONTEXT: &str = "stellar-pq-action-v1";
const KEY_FILE_WARNING: &str =
    "SECRET ML-DSA-44 RECOVERY KEY — NEVER SHARE OR COMMIT THIS FILE. Without this file the recovered account cannot sign.";
pub const EXPECTED_PREPROCESSED_ROOT_HEX: &str =
    "036cd410a78339e8264470024bea82e3165f65fd037fe9e447e1e93331560ebc";

/// Pinned S-two PCS parameters matching `StarkVerifierContract` (`j96_b8_q22_p16`).
pub fn pinned_pcs_config() -> PcsConfig {
    PcsConfig {
        pow_bits: 16,
        fri_config: FriConfig::new(0, 8, 22, 2),
        min_lifting_log_size: 0,
    }
}

/// JSON request read from stdin (keeps raw Ed25519 seed out of CLI args, env vars, and temp files).
#[derive(Deserialize)]
struct ProverRequest {
    /// 32-byte raw Ed25519 seed as 64-char hex OR Stellar `S...` 56-char secret seed.
    seed: String,
    network_passphrase: String,
    registry_address: String,
    nonce: u64,
    /// Path to create a new `.pq-key.json` file or load an existing one when `use_existing_pq_key = true`.
    pq_key_path: String,
    #[serde(default)]
    use_existing_pq_key: bool,
    /// Optional output path for the public recovery bundle JSON. If omitted or `"-"`, prints to stdout.
    #[serde(default)]
    out_path: Option<String>,
    /// Optional 32-byte deterministic ML-DSA-44 keygen seed hex (fixtures/tests only; default: OS CSPRNG).
    #[serde(default)]
    ml_dsa_keygen_seed_hex: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct StarkBenchmarks {
    stark_time_secs: f64,
    verify_native_ms: f64,
    proof_bytes: usize,
}

/// Public STARK recovery bundle (mirrors Groth16 bundle + `proof_system`, `scalar_hex`, `proof_hex`).
/// Contains NO private Ed25519 seed and NO ML-DSA-44 secret seed.
/// WARNING: `scalar_hex` is the clamped Ed25519 private scalar; post-Ed25519 retirement only.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct StarkRecoveryBundle {
    proof_system: String,
    stellar_g_address: String,
    ed25519_pubkey_hex: String,
    scalar_hex: String,
    ml_dsa_pubkey_hex: String,
    ml_dsa_pubkey_hash_hex: String,
    ml_dsa_signature_hex: String,
    ml_dsa_context_hex: String,
    post_action_msg_hex: String,
    post_action_ctx_hex: String,
    post_action_sig_hex: String,
    proof_hex: String,
    journal_hex: String,
    journal_digest_hex: String,
    registry_address: String,
    registry_id_hex: String,
    network_passphrase: String,
    network_id_hex: String,
    nonce: u64,
    benchmarks: StarkBenchmarks,
}

/// Exact same `.pq-key.json` schema as `zkvm/host`.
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

pub fn natural_cols_to_circle_evals(
    cols: &[Vec<u32>],
) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
    let domain = CanonicCoset::new(LOG_N_ROWS).circle_domain();
    cols.iter()
        .map(|col| {
            assert_eq!(col.len(), N_ROWS);
            let mut felts: Vec<BaseField> =
                col.iter().map(|&v| BaseField::from_u32_unchecked(v)).collect();
            bit_reverse_coset_to_circle_domain_order(&mut felts);
            CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                domain,
                BaseColumn::from_iter(felts),
            )
        })
        .collect()
}

pub fn prove_and_verify_native(
    pp_natural: &[Vec<u32>],
    trace_natural: &[Vec<u32>],
    public_key: &[u8; 32],
    scalar: &[u8; 32],
    context: &[u8; 32],
    cfg: PcsConfig,
    mask: ConstraintMask,
) -> Result<(StarkProof<Keccak256MerkleHasher>, [u8; 32], f64, f64)> {
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(LOG_N_ROWS + 1 + cfg.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    let t0 = Instant::now();
    let channel = &mut Keccak256Channel::default();
    init_channel(channel, public_key, scalar, context, &cfg);

    let mut cs =
        CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(cfg, &twiddles);
    let mut tb = cs.tree_builder();
    tb.extend_evals(natural_cols_to_circle_evals(pp_natural));
    tb.commit(channel);
    let pp_root = cs.trees[0].commitment.root().0;

    let mut tb = cs.tree_builder();
    tb.extend_evals(natural_cols_to_circle_evals(trace_natural));
    tb.commit(channel);

    let mut allocator = make_trace_allocator();
    let component = FrameworkComponent::new(
        &mut allocator,
        Sha512SeedEval::with_mask(scalar, mask),
        SecureField::zero(),
    );
    let proof = prove::<SimdBackend, Keccak256MerkleChannel>(&[&component], channel, cs)
        .map_err(|e| anyhow!("S-two STARK proving failed: {e:?}"))?;
    let prove_secs = t0.elapsed().as_secs_f64();

    // Verify compact round-trip + native STARK verification before accepting proof
    let (compact_bytes, _) = encode_compact(&proof);
    let decoded = decode_compact::<Keccak256MerkleHasher>(&compact_bytes)
        .map_err(|e| anyhow!("Compact decode roundtrip failed: {e}"))?;

    let tv0 = Instant::now();
    let v_channel = &mut Keccak256Channel::default();
    init_channel(v_channel, public_key, scalar, context, &cfg);
    let v_cs = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(cfg);
    let mut v_alloc = make_trace_allocator();
    let v_comp = FrameworkComponent::new(
        &mut v_alloc,
        Sha512SeedEval::with_mask(scalar, mask),
        SecureField::zero(),
    );
    let sizes = v_comp.trace_log_degree_bounds();
    v_cs.commit(Keccak256Hash(pp_root), &sizes[0], v_channel);
    v_cs.commit(decoded.commitments[1], &sizes[1], v_channel);
    stwo_verify(&[&v_comp], v_channel, v_cs, decoded)
        .map_err(|e| anyhow!("Native S-two STARK verification failed: {e:?}"))?;
    let verify_ms = tv0.elapsed().as_secs_f64() * 1000.0;

    Ok((proof, pp_root, prove_secs, verify_ms))
}

fn run_prove_request(req: ProverRequest) -> Result<StarkRecoveryBundle> {
    if req.network_passphrase.contains("Public Global Stellar Network") {
        bail!(
            "REFUSED: Stellar Mainnet passphrase detected. This Stage 3 prototype is strictly for Testnet disposable accounts."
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
            // Save secret PQ key BEFORE proving starts (refuses to overwrite existing file)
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

    // Sign sample post-recovery action so `verify_bound_signature` can be verified on-chain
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

    // Generate blinded S-two Circle STARK proof (mandatory OS CSPRNG blinding)
    let pp = generate_preprocessed_natural();
    let (trace, scalar) = generate_trace_natural_with_blinding(&seed, true);
    let cfg = pinned_pcs_config();
    let (proof, pp_root, stark_secs, verify_ms) = prove_and_verify_native(
        &pp,
        &trace,
        &journal.ed25519_pubkey,
        &scalar,
        &journal_digest,
        cfg,
        ConstraintMask::ALL,
    )?;

    let pp_root_hex = hex::encode(pp_root);
    if pp_root_hex != EXPECTED_PREPROCESSED_ROOT_HEX {
        bail!(
            "Preprocessed root mismatch: computed {} != expected {}",
            pp_root_hex,
            EXPECTED_PREPROCESSED_ROOT_HEX
        );
    }

    let (proof_bytes, _) = encode_compact(&proof);
    eprintln!(
        "[STARK] G={} proof_system={} proof_bytes={} prove_secs={:.3} verify_native_ms={:.2}",
        journal.g_address_str(),
        PROOF_SYSTEM_ID,
        proof_bytes.len(),
        stark_secs,
        verify_ms
    );

    Ok(StarkRecoveryBundle {
        proof_system: PROOF_SYSTEM_ID.to_string(),
        stellar_g_address: journal.g_address_str().to_string(),
        ed25519_pubkey_hex: hex::encode(journal.ed25519_pubkey),
        scalar_hex: hex::encode(scalar),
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
        benchmarks: StarkBenchmarks {
            stark_time_secs: stark_secs,
            verify_native_ms: verify_ms,
            proof_bytes: proof_bytes.len(),
        },
    })
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--print-config") {
        println!("PROOF_SYSTEM={PROOF_SYSTEM_ID}");
        println!(
            "DOMAIN_TAG={}",
            std::str::from_utf8(&DOMAIN_TAG).expect("ASCII domain tag")
        );
        println!("PREPROCESSED_ROOT_HEX={EXPECTED_PREPROCESSED_ROOT_HEX}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "Usage: dormouse-stark-prover [--print-config]\n\
             Reads JSON request from stdin (NEVER pass seeds via CLI args).\n\
             WARNING: Proof opens Ed25519 scalar; ONLY for post-Ed25519 retirement / disposable Testnet accounts."
        );
        return Ok(());
    }
    if args.len() > 1 {
        bail!("Unexpected CLI arguments. Pass JSON input via stdin (or --print-config).");
    }

    eprintln!("WARNING: S-two STARK recovery proof opens the Ed25519 scalar (private scalar).");
    eprintln!("ONLY for after Ed25519 retirement; disposable Testnet accounts ONLY.");

    let mut stdin_buf = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin_buf)
        .context("Failed to read JSON request from stdin")?;
    let req: ProverRequest =
        serde_json::from_str(&stdin_buf).context("Invalid JSON request on stdin")?;

    let out_path = req.out_path.clone();
    let bundle = run_prove_request(req)?;
    let serialized = format!("{}\n", serde_json::to_string_pretty(&bundle)?);

    match out_path.as_deref() {
        None | Some("-") => {
            print!("{serialized}");
        }
        Some(path_str) => {
            let p = Path::new(path_str);
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(p, &serialized)?;
            eprintln!("Wrote public STARK recovery bundle to {}", p.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "dormouse-stark-prover-test-{}-{}-{}.pq-key.json",
            std::process::id(),
            label,
            n
        ))
    }

    #[test]
    fn test_seed_parsing_strkey_and_hex() {
        // Public SEP-0005 Test Vector 1, not a real key.
        let s = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
        let from_strkey = parse_seed_input(s).unwrap();
        let from_hex = parse_seed_input(&hex::encode(from_strkey)).unwrap();
        assert_eq!(from_strkey, from_hex);
        assert!(parse_seed_input("not-a-seed").is_err());
    }

    #[test]
    fn test_key_file_save_refuse_overwrite_and_reload() {
        let key_path = unique_temp_path("roundtrip");
        let _ = std::fs::remove_file(&key_path);

        // Public SEP-0005 Test Vector 1, not a real key.
        let req = ProverRequest {
            seed: "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN".to_string(),
            network_passphrase: "Test SDF Network ; September 2015".to_string(),
            registry_address: "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V"
                .to_string(),
            nonce: 0,
            pq_key_path: key_path.to_string_lossy().into_owned(),
            use_existing_pq_key: false,
            out_path: None,
            ml_dsa_keygen_seed_hex: Some(hex::encode([0x42u8; 32])),
        };

        let bundle = run_prove_request(req).expect("proving should succeed");
        assert_eq!(bundle.proof_system, PROOF_SYSTEM_ID);
        assert_eq!(
            bundle.stellar_g_address,
            "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
        );

        // Serialized bundle must NEVER contain seed/secret/private keys
        let val = serde_json::to_value(&bundle).unwrap();
        for key in val.as_object().unwrap().keys() {
            assert!(
                !key.contains("seed") && !key.contains("secret") && !key.contains("private"),
                "public bundle must not contain secret field: {key}"
            );
        }

        // Refuses overwrite if use_existing_pq_key = false
        let req_overwrite = ProverRequest {
            seed: "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN".to_string(),
            network_passphrase: "Test SDF Network ; September 2015".to_string(),
            registry_address: "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V"
                .to_string(),
            nonce: 0,
            pq_key_path: key_path.to_string_lossy().into_owned(),
            use_existing_pq_key: false,
            out_path: None,
            ml_dsa_keygen_seed_hex: None,
        };
        assert!(run_prove_request(req_overwrite).is_err());

        // Succeeds with use_existing_pq_key = true and produces same ML-DSA pubkey hash
        let req_reuse = ProverRequest {
            seed: "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN".to_string(),
            network_passphrase: "Test SDF Network ; September 2015".to_string(),
            registry_address: "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V"
                .to_string(),
            nonce: 1,
            pq_key_path: key_path.to_string_lossy().into_owned(),
            use_existing_pq_key: true,
            out_path: None,
            ml_dsa_keygen_seed_hex: None,
        };
        let bundle2 = run_prove_request(req_reuse).expect("reusing key should succeed");
        assert_eq!(bundle2.ml_dsa_pubkey_hash_hex, bundle.ml_dsa_pubkey_hash_hex);
        assert_ne!(bundle2.proof_hex, bundle.proof_hex);

        let _ = std::fs::remove_file(&key_path);
    }
}
