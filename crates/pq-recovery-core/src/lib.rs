#![cfg_attr(not(feature = "std"), no_std)]

//! Core cryptographic derivation and canonical journal encoding for
//! Stellar post-quantum dormant account recovery.
//!
//! Security property proven inside the zkVM guest:
//!   `pubkey == Ed25519_basepoint * clamp(SHA-512(seed)[0..32])`
//!
//! With `default-features = false`, this crate compiles with zero external
//! dependencies so Soroban smart contracts (`wasm32v1-none`) share the exact
//! same StrKey codec, FIPS 204 context constant, and 196-byte canonical
//! journal layout as the RISC Zero guest and off-chain prover CLI.

#[cfg(feature = "prover")]
use curve25519_dalek::EdwardsPoint;
#[cfg(feature = "prover")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "prover")]
use serde_big_array::BigArray;
#[cfg(feature = "prover")]
use sha2::{Digest, Sha256, Sha512};

/// Stellar StrKey version byte for Ed25519 public key (`G...`): 6 << 3 = 48.
pub const STRKEY_VERSION_ED25519_PUBKEY: u8 = 6 << 3;
/// Stellar StrKey version byte for Ed25519 secret seed (`S...`): 18 << 3 = 144.
pub const STRKEY_VERSION_ED25519_SEED: u8 = 18 << 3;

/// FIPS 204 ML-DSA-44 domain separation context string (<= 255 bytes).
/// Both the off-chain prover CLI and on-chain RecoveryRegistry contract enforce this exact value.
pub const ML_DSA_44_CONTEXT: &[u8] = b"stellar-pq-recovery-v1";

/// ML-DSA-44 public key length in bytes (FIPS 204).
pub const ML_DSA_44_PK_LEN: usize = 1312;
/// ML-DSA-44 signature length in bytes (FIPS 204).
pub const ML_DSA_44_SIG_LEN: usize = 2420;

/// Current canonical journal format version.
pub const JOURNAL_VERSION: u32 = 1;

/// Exact byte length of the serialized canonical `RecoveryJournal`:
/// 4 (version) + 32 (ed25519_pubkey) + 56 (stellar_g_address)
/// + 32 (ml_dsa_pubkey_hash) + 32 (network_id) + 32 (registry_id) + 8 (nonce).
pub const JOURNAL_LEN: usize = 196;

/// Encodes the exact 196-byte canonical recovery journal from its components.
/// Used identically by both the RISC Zero guest and the Soroban RecoveryRegistry contract.
pub fn encode_journal_bytes(
    version: u32,
    ed25519_pubkey: &[u8; 32],
    stellar_g_address: &[u8; 56],
    ml_dsa_pubkey_hash: &[u8; 32],
    network_id: &[u8; 32],
    registry_id: &[u8; 32],
    nonce: u64,
) -> [u8; JOURNAL_LEN] {
    let mut out = [0u8; JOURNAL_LEN];
    out[0..4].copy_from_slice(&version.to_be_bytes());
    out[4..36].copy_from_slice(ed25519_pubkey);
    out[36..92].copy_from_slice(stellar_g_address);
    out[92..124].copy_from_slice(ml_dsa_pubkey_hash);
    out[124..156].copy_from_slice(network_id);
    out[156..188].copy_from_slice(registry_id);
    out[188..196].copy_from_slice(&nonce.to_be_bytes());
    out
}

/// Private + public inputs supplied by the host to the RISC Zero guest.
#[cfg(feature = "prover")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryGuestInput {
    /// Private 32-byte raw Ed25519 seed (decoded from Stellar `S...` secret key).
    pub seed: [u8; 32],
    /// SHA-256 digest of the new ML-DSA-44 public key being bound to the account.
    pub ml_dsa_pubkey_hash: [u8; 32],
    /// Stellar network ID (`SHA-256(network_passphrase)`).
    pub network_id: [u8; 32],
    /// Recovery registry contract ID (`SHA-256(contract_C_address_ascii)`).
    pub registry_id: [u8; 32],
    /// Per-account anti-replay nonce.
    pub nonce: u64,
}

/// Public journal committed by the RISC Zero guest.
#[cfg(feature = "prover")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryJournal {
    pub version: u32,
    /// Raw 32-byte Ed25519 public key derived from `seed`.
    pub ed25519_pubkey: [u8; 32],
    /// ASCII Stellar StrKey `G...` address (56 bytes) derived from `ed25519_pubkey`.
    #[serde(with = "BigArray")]
    pub stellar_g_address: [u8; 56],
    /// SHA-256 hash of the new ML-DSA-44 public key (binds recipient / prevents front-running).
    pub ml_dsa_pubkey_hash: [u8; 32],
    /// Stellar network ID (`SHA-256(network_passphrase)`).
    pub network_id: [u8; 32],
    /// Recovery registry contract ID (prevents cross-contract replay).
    pub registry_id: [u8; 32],
    /// Per-account anti-replay nonce.
    pub nonce: u64,
}

#[cfg(feature = "prover")]
impl RecoveryJournal {
    /// Deterministic big-endian byte encoding (196 bytes) shared between
    /// the RISC Zero guest and Soroban smart contracts.
    pub fn to_bytes(&self) -> [u8; JOURNAL_LEN] {
        encode_journal_bytes(
            self.version,
            &self.ed25519_pubkey,
            &self.stellar_g_address,
            &self.ml_dsa_pubkey_hash,
            &self.network_id,
            &self.registry_id,
            self.nonce,
        )
    }

    /// SHA-256 digest of the canonical journal bytes (`journal_digest` passed to
    /// `RiscZeroVerifierInterface::verify`).
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.to_bytes());
        hasher.finalize().into()
    }

    /// Returns the 56-character `G...` address as `&str`.
    pub fn g_address_str(&self) -> &str {
        core::str::from_utf8(&self.stellar_g_address)
            .expect("strkey base32 output is always valid ASCII")
    }
}

/// RFC 8032 clamping of the lower 32 bytes of `SHA-512(seed)`.
pub fn clamp_scalar(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    bytes
}

/// Derives the 32-byte compressed Ed25519 public key directly from a 32-byte seed:
/// `pubkey = Ed25519_basepoint * clamp(SHA-512(seed)[0..32])`.
#[cfg(feature = "prover")]
pub fn derive_ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let hash = Sha512::digest(seed);
    let mut lower = [0u8; 32];
    lower.copy_from_slice(&hash[0..32]);
    let clamped = clamp_scalar(lower);
    EdwardsPoint::mul_base_clamped(clamped).compress().to_bytes()
}

/// Computes the complete `RecoveryJournal` from `RecoveryGuestInput`.
/// This is the exact function executed inside the RISC Zero guest.
#[cfg(feature = "prover")]
pub fn compute_recovery_journal(input: &RecoveryGuestInput) -> RecoveryJournal {
    let ed25519_pubkey = derive_ed25519_pubkey_from_seed(&input.seed);
    let stellar_g_address = encode_stellar_g_address(&ed25519_pubkey);

    RecoveryJournal {
        version: JOURNAL_VERSION,
        ed25519_pubkey,
        stellar_g_address,
        ml_dsa_pubkey_hash: input.ml_dsa_pubkey_hash,
        network_id: input.network_id,
        registry_id: input.registry_id,
        nonce: input.nonce,
    }
}

/// Computes Stellar's network ID: `SHA-256(network_passphrase)`.
#[cfg(feature = "prover")]
pub fn stellar_network_id(passphrase: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(passphrase.as_bytes());
    hasher.finalize().into()
}

/// Computes the canonical 32-byte registry ID from a Soroban `C...` contract address:
/// `SHA-256(contract_c_address_ascii)`, matching on-chain
/// `env.crypto().sha256(&env.current_contract_address().to_string().to_bytes())`.
#[cfg(feature = "prover")]
pub fn stellar_registry_id(contract_c_address: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(contract_c_address.as_bytes());
    hasher.finalize().into()
}

/// Computes `SHA-256(ml_dsa_pubkey_bytes)`.
#[cfg(feature = "prover")]
pub fn hash_ml_dsa_pubkey(ml_dsa_pubkey: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ml_dsa_pubkey);
    hasher.finalize().into()
}

/// CRC16-XMODEM checksum used by Stellar StrKey (poly 0x1021, init 0x0000).
pub fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes a 32-byte Ed25519 public key into a 56-byte ASCII Stellar `G...` address.
pub fn encode_stellar_g_address(pubkey: &[u8; 32]) -> [u8; 56] {
    encode_strkey(STRKEY_VERSION_ED25519_PUBKEY, pubkey)
}

/// Encodes a 32-byte Ed25519 seed into a 56-byte ASCII Stellar `S...` secret key.
pub fn encode_stellar_secret_seed(seed: &[u8; 32]) -> [u8; 56] {
    encode_strkey(STRKEY_VERSION_ED25519_SEED, seed)
}

fn encode_strkey(version_byte: u8, payload: &[u8; 32]) -> [u8; 56] {
    let mut raw = [0u8; 35];
    raw[0] = version_byte;
    raw[1..33].copy_from_slice(payload);
    let checksum = crc16_xmodem(&raw[0..33]);
    raw[33..35].copy_from_slice(&checksum.to_le_bytes());

    // 35 bytes = 7 blocks of 5 bytes -> 7 * 8 = 56 Base32 characters (exact, no padding).
    let mut out = [0u8; 56];
    for block in 0..7 {
        let b = &raw[block * 5..block * 5 + 5];
        let o = &mut out[block * 8..block * 8 + 8];
        o[0] = BASE32_ALPHABET[(b[0] >> 3) as usize];
        o[1] = BASE32_ALPHABET[(((b[0] & 0x07) << 2) | (b[1] >> 6)) as usize];
        o[2] = BASE32_ALPHABET[((b[1] >> 1) & 0x1F) as usize];
        o[3] = BASE32_ALPHABET[(((b[1] & 0x01) << 4) | (b[2] >> 4)) as usize];
        o[4] = BASE32_ALPHABET[(((b[2] & 0x0F) << 1) | (b[3] >> 7)) as usize];
        o[5] = BASE32_ALPHABET[((b[3] >> 2) & 0x1F) as usize];
        o[6] = BASE32_ALPHABET[(((b[3] & 0x03) << 3) | (b[4] >> 5)) as usize];
        o[7] = BASE32_ALPHABET[(b[4] & 0x1F) as usize];
    }
    out
}

/// Decodes a 56-character Stellar `S...` secret key into its 32-byte raw seed.
pub fn decode_stellar_secret_seed(secret: &str) -> Result<[u8; 32], &'static str> {
    decode_strkey(secret, STRKEY_VERSION_ED25519_SEED)
}

/// Decodes a 56-character Stellar `G...` address into its 32-byte raw Ed25519 pubkey.
pub fn decode_stellar_g_address(address: &str) -> Result<[u8; 32], &'static str> {
    decode_strkey(address, STRKEY_VERSION_ED25519_PUBKEY)
}

fn decode_base32_char(c: u8) -> Result<u8, &'static str> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'2'..=b'7' => Ok(c - b'2' + 26),
        _ => Err("invalid base32 character"),
    }
}

fn decode_strkey(s: &str, expected_version: u8) -> Result<[u8; 32], &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() != 56 {
        return Err("strkey must be 56 characters");
    }
    let mut raw = [0u8; 35];
    for block in 0..7 {
        let mut v = [0u8; 8];
        for i in 0..8 {
            v[i] = decode_base32_char(bytes[block * 8 + i])?;
        }
        let o = &mut raw[block * 5..block * 5 + 5];
        o[0] = (v[0] << 3) | (v[1] >> 2);
        o[1] = (v[1] << 6) | (v[2] << 1) | (v[3] >> 4);
        o[2] = (v[3] << 4) | (v[4] >> 1);
        o[3] = (v[4] << 7) | (v[5] << 2) | (v[6] >> 3);
        o[4] = (v[6] << 5) | v[7];
    }
    if raw[0] != expected_version {
        return Err("unexpected strkey version byte");
    }
    let expected_crc = crc16_xmodem(&raw[0..33]);
    let actual_crc = u16::from_le_bytes([raw[33], raw[34]]);
    if expected_crc != actual_crc {
        return Err("invalid strkey CRC16 checksum");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[1..33]);
    Ok(out)
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    use super::*;

    #[test]
    fn test_sep23_and_sep5_known_vectors() {
        // Public SEP-0023 Test Vector 1 (non-multiplexed Ed25519 account), not a real key.
        // Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md
        let sep23_g = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
        let sep23_raw_pk: [u8; 32] = [
            0x3f, 0x0c, 0x34, 0xbf, 0x93, 0xad, 0x0d, 0x99, 0x71, 0xd0, 0x4c, 0xcc, 0x90, 0xf7,
            0x05, 0x51, 0x1c, 0x83, 0x8a, 0xad, 0x97, 0x34, 0xa4, 0xa2, 0xfb, 0x0d, 0x7a, 0x03,
            0xfc, 0x7f, 0xe8, 0x9a,
        ];
        assert_eq!(decode_stellar_g_address(sep23_g).unwrap(), sep23_raw_pk);
        assert_eq!(
            core::str::from_utf8(&encode_stellar_g_address(&sep23_raw_pk)).unwrap(),
            sep23_g
        );

        // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
        // Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0005.md
        let secret = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
        let expected_g = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";

        let seed = decode_stellar_secret_seed(secret).expect("valid secret");
        assert_eq!(
            core::str::from_utf8(&encode_stellar_secret_seed(&seed)).unwrap(),
            secret
        );

        let pubkey = derive_ed25519_pubkey_from_seed(&seed);
        let derived_g = encode_stellar_g_address(&pubkey);
        assert_eq!(core::str::from_utf8(&derived_g).unwrap(), expected_g);
        assert_eq!(decode_stellar_g_address(expected_g).unwrap(), pubkey);
    }

    #[test]
    fn test_recovery_journal_determinism_and_binding() {
        // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
        let seed = decode_stellar_secret_seed(
            "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN",
        )
        .unwrap();
        let network_id = stellar_network_id("Test SDF Network ; September 2015");
        let registry_id =
            stellar_registry_id("CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM");
        let input = RecoveryGuestInput {
            seed,
            ml_dsa_pubkey_hash: hash_ml_dsa_pubkey(&[0x11u8; ML_DSA_44_PK_LEN]),
            network_id,
            registry_id,
            nonce: 42,
        };

        let journal = compute_recovery_journal(&input);
        assert_eq!(
            journal.g_address_str(),
            "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
        );
        assert_eq!(journal.to_bytes().len(), JOURNAL_LEN);

        // Changing any bound public field must change the journal digest
        let mut modified = input.clone();
        modified.ml_dsa_pubkey_hash[0] ^= 0x01;
        assert_ne!(journal.digest(), compute_recovery_journal(&modified).digest());

        let mut replayed = input.clone();
        replayed.nonce = 43;
        assert_ne!(journal.digest(), compute_recovery_journal(&replayed).digest());

        let mut cross_registry = input.clone();
        cross_registry.registry_id[0] ^= 0x01;
        assert_ne!(
            journal.digest(),
            compute_recovery_journal(&cross_registry).digest()
        );
    }

    #[test]
    fn test_cli_random_seed_env_parity() {
        if let (Ok(secret), Ok(expected_g)) = (
            std::env::var("STELLAR_TEST_SECRET"),
            std::env::var("STELLAR_TEST_PUBLIC"),
        ) {
            let seed = decode_stellar_secret_seed(&secret).expect("valid random secret");
            let input = RecoveryGuestInput {
                seed,
                ml_dsa_pubkey_hash: [0xAB; 32],
                network_id: stellar_network_id("Test SDF Network ; September 2015"),
                registry_id: [0xCD; 32],
                nonce: 1,
            };
            let journal = compute_recovery_journal(&input);
            assert_eq!(
                journal.g_address_str(),
                expected_g,
                "derived G address must exactly match stellar-sdk"
            );
            println!(
                "PARITY_OK G={} JOURNAL_DIGEST={}",
                journal.g_address_str(),
                hex::encode(journal.digest())
            );
        }
    }
}
