// This file was changed for Dormouse (upstream: S-two commit d5a6afa9). See docs/stark-path.md, section 3.4.

//! Vector commitment scheme (VCS) module.

pub mod blake2_hash;
pub mod blake2_merkle;
pub mod hash;
pub mod keccak256_hash;
mod merkle_hasher;
pub use merkle_hasher::MerkleHasher;
pub mod utils;
pub mod verifier;
