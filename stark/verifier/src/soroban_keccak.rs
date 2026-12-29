// Adapted from StarkWare's S-two (commit d5a6afa9, Apache License 2.0, see stark/vendor/LICENSE):
// core/channel/keccak256.rs and core/vcs_lifted/keccak256_merkle.rs. Changed to hash with the Soroban host.

use alloc::vec::Vec;
use core::{array, iter};

use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;

pub const KECCAK_BYTES_PER_HASH: usize = 32;
pub const FELTS_PER_HASH: usize = 8;

#[cfg(target_arch = "wasm32")]
mod host_keccak {
    use core::cell::UnsafeCell;
    use soroban_sdk::{Bytes, Env};

    struct SyncEnvCell(UnsafeCell<Option<Env>>);
    // SAFETY: wasm32v1-none is single-threaded.
    unsafe impl Sync for SyncEnvCell {}

    static ACTIVE_ENV: SyncEnvCell = SyncEnvCell(UnsafeCell::new(None));

    pub struct EnvGuard;

    impl EnvGuard {
        pub fn enter(env: &Env) -> Self {
            unsafe {
                *ACTIVE_ENV.0.get() = Some(env.clone());
            }
            Self
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                *ACTIVE_ENV.0.get() = None;
            }
        }
    }

    pub fn keccak256(data: &[u8]) -> [u8; 32] {
        let env = unsafe { (*ACTIVE_ENV.0.get()).as_ref().expect("Soroban Env not initialized") };
        let bytes = Bytes::from_slice(env, data);
        env.crypto().keccak256(&bytes).to_array()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host_keccak {
    extern crate std;
    use core::cell::RefCell;
    use soroban_sdk::{Bytes, Env};

    std::thread_local! {
        static ACTIVE_ENV: RefCell<Option<Env>> = const { RefCell::new(None) };
    }

    pub struct EnvGuard;

    impl EnvGuard {
        pub fn enter(env: &Env) -> Self {
            ACTIVE_ENV.with(|cell| {
                *cell.borrow_mut() = Some(env.clone());
            });
            Self
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            ACTIVE_ENV.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }

    pub fn keccak256(data: &[u8]) -> [u8; 32] {
        ACTIVE_ENV.with(|cell| {
            let borrow = cell.borrow();
            let env = borrow.as_ref().expect("Soroban Env not initialized");
            let bytes = Bytes::from_slice(env, data);
            env.crypto().keccak256(&bytes).to_array()
        })
    }
}

pub use host_keccak::EnvGuard;

/// Soroban host-function Keccak256 Merkle hasher implementing S-two's `MerkleHasherLifted`.
/// Produces byte-for-byte identical hashes to `stwo::core::vcs::keccak256_hash::Keccak256Hasher`.
#[derive(Clone, Debug, Default)]
pub struct SorobanKeccakHasher {
    buf: Vec<u8>,
}

impl MerkleHasherLifted for SorobanKeccakHasher {
    type Hash = Keccak256Hash;

    fn hash_children(children_hashes: (Self::Hash, Self::Hash)) -> Self::Hash {
        let (left_child, right_child) = children_hashes;
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&left_child.0);
        buf[32..].copy_from_slice(&right_child.0);
        Keccak256Hash(host_keccak::keccak256(&buf))
    }

    fn update_leaf(&mut self, column_values: &[BaseField]) {
        let start = self.buf.len();
        self.buf.resize(start + column_values.len() * 4, 0);
        for (dst, x) in self.buf[start..].chunks_exact_mut(4).zip(column_values) {
            dst.copy_from_slice(&x.0.to_be_bytes());
        }
    }

    fn finalize(self) -> Self::Hash {
        Keccak256Hash(host_keccak::keccak256(&self.buf))
    }
}

/// Soroban host-function Fiat-Shamir channel implementing S-two's `Channel`.
/// Produces byte-for-byte identical transcripts to `stwo::core::channel::Keccak256Channel`.
#[derive(Default, Clone, Debug)]
pub struct SorobanKeccakChannel {
    digest: Keccak256Hash,
    n_draws: u32,
}

impl SorobanKeccakChannel {
    pub const POW_PREFIX: u32 = 0x12345678;

    pub const fn digest(&self) -> Keccak256Hash {
        self.digest
    }

    pub const fn update_digest(&mut self, new_digest: Keccak256Hash) {
        self.digest = new_digest;
        self.n_draws = 0;
    }

    fn draw_base_felts(&mut self) -> [BaseField; FELTS_PER_HASH] {
        loop {
            let u32s: [u32; FELTS_PER_HASH] = self.draw_u32s().try_into().unwrap();
            if u32s.iter().all(|x| *x < 2 * P) {
                return u32s
                    .into_iter()
                    .map(BaseField::partial_reduce)
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap();
            }
        }
    }
}

impl Channel for SorobanKeccakChannel {
    const BYTES_PER_HASH: usize = KECCAK_BYTES_PER_HASH;

    fn mix_felts(&mut self, felts: &[SecureField]) {
        let mut buf = Vec::with_capacity(32 + felts.len() * 16);
        buf.extend_from_slice(self.digest.as_ref());
        for qm31 in felts {
            for m31 in qm31.to_m31_array() {
                buf.extend_from_slice(&m31.0.to_be_bytes());
            }
        }
        self.update_digest(Keccak256Hash(host_keccak::keccak256(&buf)));
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        let mut buf = Vec::with_capacity(32 + data.len() * 4);
        buf.extend_from_slice(self.digest.as_ref());
        for word in data {
            buf.extend_from_slice(&word.to_be_bytes());
        }
        self.update_digest(Keccak256Hash(host_keccak::keccak256(&buf)));
    }

    fn mix_u64(&mut self, value: u64) {
        self.mix_u32s(&[(value >> 32) as u32, value as u32]);
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        let felts: [BaseField; FELTS_PER_HASH] = self.draw_base_felts();
        SecureField::from_m31_array(felts[..SECURE_EXTENSION_DEGREE].try_into().unwrap())
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        let mut felts = iter::from_fn(|| Some(self.draw_base_felts())).flatten();
        let secure_felts = iter::from_fn(|| {
            Some(SecureField::from_m31_array([
                felts.next()?,
                felts.next()?,
                felts.next()?,
                felts.next()?,
            ]))
        });
        secure_felts.take(n_felts).collect()
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        let mut hash_input = [0u8; 37];
        hash_input[..32].copy_from_slice(self.digest.as_ref());
        hash_input[32..36].copy_from_slice(&self.n_draws.to_be_bytes());
        hash_input[36] = 0u8;

        self.n_draws += 1;
        let out = host_keccak::keccak256(&hash_input);
        out.chunks_exact(4)
            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
            .collect()
    }

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        let digest = self.digest();
        let mut input1 = [0u8; 52];
        input1[0..4].copy_from_slice(&Self::POW_PREFIX.to_be_bytes());
        // input1[4..16] are zeros
        input1[16..48].copy_from_slice(&digest.0);
        input1[48..52].copy_from_slice(&n_bits.to_be_bytes());
        let prefixed = host_keccak::keccak256(&input1);

        let mut input2 = [0u8; 40];
        input2[0..32].copy_from_slice(&prefixed);
        input2[32..40].copy_from_slice(&nonce.to_be_bytes());
        let res = host_keccak::keccak256(&input2);

        let n_zeros = u128::from_be_bytes(array::from_fn(|i| res[i])).leading_zeros();
        n_zeros >= n_bits
    }
}

#[derive(Default)]
pub struct SorobanKeccakMerkleChannel;

impl MerkleChannel for SorobanKeccakMerkleChannel {
    type C = SorobanKeccakChannel;
    type H = SorobanKeccakHasher;

    fn mix_root(channel: &mut Self::C, root: Keccak256Hash) {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(channel.digest().as_ref());
        buf[32..].copy_from_slice(root.as_ref());
        channel.update_digest(Keccak256Hash(host_keccak::keccak256(&buf)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::Env;
    use stwo::core::channel::Keccak256Channel;
    use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};

    #[test]
    fn soroban_keccak_matches_native_byte_for_byte() {
        let env = Env::default();
        let _guard = EnvGuard::enter(&env);

        // 1. Merkle leaf hash
        let vals: Vec<BaseField> = (0..100).map(|i| BaseField::from_u32_unchecked(i * 17 + 3)).collect();
        let mut native_h = Keccak256MerkleHasher::default();
        native_h.update_leaf(&vals);
        let native_leaf = MerkleHasherLifted::finalize(native_h);

        let mut soroban_h = SorobanKeccakHasher::default();
        soroban_h.update_leaf(&vals);
        let soroban_leaf = soroban_h.finalize();
        assert_eq!(soroban_leaf.0, native_leaf.0);

        // 2. Merkle internal node hash_children
        let other = Keccak256Hash([0xAB; 32]);
        let native_node = Keccak256MerkleHasher::hash_children((native_leaf, other));
        let soroban_node = SorobanKeccakHasher::hash_children((soroban_leaf, other));
        assert_eq!(soroban_node.0, native_node.0);

        // 3. Channel transcript: mix_u32s, mix_u64, mix_root, mix_felts, draw_u32s, draw_secure_felts, verify_pow_nonce
        let mut native_c = Keccak256Channel::default();
        let mut soroban_c = SorobanKeccakChannel::default();

        native_c.mix_u32s(&[0x01020304, 0xdeadbeef, 42, 0]);
        soroban_c.mix_u32s(&[0x01020304, 0xdeadbeef, 42, 0]);
        assert_eq!(soroban_c.digest().0, native_c.digest().0);

        native_c.mix_u64(0x1122334455667788);
        soroban_c.mix_u64(0x1122334455667788);
        assert_eq!(soroban_c.digest().0, native_c.digest().0);

        Keccak256MerkleChannel::mix_root(&mut native_c, native_node);
        SorobanKeccakMerkleChannel::mix_root(&mut soroban_c, soroban_node);
        assert_eq!(soroban_c.digest().0, native_c.digest().0);

        let sample_felts = [
            SecureField::from_u32_unchecked(1, 2, 3, 4),
            SecureField::from_u32_unchecked(100, 200, 300, 400),
        ];
        native_c.mix_felts(&sample_felts);
        soroban_c.mix_felts(&sample_felts);
        assert_eq!(soroban_c.digest().0, native_c.digest().0);

        assert_eq!(soroban_c.draw_u32s(), native_c.draw_u32s());
        assert_eq!(soroban_c.draw_secure_felt(), native_c.draw_secure_felt());
        assert_eq!(soroban_c.draw_secure_felts(7), native_c.draw_secure_felts(7));

        for nonce in 0..64u64 {
            assert_eq!(
                soroban_c.verify_pow_nonce(4, nonce),
                native_c.verify_pow_nonce(4, nonce)
            );
        }
    }
}
