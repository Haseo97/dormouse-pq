//! Fixed-shape compact proof decoder (v2) with NO preprocessed tree and NO redundant length fields.
//!
//! All fixed dimensions (config, tree count = 2, column counts, per-column mask lengths,
//! FRI inner layer count, FRI last-layer polynomial length) are supplied by the verifier's own
//! compile-time constants rather than read from the proof.
//! Only variable counts affected by query deduplication are encoded:
//! - 1 byte `q_len` (shared across trace and composition trees, checked `1..=n_queries`)
//! - `u16` Merkle hash witness lengths for trace, composition, and FRI layers
//! - `u16` FRI witness lengths for each FRI layer
//! Rejects non-canonical M31 elements (`>= P`) and any trailing bytes.

use alloc::vec;
use alloc::vec::Vec;

use stark_hidden_air::params::{N_COMPOSITION_COLS, N_FRI_INNER_LAYERS, N_FRI_LAST_LAYER_COEFFS};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriLayerProof, FriProof};
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

/// Empty preprocessed tree root: `keccak256(&[])` = `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
pub const EMPTY_PP_ROOT: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
    0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
    0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("overflow")?;
        if end > self.data.len() {
            return Err("unexpected EOF");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, &'static str> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_base(&mut self) -> Result<BaseField, &'static str> {
        let v = self.read_u32()?;
        if v >= P {
            return Err("non-canonical M31 element");
        }
        Ok(BaseField::from_u32_unchecked(v))
    }

    fn read_secure(&mut self) -> Result<SecureField, &'static str> {
        let a = self.read_base()?;
        let b = self.read_base()?;
        let c = self.read_base()?;
        let d = self.read_base()?;
        Ok(SecureField::from_m31_array([a, b, c, d]))
    }

    fn read_hash<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
        &mut self,
    ) -> Result<Keccak256Hash, &'static str> {
        let b = self.read_exact(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(b);
        Ok(Keccak256Hash(arr))
    }

    fn read_decommitment<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
        &mut self,
    ) -> Result<MerkleDecommitmentLifted<H>, &'static str> {
        let n = self.read_u16()? as usize;
        if n > 2048 {
            return Err("decommitment witness too long");
        }
        let mut hash_witness = Vec::with_capacity(n);
        for _ in 0..n {
            hash_witness.push(self.read_hash::<H>()?);
        }
        Ok(MerkleDecommitmentLifted { hash_witness })
    }

    fn read_fri_layer<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
        &mut self,
    ) -> Result<FriLayerProof<H>, &'static str> {
        let n_w = self.read_u16()? as usize;
        if n_w > 2048 {
            return Err("fri witness too long");
        }
        let mut fri_witness = Vec::with_capacity(n_w);
        for _ in 0..n_w {
            fri_witness.push(self.read_secure()?);
        }
        let decommitment = self.read_decommitment::<H>()?;
        let commitment = self.read_hash::<H>()?;
        Ok(FriLayerProof { fri_witness, decommitment, commitment })
    }
}

/// Decode a fixed-shape v2 proof (NO preprocessed tree; tree 0 reconstructed as empty).
pub fn decode_fixed_v2<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
    data: &[u8],
    config: PcsConfig,
    trace_mask_lens: &[usize],
) -> Result<StarkProof<H>, &'static str> {
    let mut r = Reader::new(data);
    let n_trace_cols = trace_mask_lens.len();

    // 1. Two tree commitments (trace + composition); tree 0 is fixed empty preprocessed root.
    let c_trace = r.read_hash::<H>()?;
    let c_comp = r.read_hash::<H>()?;
    let commitments = vec![Keccak256Hash(EMPTY_PP_ROOT), c_trace, c_comp];

    // 2. Sampled values: tree 0 = empty, tree 1 = fixed mask_lens, tree 2 = 8 cols x 1 val.
    let mut sv_trace = Vec::with_capacity(n_trace_cols);
    for &mlen in trace_mask_lens {
        let mut col = Vec::with_capacity(mlen);
        for _ in 0..mlen {
            col.push(r.read_secure()?);
        }
        sv_trace.push(col);
    }
    let mut sv_comp = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        sv_comp.push(vec![r.read_secure()?]);
    }
    let sampled_values = vec![Vec::new(), sv_trace, sv_comp];

    // 3. Decommitments: tree 0 = empty, tree 1 + tree 2 from proof.
    let d_trace = r.read_decommitment::<H>()?;
    let d_comp = r.read_decommitment::<H>()?;
    let decommitments = vec![MerkleDecommitmentLifted::empty(), d_trace, d_comp];

    // 4. Queried values: single shared u8 q_len in 1..=n_queries, then raw M31s for trace & comp.
    let q_len = r.read_u8()? as usize;
    if q_len == 0 || q_len > config.fri_config.n_queries {
        return Err("invalid q_len");
    }
    let mut qv_trace = Vec::with_capacity(n_trace_cols);
    for _ in 0..n_trace_cols {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(r.read_base()?);
        }
        qv_trace.push(col);
    }
    let mut qv_comp = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(r.read_base()?);
        }
        qv_comp.push(col);
    }
    let queried_values = vec![Vec::new(), qv_trace, qv_comp];

    // 5. Proof of work nonce.
    let proof_of_work = r.read_u64()?;

    // 6. FRI layers: first layer + fixed N_FRI_INNER_LAYERS inner layers + fixed last layer poly.
    let first_layer = r.read_fri_layer::<H>()?;
    let mut inner_layers = Vec::with_capacity(N_FRI_INNER_LAYERS);
    for _ in 0..N_FRI_INNER_LAYERS {
        inner_layers.push(r.read_fri_layer::<H>()?);
    }
    let mut last_coeffs = Vec::with_capacity(N_FRI_LAST_LAYER_COEFFS);
    for _ in 0..N_FRI_LAST_LAYER_COEFFS {
        last_coeffs.push(r.read_secure()?);
    }
    let last_layer_poly = LinePoly::new(last_coeffs);

    if r.pos != data.len() {
        return Err("trailing bytes after proof");
    }

    Ok(StarkProof(CommitmentSchemeProof {
        config,
        commitments: TreeVec(commitments),
        sampled_values: TreeVec(sampled_values),
        decommitments: TreeVec(decommitments),
        queried_values: TreeVec(queried_values),
        proof_of_work,
        fri_proof: FriProof { first_layer, inner_layers, last_layer_poly },
    }))
}
