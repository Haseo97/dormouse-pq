//! WARNING: This proof reveals the Ed25519 scalar (private key); NEVER use it with an active account or real key.
//! Compact proof decoder for Soroban no_std verifier.

use alloc::vec::Vec;

use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriConfig, FriLayerProof, FriProof};
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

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

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_len(&mut self, max_len: usize) -> Result<usize, &'static str> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err("length exceeds limit");
        }
        Ok(len)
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

    fn read_bases(&mut self, n: usize) -> Result<Vec<BaseField>, &'static str> {
        let bytes = self.read_exact(n.checked_mul(4).ok_or("overflow")?)?;
        let mut out = Vec::with_capacity(n);
        let mut max = 0u32;
        for b in bytes.chunks_exact(4) {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            max = max.max(v);
            out.push(BaseField::from_u32_unchecked(v));
        }
        if max >= P {
            return Err("non-canonical M31 element");
        }
        Ok(out)
    }

    fn read_hash<H: MerkleHasherLifted>(&mut self) -> Result<H::Hash, &'static str>
    where
        for<'b> H::Hash: From<&'b [u8]>,
    {
        let b = self.read_exact(32)?;
        Ok(H::Hash::from(b))
    }

    fn read_decommitment<H: MerkleHasherLifted>(
        &mut self,
    ) -> Result<MerkleDecommitmentLifted<H>, &'static str>
    where
        for<'b> H::Hash: From<&'b [u8]>,
    {
        let n = self.read_len(4096)?;
        let mut hash_witness = Vec::with_capacity(n);
        for _ in 0..n {
            hash_witness.push(self.read_hash::<H>()?);
        }
        Ok(MerkleDecommitmentLifted { hash_witness })
    }

    fn read_fri_layer<H: MerkleHasherLifted>(&mut self) -> Result<FriLayerProof<H>, &'static str>
    where
        for<'b> H::Hash: From<&'b [u8]>,
    {
        let n_w = self.read_len(4096)?;
        let mut fri_witness = Vec::with_capacity(n_w);
        for _ in 0..n_w {
            fri_witness.push(self.read_secure()?);
        }
        let decommitment = self.read_decommitment::<H>()?;
        let commitment = self.read_hash::<H>()?;
        Ok(FriLayerProof { fri_witness, decommitment, commitment })
    }
}

pub fn decode_compact<H: MerkleHasherLifted>(data: &[u8]) -> Result<StarkProof<H>, &'static str>
where
    for<'b> H::Hash: From<&'b [u8]>,
{
    let mut r = Reader::new(data);

    let pow_bits = r.read_u32()?;
    let log_last_layer_degree_bound = r.read_u32()?;
    let log_blowup_factor = r.read_u32()?;
    let n_queries = r.read_len(256)?;
    let fold_step = r.read_u32()?;
    let min_lifting_log_size = r.read_u32()?;

    let config = PcsConfig {
        pow_bits,
        fri_config: FriConfig {
            log_last_layer_degree_bound,
            log_blowup_factor,
            n_queries,
            fold_step,
        },
        min_lifting_log_size,
    };

    let n_commitments = r.read_len(16)?;
    let mut commitments = Vec::with_capacity(n_commitments);
    for _ in 0..n_commitments {
        commitments.push(r.read_hash::<H>()?);
    }

    let n_sv_trees = r.read_len(16)?;
    let mut sampled_values = Vec::with_capacity(n_sv_trees);
    for _ in 0..n_sv_trees {
        let n_cols = r.read_len(1024)?;
        let mut cols = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let n_vals = r.read_len(64)?;
            let mut vals = Vec::with_capacity(n_vals);
            for _ in 0..n_vals {
                vals.push(r.read_secure()?);
            }
            cols.push(vals);
        }
        sampled_values.push(cols);
    }

    let n_decommit = r.read_len(16)?;
    let mut decommitments = Vec::with_capacity(n_decommit);
    for _ in 0..n_decommit {
        decommitments.push(r.read_decommitment::<H>()?);
    }

    let n_qv_trees = r.read_len(16)?;
    let mut queried_values = Vec::with_capacity(n_qv_trees);
    for _ in 0..n_qv_trees {
        let n_cols = r.read_len(1024)?;
        let mut cols = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let n_vals = r.read_len(1024)?;
            cols.push(r.read_bases(n_vals)?);
        }
        queried_values.push(cols);
    }

    let proof_of_work = r.read_u64()?;
    let first_layer = r.read_fri_layer::<H>()?;

    let n_inner = r.read_len(64)?;
    let mut inner_layers = Vec::with_capacity(n_inner);
    for _ in 0..n_inner {
        inner_layers.push(r.read_fri_layer::<H>()?);
    }

    let n_last = r.read_len(4096)?;
    if n_last == 0 || !n_last.is_power_of_two() {
        return Err("last_layer_poly length must be a power of two");
    }
    let mut last_coeffs = Vec::with_capacity(n_last);
    for _ in 0..n_last {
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
