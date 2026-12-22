use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriConfig, FriLayerProof, FriProof};
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProofSectionOffsets {
    pub config: (usize, usize),
    pub commitments: (usize, usize),
    pub sampled_values: (usize, usize),
    pub decommitments: (usize, usize),
    pub queried_values: (usize, usize),
    pub proof_of_work: (usize, usize),
    pub fri_first_layer: (usize, usize),
    pub fri_inner_layers: Vec<(usize, usize)>,
    pub fri_last_layer: (usize, usize),
    pub total_len: usize,
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    push_u32(out, u32::try_from(len).expect("length fits in u32"));
}

fn push_base(out: &mut Vec<u8>, f: BaseField) {
    push_u32(out, f.0);
}

fn push_secure(out: &mut Vec<u8>, f: SecureField) {
    for m in f.to_m31_array() {
        push_base(out, m);
    }
}

fn push_hash<H: MerkleHasherLifted>(out: &mut Vec<u8>, h: &H::Hash)
where
    H::Hash: AsRef<[u8]>,
{
    let b = h.as_ref();
    assert_eq!(b.len(), 32);
    out.extend_from_slice(b);
}

fn push_decommitment<H: MerkleHasherLifted>(out: &mut Vec<u8>, d: &MerkleDecommitmentLifted<H>)
where
    H::Hash: AsRef<[u8]>,
{
    push_len(out, d.hash_witness.len());
    for h in &d.hash_witness {
        push_hash::<H>(out, h);
    }
}

fn push_fri_layer<H: MerkleHasherLifted>(out: &mut Vec<u8>, layer: &FriLayerProof<H>)
where
    H::Hash: AsRef<[u8]>,
{
    push_len(out, layer.fri_witness.len());
    for f in &layer.fri_witness {
        push_secure(out, *f);
    }
    push_decommitment::<H>(out, &layer.decommitment);
    push_hash::<H>(out, &layer.commitment);
}

pub fn encode_compact<H: MerkleHasherLifted>(
    proof: &StarkProof<H>,
) -> (Vec<u8>, ProofSectionOffsets)
where
    H::Hash: AsRef<[u8]>,
{
    let p = &proof.0;
    let mut out = Vec::new();

    let config_start = out.len();
    push_u32(&mut out, p.config.pow_bits);
    push_u32(&mut out, p.config.fri_config.log_last_layer_degree_bound);
    push_u32(&mut out, p.config.fri_config.log_blowup_factor);
    push_len(&mut out, p.config.fri_config.n_queries);
    push_u32(&mut out, p.config.fri_config.fold_step);
    push_u32(&mut out, p.config.min_lifting_log_size);
    let config_end = out.len();

    let commitments_start = out.len();
    push_len(&mut out, p.commitments.0.len());
    for h in &p.commitments.0 {
        push_hash::<H>(&mut out, h);
    }
    let commitments_end = out.len();

    let sampled_start = out.len();
    push_len(&mut out, p.sampled_values.0.len());
    for tree in &p.sampled_values.0 {
        push_len(&mut out, tree.len());
        for col in tree {
            push_len(&mut out, col.len());
            for f in col {
                push_secure(&mut out, *f);
            }
        }
    }
    let sampled_end = out.len();

    let decommit_start = out.len();
    push_len(&mut out, p.decommitments.0.len());
    for d in &p.decommitments.0 {
        push_decommitment::<H>(&mut out, d);
    }
    let decommit_end = out.len();

    let queried_start = out.len();
    push_len(&mut out, p.queried_values.0.len());
    for tree in &p.queried_values.0 {
        push_len(&mut out, tree.len());
        for col in tree {
            push_len(&mut out, col.len());
            for f in col {
                push_base(&mut out, *f);
            }
        }
    }
    let queried_end = out.len();

    let pow_start = out.len();
    push_u64(&mut out, p.proof_of_work);
    let pow_end = out.len();

    let fri_first_start = out.len();
    push_fri_layer::<H>(&mut out, &p.fri_proof.first_layer);
    let fri_first_end = out.len();

    push_len(&mut out, p.fri_proof.inner_layers.len());
    let mut fri_inner_layers = Vec::with_capacity(p.fri_proof.inner_layers.len());
    for layer in &p.fri_proof.inner_layers {
        let s = out.len();
        push_fri_layer::<H>(&mut out, layer);
        let e = out.len();
        fri_inner_layers.push((s, e));
    }

    let fri_last_start = out.len();
    let coeffs: &[SecureField] = &p.fri_proof.last_layer_poly;
    push_len(&mut out, coeffs.len());
    for f in coeffs {
        push_secure(&mut out, *f);
    }
    let fri_last_end = out.len();

    let offsets = ProofSectionOffsets {
        config: (config_start, config_end),
        commitments: (commitments_start, commitments_end),
        sampled_values: (sampled_start, sampled_end),
        decommitments: (decommit_start, decommit_end),
        queried_values: (queried_start, queried_end),
        proof_of_work: (pow_start, pow_end),
        fri_first_layer: (fri_first_start, fri_first_end),
        fri_inner_layers,
        fri_last_layer: (fri_last_start, fri_last_end),
        total_len: out.len(),
    };
    (out, offsets)
}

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

    if fold_step == 0 || log_blowup_factor == 0 || log_blowup_factor > 16 || n_queries == 0 {
        return Err("invalid fri config");
    }
    let config = PcsConfig {
        pow_bits,
        fri_config: FriConfig::new(
            log_last_layer_degree_bound,
            log_blowup_factor,
            n_queries,
            fold_step,
        ),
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
            let mut vals = Vec::with_capacity(n_vals);
            for _ in 0..n_vals {
                vals.push(r.read_base()?);
            }
            cols.push(vals);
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
