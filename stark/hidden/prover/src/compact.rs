//! Fixed-shape compact v2 proof encoder/decoder (NO preprocessed tree, NO fixed length fields).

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

pub const EMPTY_PP_ROOT: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
    0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
    0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

fn push_u16(out: &mut Vec<u8>, v: usize) {
    let val = u16::try_from(v).expect("length fits in u16");
    out.extend_from_slice(&val.to_le_bytes());
}

fn push_base(out: &mut Vec<u8>, f: BaseField) {
    out.extend_from_slice(&f.0.to_le_bytes());
}

fn push_secure(out: &mut Vec<u8>, f: SecureField) {
    for m in f.to_m31_array() {
        push_base(out, m);
    }
}

fn push_hash(out: &mut Vec<u8>, h: &Keccak256Hash) {
    out.extend_from_slice(&h.0);
}

fn push_decommitment<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
    out: &mut Vec<u8>,
    d: &MerkleDecommitmentLifted<H>,
) {
    push_u16(out, d.hash_witness.len());
    for h in &d.hash_witness {
        push_hash(out, h);
    }
}

fn push_fri_layer<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
    out: &mut Vec<u8>,
    layer: &FriLayerProof<H>,
) {
    push_u16(out, layer.fri_witness.len());
    for f in &layer.fri_witness {
        push_secure(out, *f);
    }
    push_decommitment(out, &layer.decommitment);
    push_hash(out, &layer.commitment);
}

pub fn encode_fixed_v2<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
    proof: &StarkProof<H>,
    trace_mask_lens: &[usize],
) -> Vec<u8> {
    let p = &proof.0;
    assert_eq!(p.commitments.0.len(), 3, "expected 3 trees (empty pp + trace + comp)");
    assert!(p.sampled_values.0[0].is_empty(), "tree 0 must have 0 sampled cols");
    assert!(p.queried_values.0[0].is_empty(), "tree 0 must have 0 queried cols");
    assert!(p.decommitments.0[0].hash_witness.is_empty(), "tree 0 must have empty decommitment");
    assert_eq!(p.sampled_values.0[1].len(), trace_mask_lens.len());
    assert_eq!(p.sampled_values.0[2].len(), N_COMPOSITION_COLS);
    assert_eq!(p.fri_proof.inner_layers.len(), N_FRI_INNER_LAYERS);
    assert_eq!(p.fri_proof.last_layer_poly.len(), N_FRI_LAST_LAYER_COEFFS);

    let mut out = Vec::new();
    // 1. Commitments (trace + comp)
    push_hash(&mut out, &p.commitments.0[1]);
    push_hash(&mut out, &p.commitments.0[2]);

    // 2. Sampled values (trace + comp)
    for (col, &exp_len) in p.sampled_values.0[1].iter().zip(trace_mask_lens.iter()) {
        assert_eq!(col.len(), exp_len);
        for f in col {
            push_secure(&mut out, *f);
        }
    }
    for col in &p.sampled_values.0[2] {
        assert_eq!(col.len(), 1);
        push_secure(&mut out, col[0]);
    }

    // 3. Decommitments (trace + comp)
    push_decommitment(&mut out, &p.decommitments.0[1]);
    push_decommitment(&mut out, &p.decommitments.0[2]);

    // 4. Queried values: single shared u8 q_len
    let q_len = p.queried_values.0[1][0].len();
    assert!(q_len >= 1 && q_len <= u8::MAX as usize);
    out.push(q_len as u8);
    for col in &p.queried_values.0[1] {
        assert_eq!(col.len(), q_len);
        for f in col {
            push_base(&mut out, *f);
        }
    }
    for col in &p.queried_values.0[2] {
        assert_eq!(col.len(), q_len);
        for f in col {
            push_base(&mut out, *f);
        }
    }

    // 5. Proof of work
    out.extend_from_slice(&p.proof_of_work.to_le_bytes());

    // 6. FRI layers
    push_fri_layer(&mut out, &p.fri_proof.first_layer);
    for layer in &p.fri_proof.inner_layers {
        push_fri_layer(&mut out, layer);
    }
    for f in p.fri_proof.last_layer_poly.iter() {
        push_secure(&mut out, *f);
    }
    out
}

pub fn decode_fixed_v2<H: MerkleHasherLifted<Hash = Keccak256Hash>>(
    data: &[u8],
    config: PcsConfig,
    trace_mask_lens: &[usize],
    empty_pp_root: [u8; 32],
) -> Result<StarkProof<H>, &'static str> {
    let mut pos = 0usize;
    let read_exact = |pos: &mut usize, n: usize| -> Result<&[u8], &'static str> {
        let end = pos.checked_add(n).ok_or("overflow")?;
        if end > data.len() {
            return Err("unexpected EOF");
        }
        let s = &data[*pos..end];
        *pos = end;
        Ok(s)
    };
    let read_u16 = |pos: &mut usize| -> Result<usize, &'static str> {
        let b = read_exact(pos, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let read_base = |pos: &mut usize| -> Result<BaseField, &'static str> {
        let b = read_exact(pos, 4)?;
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if v >= P {
            return Err("non-canonical M31");
        }
        Ok(BaseField::from_u32_unchecked(v))
    };
    let read_secure = |pos: &mut usize| -> Result<SecureField, &'static str> {
        Ok(SecureField::from_m31_array([
            read_base(pos)?,
            read_base(pos)?,
            read_base(pos)?,
            read_base(pos)?,
        ]))
    };
    let read_hash = |pos: &mut usize| -> Result<Keccak256Hash, &'static str> {
        let b = read_exact(pos, 32)?;
        Ok(Keccak256Hash(b.try_into().unwrap()))
    };
    let read_decommit = |pos: &mut usize| -> Result<MerkleDecommitmentLifted<H>, &'static str> {
        let n = read_u16(pos)?;
        let mut hw = Vec::with_capacity(n);
        for _ in 0..n {
            hw.push(read_hash(pos)?);
        }
        Ok(MerkleDecommitmentLifted { hash_witness: hw })
    };
    let read_fri = |pos: &mut usize| -> Result<FriLayerProof<H>, &'static str> {
        let nw = read_u16(pos)?;
        let mut fw = Vec::with_capacity(nw);
        for _ in 0..nw {
            fw.push(read_secure(pos)?);
        }
        let decommitment = read_decommit(pos)?;
        let commitment = read_hash(pos)?;
        Ok(FriLayerProof { fri_witness: fw, decommitment, commitment })
    };

    let c_trace = read_hash(&mut pos)?;
    let c_comp = read_hash(&mut pos)?;
    let commitments = vec![Keccak256Hash(empty_pp_root), c_trace, c_comp];

    let mut sv_trace = Vec::with_capacity(trace_mask_lens.len());
    for &mlen in trace_mask_lens {
        let mut col = Vec::with_capacity(mlen);
        for _ in 0..mlen {
            col.push(read_secure(&mut pos)?);
        }
        sv_trace.push(col);
    }
    let mut sv_comp = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        sv_comp.push(vec![read_secure(&mut pos)?]);
    }

    let d_trace = read_decommit(&mut pos)?;
    let d_comp = read_decommit(&mut pos)?;

    let q_len = read_exact(&mut pos, 1)?[0] as usize;
    if q_len == 0 || q_len > config.fri_config.n_queries {
        return Err("invalid q_len");
    }
    let mut qv_trace = Vec::with_capacity(trace_mask_lens.len());
    for _ in 0..trace_mask_lens.len() {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(read_base(&mut pos)?);
        }
        qv_trace.push(col);
    }
    let mut qv_comp = Vec::with_capacity(N_COMPOSITION_COLS);
    for _ in 0..N_COMPOSITION_COLS {
        let mut col = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            col.push(read_base(&mut pos)?);
        }
        qv_comp.push(col);
    }

    let pow_b = read_exact(&mut pos, 8)?;
    let proof_of_work = u64::from_le_bytes(pow_b.try_into().unwrap());

    let first_layer = read_fri(&mut pos)?;
    let mut inner_layers = Vec::with_capacity(N_FRI_INNER_LAYERS);
    for _ in 0..N_FRI_INNER_LAYERS {
        inner_layers.push(read_fri(&mut pos)?);
    }
    let mut last_coeffs = Vec::with_capacity(N_FRI_LAST_LAYER_COEFFS);
    for _ in 0..N_FRI_LAST_LAYER_COEFFS {
        last_coeffs.push(read_secure(&mut pos)?);
    }
    if pos != data.len() {
        return Err("trailing bytes");
    }

    Ok(StarkProof(CommitmentSchemeProof {
        config,
        commitments: TreeVec(commitments),
        sampled_values: TreeVec(vec![vec![], sv_trace, sv_comp]),
        decommitments: TreeVec(vec![MerkleDecommitmentLifted::empty(), d_trace, d_comp]),
        queried_values: TreeVec(vec![vec![], qv_trace, qv_comp]),
        proof_of_work,
        fri_proof: FriProof {
            first_layer,
            inner_layers,
            last_layer_poly: LinePoly::new(last_coeffs),
        },
    }))
}
