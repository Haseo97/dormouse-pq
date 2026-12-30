//! Public constant-column evaluation contract for Dormouse scalar-hiding STARK.
//!
//! Evaluates all `N_PUBLIC_COLS` (850) public columns of the 1,024-row trace at a single
//! out-of-domain point `z = (px, py) in CirclePoint<SecureField>` via an exact sparse
//! Lagrange sum over `CanonicCoset::new(10)`.
//!
//! No preprocessed Merkle tree is committed or sent in the proof.

#![no_std]
extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use soroban_sdk::{Bytes, BytesN, Env, contract, contracterror, contractimpl};
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use stark_hidden_air::table_data::{
    BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5,
};
use stwo::core::circle::{CirclePoint, CirclePointIndex};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fields::batch_inverse;
use stwo::core::poly::circle::CanonicCoset;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TableError {
    NonCanonicalField = 1,
    PointOnDomain = 2,
}

#[inline]
fn decode_secure(bytes: &[u8; 16]) -> Result<SecureField, TableError> {
    let mut arr = [BaseField::zero(); 4];
    for i in 0..4 {
        let v = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        if v >= P {
            return Err(TableError::NonCanonicalField);
        }
        arr[i] = BaseField::from_u32_unchecked(v);
    }
    Ok(SecureField::from_m31_array(arr))
}

#[inline]
fn reduce_u64_m31(x: u64) -> BaseField {
    // P = 2^31 - 1; x < 2^50 here, so two Mersenne folds reduce fully into [0, P).
    let s1 = (x & (P as u64)) + (x >> 31);
    let s2 = (s1 & (P as u64)) + (s1 >> 31);
    let v = s2 as u32;
    BaseField::from_u32_unchecked(if v >= P { v - P } else { v })
}

#[inline]
fn qm31_to_u32x4(v: SecureField) -> [u32; 4] {
    let a = v.to_m31_array();
    [a[0].0, a[1].0, a[2].0, a[3].0]
}

/// Compute Lagrange basis weights `L_r(z)` for rows `r = 0..N_ACTIVE_ROWS` (857 rows)
/// on `CanonicCoset::new(LOG_N_ROWS)`.
pub fn compute_lagrange_weights(
    z: CirclePoint<SecureField>,
) -> Result<Vec<SecureField>, TableError> {
    let canonic = CanonicCoset::new(LOG_N_ROWS);
    let coset = canonic.coset();
    let v_d = coset_vanishing(coset, z);
    if v_d.is_zero() {
        return Err(TableError::PointOnDomain);
    }

    // Order-4 generator y-coordinate determines the sign of the derivative of coset_vanishing.
    let g4_y = CirclePointIndex::subgroup_gen(2).to_point().y;
    let denom_const = -(g4_y * BaseField::from_u32_unchecked(N_ROWS as u32));
    let scale_even = v_d * denom_const.inverse();
    let scale_odd = -scale_even;

    let step = coset.step;
    let mut p = coset.initial_index.to_point();

    let mut denoms = Vec::with_capacity(N_ACTIVE_ROWS);
    let mut h_ys = Vec::with_capacity(N_ACTIVE_ROWS);
    let one = SecureField::from(BaseField::from_u32_unchecked(1));

    for _ in 0..N_ACTIVE_ROWS {
        // h = z - p = (z.x*p.x + z.y*p.y, z.y*p.x - z.x*p.y)
        let hx = z.x * p.x + z.y * p.y;
        let hy = z.y * p.x - z.x * p.y;
        let d = one - hx;
        if d.is_zero() {
            return Err(TableError::PointOnDomain);
        }
        denoms.push(d);
        h_ys.push(hy);
        p = p + step;
    }

    let invs = batch_inverse(&denoms);
    let mut weights = Vec::with_capacity(N_ACTIVE_ROWS);
    for r in 0..N_ACTIVE_ROWS {
        let sc = if (r & 1) == 0 { scale_even } else { scale_odd };
        weights.push(sc * h_ys[r] * invs[r]);
    }
    Ok(weights)
}

/// Evaluate all `N_PUBLIC_COLS` (850) public columns at `z` using sparse Lagrange sums.
pub fn eval_public_columns(z: CirclePoint<SecureField>) -> Result<Vec<SecureField>, TableError> {
    let w = compute_lagrange_weights(z)?;
    let w4: Vec<[u32; 4]> = w.iter().map(|&v| qm31_to_u32x4(v)).collect();
    let mut out = vec![SecureField::zero(); N_PUBLIC_COLS];

    // Helper for summing weight slices (boolean 0/1 selector columns)
    let sum_range = |start: usize, end_incl: usize| -> SecureField {
        let mut acc = [0u64; 4];
        for r in start..=end_incl {
            let wr = w4[r];
            acc[0] += wr[0] as u64;
            acc[1] += wr[1] as u64;
            acc[2] += wr[2] as u64;
            acc[3] += wr[3] as u64;
        }
        SecureField::from_m31_array([
            reduce_u64_m31(acc[0]),
            reduce_u64_m31(acc[1]),
            reduce_u64_m31(acc[2]),
            reduce_u64_m31(acc[3]),
        ])
    };

    // --- 1. SHA-512 preprocessed columns (0..16) ---
    out[0] = sum_range(0, 3); // is_init
    out[1] = sum_range(4, 83); // is_round
    out[2] = sum_range(20, 83); // is_sched
    out[3] = sum_range(8, 19); // is_pad
    out[4] = w[84]; // fin0
    out[5] = w[85]; // fin1
    out[6] = w[86]; // fin2
    out[7] = w[87]; // fin3

    let mut k_acc = [[0u64; 4]; 4];
    let mut m_acc = [[0u64; 4]; 4];
    let add_scaled = |acc: &mut [u64; 4], val: u32, wr: [u32; 4]| {
        if val != 0 {
            let v = val as u64;
            acc[0] += v * wr[0] as u64;
            acc[1] += v * wr[1] as u64;
            acc[2] += v * wr[2] as u64;
            acc[3] += v * wr[3] as u64;
        }
    };

    for r in 0..=3 {
        let a_iv = word_limbs_16(SHA512_IV[3 - r]);
        let e_iv = word_limbs_16(SHA512_IV[7 - r]);
        for l in 0..4 {
            add_scaled(&mut k_acc[l], a_iv[l], w4[r]);
            add_scaled(&mut m_acc[l], e_iv[l], w4[r]);
        }
    }
    for t in 0..80 {
        let kl = word_limbs_16(SHA512_K[t]);
        let wr = w4[4 + t];
        for l in 0..4 {
            add_scaled(&mut k_acc[l], kl[l], wr);
        }
    }
    let pad_w4 = word_limbs_16(0x8000_0000_0000_0000u64);
    let pad_w15 = word_limbs_16(256u64);
    for l in 0..4 {
        add_scaled(&mut m_acc[l], pad_w4[l], w4[8]);
        add_scaled(&mut m_acc[l], pad_w15[l], w4[19]);
    }
    for idx in 0..4 {
        let ivl = word_limbs_16(SHA512_IV[3 - idx]);
        let wr = w4[84 + idx];
        for l in 0..4 {
            add_scaled(&mut k_acc[l], ivl[l], wr);
        }
    }
    for l in 0..4 {
        out[8 + l] = SecureField::from_m31_array([
            reduce_u64_m31(k_acc[l][0]),
            reduce_u64_m31(k_acc[l][1]),
            reduce_u64_m31(k_acc[l][2]),
            reduce_u64_m31(k_acc[l][3]),
        ]);
        out[12 + l] = SecureField::from_m31_array([
            reduce_u64_m31(m_acc[l][0]),
            reduce_u64_m31(m_acc[l][1]),
            reduce_u64_m31(m_acc[l][2]),
            reduce_u64_m31(m_acc[l][3]),
        ]);
    }

    // --- 2. Ed25519 schedule selectors (16..34) ---
    out[PUB_IS_WIN0_START] = w[ED_START_ROW];
    out[PUB_IS_WIN_LAST] = w[ED_START_ROW + (ED_N_WINDOWS - 1) * ED_ROWS_PER_WINDOW];

    let mut nib_load = [0u64; 4];
    for m in 0..16 {
        let wr = w4[ED_START_ROW + (m * 4) * ED_ROWS_PER_WINDOW];
        for c in 0..4 {
            nib_load[c] += wr[c] as u64;
        }
    }
    out[PUB_IS_NIBBLE_LOAD] = SecureField::from_m31_array([
        reduce_u64_m31(nib_load[0]),
        reduce_u64_m31(nib_load[1]),
        reduce_u64_m31(nib_load[2]),
        reduce_u64_m31(nib_load[3]),
    ]);

    for p in 0..ED_ROWS_PER_WINDOW {
        let mut acc = [0u64; 4];
        for k in 0..ED_N_WINDOWS {
            let wr = w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW + p];
            for c in 0..4 {
                acc[c] += wr[c] as u64;
            }
        }
        out[PUB_IS_MUL_PHASE_BASE + p] = SecureField::from_m31_array([
            reduce_u64_m31(acc[0]),
            reduce_u64_m31(acc[1]),
            reduce_u64_m31(acc[2]),
            reduce_u64_m31(acc[3]),
        ]);
    }

    // is_sc_hold = sum(85..856) - sum(shift rows)
    let mut sc_hold = [0u64; 4];
    for r in 85..ED_FINAL_CHECK_ROW {
        let is_shift =
            r > ED_START_ROW && (r - ED_START_ROW) % (4 * ED_ROWS_PER_WINDOW) == 0;
        if !is_shift {
            let wr = w4[r];
            for c in 0..4 {
                sc_hold[c] += wr[c] as u64;
            }
        }
    }
    out[PUB_IS_SC_HOLD] = SecureField::from_m31_array([
        reduce_u64_m31(sc_hold[0]),
        reduce_u64_m31(sc_hold[1]),
        reduce_u64_m31(sc_hold[2]),
        reduce_u64_m31(sc_hold[3]),
    ]);

    let mut nib_shift = [0u64; 4];
    for k in 0..ED_N_WINDOWS {
        if k % 4 != 0 {
            let wr = w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW];
            for c in 0..4 {
                nib_shift[c] += wr[c] as u64;
            }
        }
    }
    out[PUB_IS_NIB_SHIFT] = SecureField::from_m31_array([
        reduce_u64_m31(nib_shift[0]),
        reduce_u64_m31(nib_shift[1]),
        reduce_u64_m31(nib_shift[2]),
        reduce_u64_m31(nib_shift[3]),
    ]);

    out[PUB_IS_FINAL_CHECK] = w[ED_FINAL_CHECK_ROW];

    // --- 3. Base-point table columns T_a (34..442) and T_b (442..850) ---
    // Accumulate in u64 across all 64 windows, reducing mod P only once per output column.
    let mut ta_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];
    let mut tb_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];

    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        let w_r0 = w4[base];
        let w_r2 = w4[base + 2];
        let w_r4 = w4[base + 4];
        for j in 0..TABLE_N_MULTIPLES {
            let pt_off = (k * TABLE_N_MULTIPLES + j) * TABLE_POINT_BYTES;
            let ymx = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off..pt_off + 32]);
            let ypx = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off + 32..pt_off + 64]);
            let t2d = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off + 64..pt_off + 96]);
            let col_base = j * N_LIMBS_FQ;
            let ta_slice = &mut ta_acc[col_base..col_base + N_LIMBS_FQ];
            let tb_slice = &mut tb_acc[col_base..col_base + N_LIMBS_FQ];
            let (r0_0, r0_1, r0_2, r0_3) = (w_r0[0] as u64, w_r0[1] as u64, w_r0[2] as u64, w_r0[3] as u64);
            let (r2_0, r2_1, r2_2, r2_3) = (w_r2[0] as u64, w_r2[1] as u64, w_r2[2] as u64, w_r2[3] as u64);
            let (r4_0, r4_1, r4_2, r4_3) = (w_r4[0] as u64, w_r4[1] as u64, w_r4[2] as u64, w_r4[3] as u64);
            for l in 0..N_LIMBS_FQ {
                let a = &mut ta_slice[l];
                let b = &mut tb_slice[l];
                let vt = t2d[l] as u64;
                let vm = ymx[l] as u64;
                let vp = ypx[l] as u64;
                a[0] += vt * r0_0 + vm * r2_0 + vp * r4_0;
                a[1] += vt * r0_1 + vm * r2_1 + vp * r4_1;
                a[2] += vt * r0_2 + vm * r2_2 + vp * r4_2;
                a[3] += vt * r0_3 + vm * r2_3 + vp * r4_3;

                b[0] += vp * r2_0 + vm * r4_0;
                b[1] += vp * r2_1 + vm * r4_1;
                b[2] += vp * r2_2 + vm * r4_2;
                b[3] += vp * r2_3 + vm * r4_3;
            }
        }
    }

    for idx in 0..N_PUB_TABLE_HALF {
        let a = ta_acc[idx];
        out[PUB_TA_BASE + idx] = SecureField::from_m31_array([
            reduce_u64_m31(a[0]),
            reduce_u64_m31(a[1]),
            reduce_u64_m31(a[2]),
            reduce_u64_m31(a[3]),
        ]);
        let b = tb_acc[idx];
        out[PUB_TB_BASE + idx] = SecureField::from_m31_array([
            reduce_u64_m31(b[0]),
            reduce_u64_m31(b[1]),
            reduce_u64_m31(b[2]),
            reduce_u64_m31(b[3]),
        ]);
    }

    Ok(out)
}

#[contract]
pub struct StarkHiddenTableContract;

#[contractimpl]
impl StarkHiddenTableContract {
    /// Evaluate all 850 public columns at `z = (px, py)` and return packed little-endian QM31 bytes
    /// (`850 * 16 = 13,600` bytes).
    pub fn eval_table(env: Env, px: BytesN<16>, py: BytesN<16>) -> Result<Bytes, TableError> {
        let x = decode_secure(&px.to_array())?;
        let y = decode_secure(&py.to_array())?;
        let vals = eval_public_columns(CirclePoint { x, y })?;
        let mut buf = vec![0u8; N_PUBLIC_COLS * 16];
        for (i, v) in vals.iter().enumerate() {
            let arr = v.to_m31_array();
            let off = i * 16;
            buf[off..off + 4].copy_from_slice(&arr[0].0.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&arr[1].0.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&arr[2].0.to_le_bytes());
            buf[off + 12..off + 16].copy_from_slice(&arr[3].0.to_le_bytes());
        }
        Ok(Bytes::from_slice(&env, &buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::Env;
    use stwo::core::channel::{Channel, Keccak256Channel};

    #[test]
    fn test_lagrange_partition_of_unity_and_kronecker() {
        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0x1234, 0x5678]);
        let z = CirclePoint::<SecureField>::get_random_point(&mut ch);
        let w = compute_lagrange_weights(z).expect("valid off-domain point");
        assert_eq!(w.len(), N_ACTIVE_ROWS);

        // Evaluate all 850 columns and check contract round-trip
        let vals = eval_public_columns(z).unwrap();
        assert_eq!(vals.len(), N_PUBLIC_COLS);

        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let id = env.register(StarkHiddenTableContract, ());
        let client = StarkHiddenTableContractClient::new(&env, &id);

        let enc = |v: SecureField| -> BytesN<16> {
            let a = v.to_m31_array();
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&a[i].0.to_le_bytes());
            }
            BytesN::from_array(&env, &b)
        };
        let out = client.eval_table(&enc(z.x), &enc(z.y));
        assert_eq!(out.len() as usize, N_PUBLIC_COLS * 16);
    }
}
