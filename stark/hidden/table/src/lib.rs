//! Public constant-column evaluation contract for Dormouse scalar-hiding STARK.
//!
//! Evaluates all `N_PUBLIC_COLS` (852) public columns of the 1,024-row trace at a single
//! out-of-domain point `z = (px, py) in CirclePoint<SecureField>` via an exact sparse
//! Lagrange sum over `CanonicCoset::new(10)`.

#![no_std]
extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use soroban_sdk::{Bytes, BytesN, Env, contract, contracterror, contractimpl};
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use stark_hidden_air::table_data::{
    BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_N_POINTS, TABLE_TOTAL_BYTES,
};
use stwo::core::circle::{CirclePoint, CirclePointIndex};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::batch_inverse;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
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

/// Compute Lagrange basis weights `L_r(z)` for rows `r = 0..N_ACTIVE_ROWS` (859 rows)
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

/// All `64 * 8 * 3 = 1,536` table entries as 51 balanced 5-bit limbs, stored biased:
/// `(d + 16) in [0, 31]`. Computed at compile time from `ed25519_table.bin`.
/// Index `(k * 8 + j) * 3 + e`, with `e` = 0 (`y - x`), 1 (`y + x`), 2 (`2dxy`).
static BIASED_LIMBS: [[u8; N_LIMBS_FQ]; N_ENTRIES] = biased_limbs();

const N_ENTRIES: usize = TABLE_N_POINTS * 3;

#[allow(long_running_const_eval)]
const fn biased_limbs() -> [[u8; N_LIMBS_FQ]; N_ENTRIES] {
    let mut out = [[0u8; N_LIMBS_FQ]; N_ENTRIES];
    let mut e = 0;
    while e < N_ENTRIES {
        let d = unpack_fq_51x5_balanced_at(BASEPOINT_TABLE, e * 32);
        let mut l = 0;
        while l < N_LIMBS_FQ {
            out[e][l] = (d[l] + 16) as u8;
            l += 1;
        }
        e += 1;
    }
    out
}

/// `const` version of `stark_hidden_air::table_data::unpack_fq_51x5_balanced`
/// for the 32 bytes at `at` (equality over all entries is checked by a unit test).
const fn unpack_fq_51x5_balanced_at(
    table: &[u8; TABLE_TOTAL_BYTES],
    at: usize,
) -> [i8; N_LIMBS_FQ] {
    let mut d = [0i8; N_LIMBS_FQ];
    let mut carry = 0i32;
    let mut l = 0;
    while l < N_LIMBS_FQ {
        let (byte, off) = (l * 5 / 8, l * 5 % 8);
        let hi = if byte + 1 < 32 { table[at + byte + 1] as u32 } else { 0 };
        let u = ((table[at + byte] as u32 | (hi << 8)) >> off) & 31;
        let val = u as i32 + carry;
        carry = (val >= 16) as i32;
        d[l] = (val - 32 * carry) as i8;
        l += 1;
    }
    // A final carry means the value wrapped below zero by 2^255, so add 19 (2^255 = 19 mod q).
    let mut c = 19 * carry;
    let mut i = 0;
    while c != 0 {
        let val = d[i] as i32 + c;
        c = (val >= 16) as i32;
        d[i] = (val - 32 * c) as i8;
        i += 1;
    }
    d
}

/// Evaluate all `N_PUBLIC_COLS` (852) public columns at `z` using sparse Lagrange sums.
pub fn eval_public_columns(z: CirclePoint<SecureField>) -> Result<Vec<SecureField>, TableError> {
    let w = compute_lagrange_weights(z)?;
    let w4: Vec<[u32; 4]> = w.iter().map(|&v| qm31_to_u32x4(v)).collect();
    let mut out = vec![SecureField::zero(); N_PUBLIC_COLS];

    let finish = |acc: [u64; 4]| -> SecureField {
        SecureField::from_m31_array([
            reduce_u64_m31(acc[0]),
            reduce_u64_m31(acc[1]),
            reduce_u64_m31(acc[2]),
            reduce_u64_m31(acc[3]),
        ])
    };

    let sum_range = |start: usize, end_incl: usize| -> SecureField {
        let mut acc = [0u64; 4];
        for r in start..=end_incl {
            let wr = w4[r];
            acc[0] += wr[0] as u64;
            acc[1] += wr[1] as u64;
            acc[2] += wr[2] as u64;
            acc[3] += wr[3] as u64;
        }
        finish(acc)
    };

    // --- 1. SHA-512 preprocessed columns (0..16) ---
    out[0] = sum_range(0, 3);
    out[1] = sum_range(4, 83);
    out[2] = sum_range(20, 83);
    out[3] = sum_range(8, 19);
    out[4] = w[84];
    out[5] = w[85];
    out[6] = w[86];
    out[7] = w[87];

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
        out[8 + l] = finish(k_acc[l]);
        out[12 + l] = finish(m_acc[l]);
    }

    // --- 2. Ed25519 schedule selectors (16..36) ---
    out[PUB_IS_WIN0_START] = w[ED_START_ROW];
    out[PUB_IS_WIN_LAST] = w[ED_START_ROW + (ED_N_WINDOWS - 1) * ED_ROWS_PER_WINDOW];

    let mut sc_shift_acc = [0u64; 4];
    for m in 1..16 {
        let wr = w4[SHA512_END_ROW + m * 4 * ED_ROWS_PER_WINDOW];
        for c in 0..4 {
            sc_shift_acc[c] += wr[c] as u64;
        }
    }
    out[PUB_IS_SC_SHIFT] = finish(sc_shift_acc);

    for p in 0..ED_ROWS_PER_WINDOW {
        let mut acc = [0u64; 4];
        for k in 0..ED_N_WINDOWS {
            let wr = w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW + p];
            for c in 0..4 {
                acc[c] += wr[c] as u64;
            }
        }
        out[PUB_IS_MUL_PHASE_BASE + p] = finish(acc);
    }

    // is_sc_hold = sum(88..=855) - is_sc_shift
    let ed_all = sum_range(ED_START_ROW, ED_END_ROW);
    out[PUB_IS_SC_HOLD] = ed_all - out[PUB_IS_SC_SHIFT];

    let mut nib_shift = [0u64; 4];
    for k in 0..ED_N_WINDOWS {
        if k % 4 != 0 {
            let wr = w4[ED_START_ROW + k * ED_ROWS_PER_WINDOW];
            for c in 0..4 {
                nib_shift[c] += wr[c] as u64;
            }
        }
    }
    out[PUB_IS_NIB_SHIFT] = finish(nib_shift);

    out[PUB_IS_FINAL_X_LO] = w[ROW_FINAL_X_LO];
    out[PUB_IS_FINAL_X_HI] = w[ROW_FINAL_X_HI];
    out[PUB_IS_FINAL_Y] = w[ROW_FINAL_Y];

    // --- 3. Base-point table columns T_a (36..444) and T_b (444..852) in balanced signed 5-bit limbs ---
    // Shift balanced limb `d in [-16, +15]` by `+16` into `[0, 31]` for fast unsigned u64
    // accumulation, then subtract `16 * (phase0 + phase2 + phase4)` (for T_a) and
    // `16 * (phase2 + phase4)` (for T_b) once per column at the end.
    let mut ta_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];
    let mut tb_acc = vec![[0u64; 4]; N_PUB_TABLE_HALF];

    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        let w_r0 = w4[base];
        let w_r2 = w4[base + 2];
        let w_r4 = w4[base + 4];
        let (r0_0, r0_1, r0_2, r0_3) = (w_r0[0] as u64, w_r0[1] as u64, w_r0[2] as u64, w_r0[3] as u64);
        let (r2_0, r2_1, r2_2, r2_3) = (w_r2[0] as u64, w_r2[1] as u64, w_r2[2] as u64, w_r2[3] as u64);
        let (r4_0, r4_1, r4_2, r4_3) = (w_r4[0] as u64, w_r4[1] as u64, w_r4[2] as u64, w_r4[3] as u64);
        for j in 0..TABLE_N_MULTIPLES {
            let entry = (k * TABLE_N_MULTIPLES + j) * 3;
            let ymx = &BIASED_LIMBS[entry];
            let ypx = &BIASED_LIMBS[entry + 1];
            let t2d = &BIASED_LIMBS[entry + 2];
            let col_base = j * N_LIMBS_FQ;
            let ta_slice = &mut ta_acc[col_base..col_base + N_LIMBS_FQ];
            let tb_slice = &mut tb_acc[col_base..col_base + N_LIMBS_FQ];
            for l in 0..N_LIMBS_FQ {
                let a = &mut ta_slice[l];
                let b = &mut tb_slice[l];
                let vt = t2d[l] as u64;
                let vm = ymx[l] as u64;
                let vp = ypx[l] as u64;
                // Max value per acc: 64 * 3 * 31 * (2^31 - 1) < 2^44 << u64::MAX (cannot overflow)
                a[0] = a[0]
                    .wrapping_add(vt.wrapping_mul(r0_0))
                    .wrapping_add(vm.wrapping_mul(r2_0))
                    .wrapping_add(vp.wrapping_mul(r4_0));
                a[1] = a[1]
                    .wrapping_add(vt.wrapping_mul(r0_1))
                    .wrapping_add(vm.wrapping_mul(r2_1))
                    .wrapping_add(vp.wrapping_mul(r4_1));
                a[2] = a[2]
                    .wrapping_add(vt.wrapping_mul(r0_2))
                    .wrapping_add(vm.wrapping_mul(r2_2))
                    .wrapping_add(vp.wrapping_mul(r4_2));
                a[3] = a[3]
                    .wrapping_add(vt.wrapping_mul(r0_3))
                    .wrapping_add(vm.wrapping_mul(r2_3))
                    .wrapping_add(vp.wrapping_mul(r4_3));

                b[0] = b[0]
                    .wrapping_add(vp.wrapping_mul(r2_0))
                    .wrapping_add(vm.wrapping_mul(r4_0));
                b[1] = b[1]
                    .wrapping_add(vp.wrapping_mul(r2_1))
                    .wrapping_add(vm.wrapping_mul(r4_1));
                b[2] = b[2]
                    .wrapping_add(vp.wrapping_mul(r2_2))
                    .wrapping_add(vm.wrapping_mul(r4_2));
                b[3] = b[3]
                    .wrapping_add(vp.wrapping_mul(r2_3))
                    .wrapping_add(vm.wrapping_mul(r4_3));
            }
        }
    }

    let sixteen = BaseField::from_u32_unchecked(16);
    let tb_bias = (out[PUB_IS_MUL_PHASE_BASE + 2] + out[PUB_IS_MUL_PHASE_BASE + 4]) * sixteen;
    let ta_bias = tb_bias + out[PUB_IS_MUL_PHASE_BASE] * sixteen;

    for idx in 0..N_PUB_TABLE_HALF {
        out[PUB_TA_BASE + idx] = finish(ta_acc[idx]) - ta_bias;
        out[PUB_TB_BASE + idx] = finish(tb_acc[idx]) - tb_bias;
    }

    Ok(out)
}

#[contract]
pub struct StarkHiddenTableContract;

#[contractimpl]
impl StarkHiddenTableContract {
    /// Evaluate all 852 public columns at `z = (px, py)` and return packed little-endian QM31 bytes
    /// (`852 * 16 = 13,632` bytes).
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
    fn test_biased_limbs_match_air_balanced_all_1536_entries() {
        use stark_hidden_air::table_data::unpack_fq_51x5_balanced;
        assert_eq!(BIASED_LIMBS.len(), BASEPOINT_TABLE.len() / 32);
        for (idx, limbs) in BIASED_LIMBS.iter().enumerate() {
            let ref_bal = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[idx * 32..(idx + 1) * 32]);
            for l in 0..N_LIMBS_FQ {
                assert_eq!(limbs[l], (ref_bal[l] + 16) as u8, "mismatch at entry {idx} limb {l}");
            }
        }
    }

    #[test]
    fn test_lagrange_partition_of_unity_and_kronecker() {
        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0x1234, 0x5678]);
        let z = CirclePoint::<SecureField>::get_random_point(&mut ch);
        let w = compute_lagrange_weights(z).expect("valid off-domain point");
        assert_eq!(w.len(), N_ACTIVE_ROWS);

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
