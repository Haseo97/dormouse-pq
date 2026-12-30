#![no_std]
extern crate alloc;

pub mod params;
pub mod sha512_consts;
pub mod table_data;

use alloc::vec;
use alloc::vec::Vec;

use params::*;
use sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use table_data::{BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5};

/// Generates all `N_PUBLIC_COLS` (850) public columns in natural row order `0..1024`.
/// Used by the prover/tests to verify exact parity with `stark-hidden-table`'s sparse Lagrange sum.
pub fn generate_public_columns_natural() -> Vec<Vec<u32>> {
    let mut cols = vec![vec![0u32; N_ROWS]; N_PUBLIC_COLS];

    // 1. SHA-512 preprocessed columns (0..16), rows 0..=87
    for r in 0..=3 {
        cols[0][r] = 1; // is_init
    }
    for r in 4..=83 {
        cols[1][r] = 1; // is_round
    }
    for r in 20..=83 {
        cols[2][r] = 1; // is_sched
    }
    for r in 8..=19 {
        cols[3][r] = 1; // is_pad
    }
    cols[4][84] = 1; // fin0
    cols[5][85] = 1; // fin1
    cols[6][86] = 1; // fin2
    cols[7][87] = 1; // fin3

    for r in 0..=3 {
        let a_iv = word_limbs_16(SHA512_IV[3 - r]);
        let e_iv = word_limbs_16(SHA512_IV[7 - r]);
        for l in 0..4 {
            cols[8 + l][r] = a_iv[l];
            cols[12 + l][r] = e_iv[l];
        }
    }
    for t in 0..80 {
        let r = 4 + t;
        let kl = word_limbs_16(SHA512_K[t]);
        for l in 0..4 {
            cols[8 + l][r] = kl[l];
        }
    }
    let pad_w4 = word_limbs_16(0x8000_0000_0000_0000u64);
    let pad_w15 = word_limbs_16(256u64);
    for l in 0..4 {
        cols[12 + l][8] = pad_w4[l];
        cols[12 + l][19] = pad_w15[l];
    }
    for idx in 0..4 {
        let r = 84 + idx;
        let ivl = word_limbs_16(SHA512_IV[3 - idx]);
        for l in 0..4 {
            cols[8 + l][r] = ivl[l];
        }
    }

    // 2. Ed25519 schedule selectors (16..34)
    cols[PUB_IS_WIN0_START][ED_START_ROW] = 1;
    cols[PUB_IS_WIN_LAST][ED_START_ROW + (ED_N_WINDOWS - 1) * ED_ROWS_PER_WINDOW] = 1;
    for m in 0..16 {
        let r = ED_START_ROW + (m * 4) * ED_ROWS_PER_WINDOW;
        cols[PUB_IS_NIBBLE_LOAD][r] = 1;
    }
    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        for p in 0..ED_ROWS_PER_WINDOW {
            cols[PUB_IS_MUL_PHASE_BASE + p][base + p] = 1;
        }
    }
    // is_sc_hold: rows 85..=855 except nibble load rows after window 0 (where sc shifts left by 1)
    for r in 85..ED_FINAL_CHECK_ROW {
        let is_shift = r > ED_START_ROW
            && (r - ED_START_ROW) % (4 * ED_ROWS_PER_WINDOW) == 0;
        if !is_shift {
            cols[PUB_IS_SC_HOLD][r] = 1;
        }
    }
    // is_nib_shift: window start rows where k % 4 != 0
    for k in 0..ED_N_WINDOWS {
        if k % 4 != 0 {
            let r = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
            cols[PUB_IS_NIB_SHIFT][r] = 1;
        }
    }
    cols[PUB_IS_FINAL_CHECK][ED_FINAL_CHECK_ROW] = 1;

    // 3. Base-point table columns T_a (34..442) and T_b (442..850)
    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        let r0 = base;
        let r2 = base + 2;
        let r4 = base + 4;
        for j in 0..TABLE_N_MULTIPLES {
            let pt_off = (k * TABLE_N_MULTIPLES + j) * TABLE_POINT_BYTES;
            let ymx = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off..pt_off + 32]);
            let ypx = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off + 32..pt_off + 64]);
            let t2d = unpack_fq_51x5(&BASEPOINT_TABLE[pt_off + 64..pt_off + 96]);
            for l in 0..N_LIMBS_FQ {
                let col_a = PUB_TA_BASE + j * N_LIMBS_FQ + l;
                let col_b = PUB_TB_BASE + j * N_LIMBS_FQ + l;
                cols[col_a][r0] = t2d[l] as u32;
                cols[col_a][r2] = ymx[l] as u32;
                cols[col_b][r2] = ypx[l] as u32;
                cols[col_a][r4] = ypx[l] as u32;
                cols[col_b][r4] = ymx[l] as u32;
            }
        }
    }

    cols
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_basepoint_table_sha256_and_matches_curve25519_dalek() {
        let digest: [u8; 32] = Sha256::digest(BASEPOINT_TABLE).into();
        assert_eq!(digest, table_data::BASEPOINT_TABLE_SHA256);

        // RFC 8032 d = -121665 / 121666 mod (2^255 - 19)
        // Verify every single (k, j) entry against curve25519-dalek scalar multiplication
        // by reconstructing x = (ypx - ymx)/2, y = (ypx + ymx)/2 and comparing compressed Edwards point!
        let mut base = ED25519_BASEPOINT_POINT;
        for k in 0..ED_N_WINDOWS {
            for j in 1..=TABLE_N_MULTIPLES {
                let expected_pt = base * Scalar::from(j as u64);
                let compressed = expected_pt.compress().to_bytes();

                let pt_off = (k * TABLE_N_MULTIPLES + (j - 1)) * TABLE_POINT_BYTES;
                let ymx = &BASEPOINT_TABLE[pt_off..pt_off + 32];
                let ypx = &BASEPOINT_TABLE[pt_off + 32..pt_off + 64];
                let t2d = &BASEPOINT_TABLE[pt_off + 64..pt_off + 96];

                // Check 51x5 unpack round-trip matches exact bytes
                for (label, bytes) in [("ymx", ymx), ("ypx", ypx), ("t2d", t2d)] {
                    assert_eq!(bytes[31] & 0x80, 0, "{label} top bit must be 0 (< q)");
                    let limbs = unpack_fq_51x5(bytes);
                    let mut rebuilt = [0u8; 32];
                    for (l, &limb) in limbs.iter().enumerate() {
                        assert!(limb < 32);
                        let bit_pos = l * 5;
                        let byte_idx = bit_pos >> 3;
                        let bit_off = bit_pos & 7;
                        rebuilt[byte_idx] |= limb << bit_off;
                        if bit_off > 3 && byte_idx + 1 < 32 {
                            rebuilt[byte_idx + 1] |= limb >> (8 - bit_off);
                        }
                    }
                    assert_eq!(&rebuilt[..], bytes, "51x5 roundtrip failed for k={k} j={j} {label}");
                }

                // Reconstruct y = (ypx + ymx) / 2 mod q and x = (ypx - ymx) / 2 mod q using u128/BigInt-style mod q
                let (x_le, y_le) = recover_xy_from_ymx_ypx(ymx, ypx);
                let mut enc = y_le;
                enc[31] |= (x_le[0] & 1) << 7;
                assert_eq!(enc, compressed, "table mismatch vs curve25519-dalek at k={k}, j={j}");

                // Also verify t2d == 2 * d * x * y mod q
                let expected_t2d = compute_t2d(&x_le, &y_le);
                assert_eq!(t2d, &expected_t2d[..], "t2d mismatch at k={k}, j={j}");
            }
            // base = 16 * base
            base = base * Scalar::from(16u64);
        }
    }

    // Pure minimal mod q = 2^255 - 19 helpers for the test check (independent of gen script)
    fn from_le(b: &[u8]) -> [u64; 5] {
        let load = |off: usize| -> u64 {
            u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
        };
        let mask51 = (1u64 << 51) - 1;
        let w0 = load(0);
        let w1 = load(8);
        let w2 = load(16);
        let w3 = load(24);
        [
            w0 & mask51,
            ((w0 >> 51) | (w1 << 13)) & mask51,
            ((w1 >> 38) | (w2 << 26)) & mask51,
            ((w2 >> 25) | (w3 << 39)) & mask51,
            (w3 >> 12) & mask51,
        ]
    }

    fn to_le(a: [u64; 5]) -> [u8; 32] {
        let mut t = reduce_51(a);
        // Canonicalize < 2^255 - 19
        let mask51 = (1u64 << 51) - 1;
        let mut c = (t[0] + 19) >> 51;
        c = (t[1] + c) >> 51;
        c = (t[2] + c) >> 51;
        c = (t[3] + c) >> 51;
        c = (t[4] + c) >> 51;
        t[0] += 19 * c;
        let c0 = t[0] >> 51;
        t[0] &= mask51;
        t[1] += c0;
        let c1 = t[1] >> 51;
        t[1] &= mask51;
        t[2] += c1;
        let c2 = t[2] >> 51;
        t[2] &= mask51;
        t[3] += c2;
        let c3 = t[3] >> 51;
        t[3] &= mask51;
        t[4] = (t[4] + c3) & mask51;

        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn reduce_51(mut a: [u64; 5]) -> [u64; 5] {
        let mask51 = (1u64 << 51) - 1;
        for _ in 0..2 {
            let c0 = a[0] >> 51; a[0] &= mask51; a[1] += c0;
            let c1 = a[1] >> 51; a[1] &= mask51; a[2] += c1;
            let c2 = a[2] >> 51; a[2] &= mask51; a[3] += c2;
            let c3 = a[3] >> 51; a[3] &= mask51; a[4] += c3;
            let c4 = a[4] >> 51; a[4] &= mask51; a[0] += c4 * 19;
        }
        a
    }

    fn fq_add(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        reduce_51([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
    }

    fn fq_sub(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        // Add 2*q = 2*(2^255 - 19)
        let q2 = [
            ((1u64 << 51) - 19) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
        ];
        reduce_51([
            a[0] + q2[0] - b[0],
            a[1] + q2[1] - b[1],
            a[2] + q2[2] - b[2],
            a[3] + q2[3] - b[3],
            a[4] + q2[4] - b[4],
        ])
    }

    fn fq_mul(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let prod = (a[i] as u128) * (b[j] as u128);
                if i + j < 5 {
                    t[i + j] += prod;
                } else {
                    t[i + j - 5] += prod * 19;
                }
            }
        }
        let mask51 = (1u128 << 51) - 1;
        for _ in 0..2 {
            let c0 = t[0] >> 51; t[0] &= mask51; t[1] += c0;
            let c1 = t[1] >> 51; t[1] &= mask51; t[2] += c1;
            let c2 = t[2] >> 51; t[2] &= mask51; t[3] += c2;
            let c3 = t[3] >> 51; t[3] &= mask51; t[4] += c3;
            let c4 = t[4] >> 51; t[4] &= mask51; t[0] += c4 * 19;
        }
        [t[0] as u64, t[1] as u64, t[2] as u64, t[3] as u64, t[4] as u64]
    }

    fn fq_pow(mut base: [u64; 5], exp: &[u8; 32]) -> [u64; 5] {
        let mut acc = [1u64, 0, 0, 0, 0];
        for &byte in exp.iter() {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    acc = fq_mul(acc, base);
                }
                base = fq_mul(base, base);
            }
        }
        acc
    }

    fn fq_inv(a: [u64; 5]) -> [u64; 5] {
        // q - 2 = 2^255 - 21
        let mut exp = [0xFFu8; 32];
        exp[0] = 0xEB; // 256 - 21 = 235 = 0xEB
        exp[31] = 0x7F;
        fq_pow(a, &exp)
    }

    fn recover_xy_from_ymx_ypx(ymx: &[u8], ypx: &[u8]) -> ([u8; 32], [u8; 32]) {
        let a = from_le(ymx);
        let b = from_le(ypx);
        let inv2 = fq_inv([2, 0, 0, 0, 0]);
        let y = fq_mul(fq_add(b, a), inv2);
        let x = fq_mul(fq_sub(b, a), inv2);
        (to_le(x), to_le(y))
    }

    fn compute_t2d(x: &[u8], y: &[u8]) -> [u8; 32] {
        let fx = from_le(x);
        let fy = from_le(y);
        let num = fq_sub([0, 0, 0, 0, 0], [121665, 0, 0, 0, 0]);
        let den = fq_inv([121666, 0, 0, 0, 0]);
        let d = fq_mul(num, den);
        let two_d = fq_add(d, d);
        to_le(fq_mul(two_d, fq_mul(fx, fy)))
    }
}
