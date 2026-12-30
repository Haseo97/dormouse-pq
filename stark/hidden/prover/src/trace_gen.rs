//! Trace generator for the Dormouse scalar-hiding Circle STARK (v0002):
//! SHA-512 one-block + Ed25519 clamping + 64-window complete affine twisted Edwards scalar mul
//! + canonical reduction + OS-CSPRNG blinding across all 592 committed columns (1,024 rows).

#![allow(dead_code)]

use stark_hidden_air::bounds::{CARRY_BIAS, CARRY_MAX, CARRY_MIN};
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::{SHA512_IV, SHA512_K, word_limbs_16};
use stark_hidden_air::table_data::{
    BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5, unpack_fq_51x5_balanced,
};
use stwo::core::fields::m31::{BaseField, P};

#[inline]
pub fn i64_to_m31(v: i64) -> u32 {
    let p = P as i64;
    let r = v.rem_euclid(p);
    r as u32
}

#[inline]
fn m31_to_i64_centered(v: u32) -> i64 {
    if v <= P / 2 {
        v as i64
    } else {
        (v as i64) - (P as i64)
    }
}

/// Sample a fresh uniform M31 element in `[0, P)` from OS CSPRNG (zero modulo bias).
pub fn os_random_m31() -> u32 {
    let mut buf = [0u8; 4];
    loop {
        getrandom::fill(&mut buf).expect("OS CSPRNG getrandom failed");
        let v = u32::from_le_bytes(buf) & 0x7FFF_FFFF;
        if v < P {
            return v;
        }
    }
}

// =========================================================================
// Minimal exact F_q (q = 2^255 - 19) arithmetic for witness generation
// =========================================================================
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fq([u64; 5]); // 5 x 51-bit limbs

impl Fq {
    pub const ZERO: Self = Self([0; 5]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);

    pub fn from_le_bytes(b: &[u8]) -> Self {
        let load = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
        let mask51 = (1u64 << 51) - 1;
        let w0 = load(0);
        let w1 = load(8);
        let w2 = load(16);
        let w3 = load(24);
        Self([
            w0 & mask51,
            ((w0 >> 51) | (w1 << 13)) & mask51,
            ((w1 >> 38) | (w2 << 26)) & mask51,
            ((w2 >> 25) | (w3 << 39)) & mask51,
            (w3 >> 12) & mask51,
        ])
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut t = self.reduce().0;
        let mask51 = (1u64 << 51) - 1;
        let mut c = (t[0] + 19) >> 51;
        c = (t[1] + c) >> 51;
        c = (t[2] + c) >> 51;
        c = (t[3] + c) >> 51;
        c = (t[4] + c) >> 51;
        t[0] += 19 * c;
        let c0 = t[0] >> 51; t[0] &= mask51; t[1] += c0;
        let c1 = t[1] >> 51; t[1] &= mask51; t[2] += c1;
        let c2 = t[2] >> 51; t[2] &= mask51; t[3] += c2;
        let c3 = t[3] >> 51; t[3] &= mask51; t[4] = (t[4] + c3) & mask51;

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

    pub fn to_balanced(self) -> [i8; 51] {
        unpack_fq_51x5_balanced(&self.to_le_bytes())
    }

    pub fn from_balanced(bal: &[i8; 51]) -> Self {
        let mut pos = [0u64; 5];
        let mut neg = [0u64; 5];
        let mask51 = (1u64 << 51) - 1;
        for (l, &d) in bal.iter().enumerate() {
            let bit = l * 5;
            let w_idx = bit / 51;
            let w_off = bit % 51;
            let abs_v = d.unsigned_abs() as u64;
            let target = if d >= 0 { &mut pos } else { &mut neg };
            target[w_idx] += (abs_v << w_off) & mask51;
            if w_off + 5 > 51 {
                target[w_idx + 1] += abs_v >> (51 - w_off);
            }
        }
        Self(pos).reduce().sub(Self(neg).reduce())
    }

    fn reduce(mut self) -> Self {
        let mask51 = (1u64 << 51) - 1;
        for _ in 0..2 {
            let c0 = self.0[0] >> 51; self.0[0] &= mask51; self.0[1] += c0;
            let c1 = self.0[1] >> 51; self.0[1] &= mask51; self.0[2] += c1;
            let c2 = self.0[2] >> 51; self.0[2] &= mask51; self.0[3] += c2;
            let c3 = self.0[3] >> 51; self.0[3] &= mask51; self.0[4] += c3;
            let c4 = self.0[4] >> 51; self.0[4] &= mask51; self.0[0] += c4 * 19;
        }
        self
    }

    pub fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    pub fn sub(self, rhs: Self) -> Self {
        let q2 = [
            ((1u64 << 51) - 19) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
            ((1u64 << 51) - 1) * 2,
        ];
        Self([
            self.0[0] + q2[0] - rhs.0[0],
            self.0[1] + q2[1] - rhs.0[1],
            self.0[2] + q2[2] - rhs.0[2],
            self.0[3] + q2[3] - rhs.0[3],
            self.0[4] + q2[4] - rhs.0[4],
        ])
        .reduce()
    }

    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    pub fn mul(self, rhs: Self) -> Self {
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128);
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
        Self([t[0] as u64, t[1] as u64, t[2] as u64, t[3] as u64, t[4] as u64])
    }

    pub fn inv(self) -> Self {
        // q - 2 = 2^255 - 21
        let mut exp = [0xFFu8; 32];
        exp[0] = 0xEB;
        exp[31] = 0x7F;
        let mut acc = Self::ONE;
        let mut base = self;
        for &byte in &exp {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    acc = acc.mul(base);
                }
                base = base.mul(base);
            }
        }
        acc
    }
}

/// Compute `19^{-1} mod 32768`.
const INV19_MOD_32768: i64 = {
    let mut x = 1i64;
    while (19 * x) % 32768 != 1 {
        x += 1;
    }
    x
};

/// Solve the exact cyclic triplet carries `c[0..17]` for `P * Q == R (mod 2^255 - 19)`.
pub fn compute_mul_carries(p: &[i64; 51], q: &[i64; 51], r: &[i64; 51]) -> [i64; 17] {
    let mut s = [0i64; 51];
    for k in 0..51 {
        let mut lo = 0i64;
        for i in 0..=k {
            lo += p[i] * q[k - i];
        }
        let mut hi = 0i64;
        for i in (k + 1)..51 {
            hi += p[i] * q[k + 51 - i];
        }
        s[k] = lo + 19 * hi;
    }
    let mut d = [0i64; 17];
    for m in 0..17 {
        let t_m = s[3 * m] + 32 * s[3 * m + 1] + 1024 * s[3 * m + 2];
        let r_m = r[3 * m] + 32 * r[3 * m + 1] + 1024 * r[3 * m + 2];
        d[m] = t_m - r_m;
    }
    // c[16] satisfies d[0] + 19 * c[16] == 0 (mod 32768), with |c[16]| << 16384.
    let neg_d0 = (-d[0]).rem_euclid(32768);
    let c16_u = (neg_d0 * INV19_MOD_32768) % 32768;
    let c16 = if c16_u >= 16384 { c16_u - 32768 } else { c16_u };

    let mut c = [0i64; 17];
    for m in 0..17 {
        let cin = if m == 0 { 19 * c16 } else { c[m - 1] };
        let val = d[m] + cin;
        assert_eq!(val % 32768, 0, "mul carry not divisible by 32768 at triplet {m}");
        c[m] = val / 32768;
        assert!(
            (CARRY_MIN as i64..=CARRY_MAX as i64).contains(&c[m]),
            "carry {} out of signed 15-bit range at triplet {m}",
            c[m]
        );
    }
    assert_eq!(c[16], c16, "cyclic wrap carry c[16] mismatch: got {} vs {}", c[16], c16);
    c
}

// =========================================================================
// SHA-512 helpers (matching stark/prover/src/trace_gen.rs)
// =========================================================================
#[inline]
fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}
#[inline]
fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}
#[inline]
fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
#[inline]
fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}
#[inline]
fn ch64(e: u64, f: u64, g: u64) -> u64 {
    (e & f) ^ ((!e) & g)
}
#[inline]
fn maj64(a: u64, b: u64, c: u64) -> u64 {
    (a & b) ^ (a & c) ^ (b & c)
}

fn set_word_bits_and_limbs(
    cols: &mut [Vec<u32>],
    bit_base: usize,
    limb_base: usize,
    row: usize,
    w: u64,
) {
    for i in 0..64 {
        cols[bit_base + i][row] = ((w >> i) & 1) as u32;
    }
    let limbs = word_limbs_16(w);
    for l in 0..4 {
        cols[limb_base + l][row] = limbs[l];
    }
}

fn set_carry_bits_sha(
    cols: &mut [Vec<u32>],
    col_base: usize,
    bits_per_limb: usize,
    row: usize,
    carries: [u32; 4],
) {
    for l in 0..4 {
        let c = carries[l];
        for b in 0..bits_per_limb {
            cols[col_base + l * bits_per_limb + b][row] = (c >> b) & 1;
        }
    }
}

#[inline]
fn m31_xor3(x: BaseField, y: BaseField, z: BaseField) -> BaseField {
    let two = BaseField::from_u32_unchecked(2);
    let four = BaseField::from_u32_unchecked(4);
    let xy = x * y;
    let yz = y * z;
    let xz = x * z;
    let xyz = xy * z;
    (x + y + z) - (xy + yz + xz) * two + xyz * four
}

#[inline]
fn m31_xor2(x: BaseField, y: BaseField) -> BaseField {
    let two = BaseField::from_u32_unchecked(2);
    (x + y) - (x * y) * two
}

#[inline]
fn m31_maj(a: BaseField, b: BaseField, c: BaseField) -> BaseField {
    let two = BaseField::from_u32_unchecked(2);
    let ab = a * b;
    ab + a * c + b * c - (ab * c) * two
}

/// Recompute the 12 SHA-512 degree-reduction aux columns (`236..248`) over all 1,024 rows
/// using exact M31 polynomial formulas + `(1 - gate) * rho`.
pub fn fill_sha_aux_columns(cols: &mut [Vec<u32>]) {
    let mut s0a_maj_vals = [[0u32; N_ROWS]; 4];
    let mut s1e_vals = [[0u32; N_ROWS]; 4];
    let mut ss_w_vals = [[0u32; N_ROWS]; 4];
    for r in 0..N_ROWS {
        let r1 = (r + N_ROWS - 1) % N_ROWS;
        let r2 = (r + N_ROWS - 2) % N_ROWS;
        let r3 = (r + N_ROWS - 3) % N_ROWS;
        let r15 = (r + N_ROWS - 15) % N_ROWS;
        let f = |c: usize, row: usize| BaseField::from_u32_unchecked(cols[c][row]);

        for l in 0..4 {
            let mut acc_s0a_maj = BaseField::from_u32_unchecked(0);
            let mut acc_s1e = BaseField::from_u32_unchecked(0);
            let mut acc_ss_w = BaseField::from_u32_unchecked(0);
            for j in 0..16 {
                let i = l * 16 + j;
                let coeff = BaseField::from_u32_unchecked(1u32 << j);

                let s0a = m31_xor3(
                    f(COL_A_BITS + (i + 28) % 64, r1),
                    f(COL_A_BITS + (i + 34) % 64, r1),
                    f(COL_A_BITS + (i + 39) % 64, r1),
                );
                let maj = m31_maj(
                    f(COL_A_BITS + i, r1),
                    f(COL_A_BITS + i, r2),
                    f(COL_A_BITS + i, r3),
                );
                acc_s0a_maj += (s0a + maj) * coeff;

                let s1e = m31_xor3(
                    f(COL_E_BITS + (i + 14) % 64, r1),
                    f(COL_E_BITS + (i + 18) % 64, r1),
                    f(COL_E_BITS + (i + 41) % 64, r1),
                );
                acc_s1e += s1e * coeff;

                let ss0 = if i + 7 < 64 {
                    m31_xor3(
                        f(COL_W_BITS + (i + 1) % 64, r15),
                        f(COL_W_BITS + (i + 8) % 64, r15),
                        f(COL_W_BITS + i + 7, r15),
                    )
                } else {
                    m31_xor2(
                        f(COL_W_BITS + (i + 1) % 64, r15),
                        f(COL_W_BITS + (i + 8) % 64, r15),
                    )
                };
                let ss1 = if i + 6 < 64 {
                    m31_xor3(
                        f(COL_W_BITS + (i + 19) % 64, r2),
                        f(COL_W_BITS + (i + 61) % 64, r2),
                        f(COL_W_BITS + i + 6, r2),
                    )
                } else {
                    m31_xor2(
                        f(COL_W_BITS + (i + 19) % 64, r2),
                        f(COL_W_BITS + (i + 61) % 64, r2),
                    )
                };
                acc_ss_w += (ss0 + ss1) * coeff;
            }
            let not_round = !(4..=83).contains(&r);
            let not_sched = !(20..=83).contains(&r);
            if not_round {
                acc_s0a_maj += f(COL_RHO_S0A + l, r);
                acc_s1e += f(COL_RHO_S1E + l, r);
            }
            if not_sched {
                acc_ss_w += f(COL_RHO_SSW + l, r);
            }
            s0a_maj_vals[l][r] = acc_s0a_maj.0;
            s1e_vals[l][r] = acc_s1e.0;
            ss_w_vals[l][r] = acc_ss_w.0;
        }
    }
    for l in 0..4 {
        cols[COL_S0A_MAJ + l].copy_from_slice(&s0a_maj_vals[l]);
        cols[COL_S1E + l].copy_from_slice(&s1e_vals[l]);
        cols[COL_SS_W + l].copy_from_slice(&ss_w_vals[l]);
    }
}

fn write_reg(cols: &mut [Vec<u32>], reg_base: usize, row: usize, vals: &[i64; 51]) {
    for l in 0..51 {
        cols[reg_base + l][row] = i64_to_m31(vals[l]);
    }
}

fn write_balanced_out_bits(cols: &mut [Vec<u32>], row: usize, vals: &[i8], count: usize) {
    for l in 0..count {
        let u = (vals[l] + 16) as u32;
        debug_assert!(u < 32);
        for b in 0..5 {
            cols[l * 5 + b][row] = (u >> b) & 1;
        }
    }
}

fn write_mul_carry_bits(cols: &mut [Vec<u32>], row: usize, carries: &[i64]) {
    for (idx, &c) in carries.iter().enumerate() {
        let u = (c + CARRY_BIAS as i64) as u32;
        debug_assert!(u < (1u32 << 15));
        for b in 0..15 {
            cols[carry_bit_col(idx * 15 + b)][row] = (u >> b) & 1;
        }
    }
}

fn write_nib_unpack(cols: &mut [Vec<u32>], row: usize, sc0: u32) {
    // sc0 = (byte_lo << 8) | byte_hi; byte_lo = nib0 + 16*nib1, byte_hi = nib2 + 16*nib3
    let nib0 = (sc0 >> 8) & 0xF;
    let nib1 = (sc0 >> 12) & 0xF;
    let nib2 = sc0 & 0xF;
    let nib3 = (sc0 >> 4) & 0xF;
    let nibs = [nib0, nib1, nib2, nib3];
    for n in 0..4 {
        cols[COL_NIB + n][row] = nibs[n];
        for b in 0..4 {
            cols[COL_NIB_BITS + n * 4 + b][row] = (nibs[n] >> b) & 1;
        }
    }
}

fn solve_canon_carries(bal: &[i8; 51], canon: &[u8; 51]) -> (u32, [i32; 17]) {
    // Determine q_neg in {0, 1}: sum bal[l]*32^l + q_neg * q == sum canon[l]*32^l
    let q_trip = |m: usize| if m == 0 { 32749i64 } else { 32767i64 };
    for q_neg in [0u32, 1u32] {
        let mut c = [0i32; 17];
        let mut ok = true;
        let mut cin = 0i64;
        for m in 0..17 {
            let x_t = (bal[3 * m] as i64)
                + 32 * (bal[3 * m + 1] as i64)
                + 1024 * (bal[3 * m + 2] as i64);
            let xc_t = (canon[3 * m] as i64)
                + 32 * (canon[3 * m + 1] as i64)
                + 1024 * (canon[3 * m + 2] as i64);
            let val = x_t + (q_neg as i64) * q_trip(m) - xc_t + cin;
            if val % 32768 != 0 {
                ok = false;
                break;
            }
            let cm = val / 32768;
            if !(-1..=1).contains(&cm) {
                ok = false;
                break;
            }
            c[m] = cm as i32;
            cin = cm;
        }
        if ok && c[16] == 0 {
            return (q_neg, c);
        }
    }
    panic!("failed to solve canonical reduction carries");
}

/// Return the exact list of free/blinding rows for each committed column `col in 0..N_TRACE_COLS`.
pub fn blinding_rows_for_col(col: usize) -> Vec<usize> {
    if col >= COL_RHO_S0A && col < COL_ED_EXTRA_BITS {
        (0..N_ROWS).collect() // rho cols: all 1024 rows
    } else if col >= COL_S0A_MAJ && col < COL_RHO_S0A {
        Vec::new() // aux cols: derived from base + rho
    } else if col < 236 {
        // Reused across SHA-512 (0..87) and Ed25519 (88..858); rows 859..1024 (165 rows) are ALWAYS free!
        (N_ACTIVE_ROWS..N_ROWS).collect()
    } else if col < COL_REG_X {
        // Extra Ed25519 bits (260..295): rows 0..87 (except 87 for COL_NIB_BITS) + 859..1024
        if col >= COL_NIB_BITS {
            (0..87).chain(N_ACTIVE_ROWS..N_ROWS).collect() // 252 rows
        } else {
            (0..=87).chain(N_ACTIVE_ROWS..N_ROWS).collect() // 253 rows
        }
    } else if col < COL_SC {
        // 5 curve registers x, y, t, U, V (295..550): rows 0..88 + 859..1024 = 253 rows
        (0..ED_START_ROW).chain(N_ACTIVE_ROWS..N_ROWS).collect()
    } else if col < COL_NIB {
        // sc[0..16]: rows 0..84 + 856..1024 = 252 rows
        (0..84).chain(ROW_FINAL_X_LO..N_ROWS).collect()
    } else if col < COL_POS {
        // nib[0..4]: rows 0..87 + 856..1024 = 255 rows
        (0..87).chain(ROW_FINAL_X_LO..N_ROWS).collect()
    } else if col < COL_DC {
        // pos[8], neg[8]: rows 0..88 + 856..1024 = 256 rows
        (0..ED_START_ROW).chain(ROW_FINAL_X_LO..N_ROWS).collect()
    } else {
        // dc, dc_next, c_link, c_wrap, s_gap_lo, b0_hold: rows 0..88 + 859..1024 = 253 rows
        (0..ED_START_ROW).chain(N_ACTIVE_ROWS..N_ROWS).collect()
    }
}

/// Apply fresh OS-CSPRNG blinding to all free cells of all columns and recompute SHA-512 aux cols.
pub fn apply_blinding(cols: &mut [Vec<u32>]) {
    for col in 0..N_TRACE_COLS {
        let free_rows = blinding_rows_for_col(col);
        for r in free_rows {
            cols[col][r] = os_random_m31();
        }
    }
    fill_sha_aux_columns(cols);
}

/// Generate the full 592 x 1,024 honest trace from a 32-byte Ed25519 seed, returning `(cols, ed25519_pubkey)`.
pub fn generate_trace(seed: &[u8; 32], blinded: bool) -> (Vec<Vec<u32>>, [u8; 32]) {
    let mut w = [0u64; 80];
    for i in 0..4 {
        w[i] = u64::from_be_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    w[4] = 0x8000_0000_0000_0000u64;
    w[15] = 256u64;
    let (mut cols, pk) = generate_trace_from_sha_inputs(SHA512_IV, &mut w, true);
    if blinded {
        apply_blinding(&mut cols);
    }
    (cols, pk)
}

/// General trace builder given SHA-512 IV and message schedule `w` (used for honest proofs and attacks).
pub fn generate_trace_from_sha_inputs(
    iv: [u64; 8],
    w: &mut [u64; 80],
    compute_sched: bool,
) -> (Vec<Vec<u32>>, [u8; 32]) {
    let mut cols = vec![vec![0u32; N_ROWS]; N_TRACE_COLS];
    let mut a_words = [0u64; 88];
    let mut e_words = [0u64; 84];

    // --- 1. SHA-512 rows 0..=87 ---
    for r in 0..=3 {
        a_words[r] = iv[3 - r];
        e_words[r] = iv[7 - r];
        set_word_bits_and_limbs(&mut cols, COL_A_BITS, COL_AL, r, a_words[r]);
        set_word_bits_and_limbs(&mut cols, COL_E_BITS, COL_EL, r, e_words[r]);
    }
    for t in 0..80 {
        let r = 4 + t;
        if t >= 16 {
            let s1 = word_limbs_16(small_sigma1(w[t - 2]));
            let w7 = word_limbs_16(w[t - 7]);
            let s0 = word_limbs_16(small_sigma0(w[t - 15]));
            let w16 = word_limbs_16(w[t - 16]);
            let mut cw = [0u32; 4];
            let mut w_limbs = [0u32; 4];
            let mut cin = 0u32;
            for l in 0..4 {
                let sum = s1[l] + w7[l] + s0[l] + w16[l] + cin;
                w_limbs[l] = sum & 0xFFFF;
                cw[l] = sum >> 16;
                cin = cw[l];
            }
            if compute_sched {
                w[t] = (w_limbs[0] as u64)
                    | ((w_limbs[1] as u64) << 16)
                    | ((w_limbs[2] as u64) << 32)
                    | ((w_limbs[3] as u64) << 48);
            }
            set_carry_bits_sha(&mut cols, COL_CW, 2, r, cw);
        }
        set_word_bits_and_limbs(&mut cols, COL_W_BITS, COL_WL, r, w[t]);

        let hl = word_limbs_16(e_words[r - 4]);
        let s1e = word_limbs_16(big_sigma1(e_words[r - 1]));
        let chl = word_limbs_16(ch64(e_words[r - 1], e_words[r - 2], e_words[r - 3]));
        let kl = word_limbs_16(SHA512_K[t]);
        let wl = word_limbs_16(w[t]);
        let s0a = word_limbs_16(big_sigma0(a_words[r - 1]));
        let majl = word_limbs_16(maj64(a_words[r - 1], a_words[r - 2], a_words[r - 3]));
        let dl = word_limbs_16(a_words[r - 4]);

        let mut ca = [0u32; 4];
        let mut new_al = [0u32; 4];
        let mut cin_a = 0u32;
        for l in 0..4 {
            let t1_l = hl[l] + s1e[l] + chl[l] + kl[l] + wl[l];
            let sum_a = t1_l + s0a[l] + majl[l] + cin_a;
            new_al[l] = sum_a & 0xFFFF;
            ca[l] = sum_a >> 16;
            cin_a = ca[l];
        }
        a_words[r] = (new_al[0] as u64)
            | ((new_al[1] as u64) << 16)
            | ((new_al[2] as u64) << 32)
            | ((new_al[3] as u64) << 48);
        set_word_bits_and_limbs(&mut cols, COL_A_BITS, COL_AL, r, a_words[r]);
        set_carry_bits_sha(&mut cols, COL_CA, 3, r, ca);

        let mut ce = [0u32; 4];
        let mut new_el = [0u32; 4];
        let mut cin_e = 0u32;
        for l in 0..4 {
            let t1_l = hl[l] + s1e[l] + chl[l] + kl[l] + wl[l];
            let sum_e = dl[l] + t1_l + cin_e;
            new_el[l] = sum_e & 0xFFFF;
            ce[l] = sum_e >> 16;
            cin_e = ce[l];
        }
        e_words[r] = (new_el[0] as u64)
            | ((new_el[1] as u64) << 16)
            | ((new_el[2] as u64) << 32)
            | ((new_el[3] as u64) << 48);
        set_word_bits_and_limbs(&mut cols, COL_E_BITS, COL_EL, r, e_words[r]);
        set_carry_bits_sha(&mut cols, COL_CE, 3, r, ce);
    }

    for idx in 0..4 {
        let r = 84 + idx;
        let al4 = word_limbs_16(a_words[r - 4]);
        let ivl = word_limbs_16(SHA512_IV[3 - idx]);
        let mut ca = [0u32; 4];
        let mut out_l = [0u32; 4];
        let mut cin = 0u32;
        for l in 0..4 {
            let sum = al4[l] + ivl[l] + cin;
            out_l[l] = sum & 0xFFFF;
            ca[l] = sum >> 16;
            cin = ca[l];
        }
        a_words[r] = (out_l[0] as u64)
            | ((out_l[1] as u64) << 16)
            | ((out_l[2] as u64) << 32)
            | ((out_l[3] as u64) << 48);
        set_word_bits_and_limbs(&mut cols, COL_A_BITS, COL_AL, r, a_words[r]);
        set_carry_bits_sha(&mut cols, COL_CA, 3, r, ca);
    }

    // --- 2. Clamped scalar capture on rows 84..=87 ---
    let mut scalar = [0u8; 32];
    scalar[0..8].copy_from_slice(&a_words[87].to_be_bytes());
    scalar[8..16].copy_from_slice(&a_words[86].to_be_bytes());
    scalar[16..24].copy_from_slice(&a_words[85].to_be_bytes());
    scalar[24..32].copy_from_slice(&a_words[84].to_be_bytes());
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let sc_init: [u32; 16] = core::array::from_fn(|i| {
        u16::from_be_bytes([scalar[2 * i], scalar[2 * i + 1]]) as u32
    });
    // Row 84: sc[12..16]
    for i in 12..16 {
        cols[COL_SC + i][84] = sc_init[i];
    }
    // Row 85: sc[8..16]
    for i in 8..16 {
        cols[COL_SC + i][85] = sc_init[i];
    }
    // Row 86: sc[4..16]
    for i in 4..16 {
        cols[COL_SC + i][86] = sc_init[i];
    }
    // Row 87: sc[0..16] + initial nibble unpack into nib[0..4]
    for i in 0..16 {
        cols[COL_SC + i][87] = sc_init[i];
    }
    write_nib_unpack(&mut cols, 87, sc_init[0]);

    // --- 3. Ed25519 scalar multiplication rows 88..=855 (64 windows x 12 rows) ---
    let pk = fill_ed25519_rows(&mut cols, sc_init, scalar);

    // --- 4. SHA-512 aux columns (over all 1024 rows) ---
    fill_sha_aux_columns(&mut cols);

    (cols, pk)
}

/// Fill rows `88..=858` for a given clamped `scalar` (and `sc_init` limbs already on row 87).
/// Returns the derived 32-byte compressed Ed25519 public key.
pub fn fill_ed25519_rows(
    cols: &mut [Vec<u32>],
    sc_init: [u32; 16],
    scalar: [u8; 32],
) -> [u8; 32] {
    let mut sc_cur = sc_init;
    let mut nib_cur = [
        cols[COL_NIB][87],
        cols[COL_NIB + 1][87],
        cols[COL_NIB + 2][87],
        cols[COL_NIB + 3][87],
    ];

    let mut acc_x = Fq::ZERO;
    let mut acc_y = Fq::ONE;
    let mut acc_t = Fq::ZERO;
    let mut dc = 0i32;

    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        // Shift nib on k % 4 != 0
        if k % 4 != 0 {
            nib_cur = [nib_cur[1], nib_cur[2], nib_cur[3], 0];
        }
        let u_k = nib_cur[0] as i32;
        let expected_u_k = ((scalar[k / 2] >> (4 * (k % 2))) & 0xF) as i32;
        debug_assert_eq!(u_k, expected_u_k);

        let val = u_k + dc;
        let (d_k, dc_next) = if k == ED_N_WINDOWS - 1 {
            // Top window: u_63 in {4,5,6,7}, dc in {0,1} => val in {4,5,6,7,8}, dc_64 = 0
            (val, 0i32)
        } else if val <= 7 {
            (val, 0i32)
        } else {
            (val - 16, 1i32)
        };
        debug_assert_eq!(u_k + dc, d_k + 16 * dc_next);

        let mut pos = [0u32; 8];
        let mut neg = [0u32; 8];
        if d_k > 0 {
            pos[(d_k - 1) as usize] = 1;
        } else if d_k < 0 {
            neg[((-d_k) - 1) as usize] = 1;
        }

        // Load selected table operands (t_2, y_2 - x_2, y_2 + x_2) in balanced 51x5 limbs
        let (u_t2_bal, u_ymx_bal, u_ypx_bal) = if d_k == 0 {
            let mut one_bal = [0i8; 51];
            one_bal[0] = 1;
            ([0i8; 51], one_bal, one_bal)
        } else {
            let j = (d_k.unsigned_abs() - 1) as usize;
            let pt_off = (k * TABLE_N_MULTIPLES + j) * TABLE_POINT_BYTES;
            let ymx = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off..pt_off + 32]);
            let ypx = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off + 32..pt_off + 64]);
            let t2d = unpack_fq_51x5_balanced(&BASEPOINT_TABLE[pt_off + 64..pt_off + 96]);
            if d_k > 0 {
                (t2d, ymx, ypx)
            } else {
                // Negate t2d limbs; swap ymx <-> ypx
                let mut neg_t2d = [0i8; 51];
                for l in 0..51 {
                    neg_t2d[l] = -t2d[l];
                }
                (neg_t2d, ypx, ymx)
            }
        };

        let x_bal = acc_x.to_balanced();
        let y_bal = acc_y.to_balanced();
        let t_bal = acc_t.to_balanced();

        let fq_t2 = Fq::from_balanced(&u_t2_bal);
        let fq_ymx = Fq::from_balanced(&u_ymx_bal);
        let fq_ypx = Fq::from_balanced(&u_ypx_bal);

        // Compute the 6 exact F_q values
        let fq_c = acc_t.mul(fq_t2);
        let fq_a = acc_y.sub(acc_x).mul(fq_ymx);
        let fq_b = acc_y.add(acc_x).mul(fq_ypx);
        let fq_two = Fq([2, 0, 0, 0, 0]);
        let fq_x_new = fq_b.sub(fq_a).mul(fq_two.add(fq_c).inv());
        let fq_y_new = fq_b.add(fq_a).mul(fq_two.sub(fq_c).inv());
        let fq_t_new = fq_x_new.mul(fq_y_new);

        let c_bal = fq_c.to_balanced();
        let a_bal = fq_a.to_balanced();
        let b_bal = fq_b.to_balanced();
        let x_new_bal = fq_x_new.to_balanced();
        let y_new_bal = fq_y_new.to_balanced();
        let t_new_bal = fq_t_new.to_balanced();

        let to_i64 = |arr: &[i8; 51]| -> [i64; 51] { core::array::from_fn(|l| arr[l] as i64) };
        let xi = to_i64(&x_bal);
        let yi = to_i64(&y_bal);
        let ti = to_i64(&t_bal);
        let ci = to_i64(&c_bal);
        let ai = to_i64(&a_bal);
        let bi = to_i64(&b_bal);
        let xni = to_i64(&x_new_bal);
        let yni = to_i64(&y_new_bal);
        let tni = to_i64(&t_new_bal);
        let ut2i = to_i64(&u_t2_bal);
        let uymxi = to_i64(&u_ymx_bal);
        let uypxi = to_i64(&u_ypx_bal);

        // Fill sc, nib, pos/neg, dc/dc_next across all 12 rows of window k
        for p in 0..ED_ROWS_PER_WINDOW {
            let r = base + p;
            for i in 0..16 {
                cols[COL_SC + i][r] = sc_cur[i];
            }
            for n in 0..4 {
                cols[COL_NIB + n][r] = nib_cur[n];
            }
            cols[COL_DC_NEXT][r] = dc_next as u32;
            if p == 0 {
                cols[COL_DC][r] = dc as u32;
            }
            if p <= 5 {
                for j in 0..8 {
                    cols[COL_POS + j][r] = pos[j];
                    cols[COL_NEG + j][r] = neg[j];
                }
            }
        }

        // Helper to populate a 2-row mul (lo_row, hi_row)
        let write_mul_pair = |cols: &mut [Vec<u32>],
                              r_lo: usize,
                              p_in: &[i64; 51],
                              q_in: &[i64; 51],
                              r_eq: &[i64; 51],
                              out_bal: &[i8; 51]| {
            let r_hi = r_lo + 1;
            let carries = compute_mul_carries(p_in, q_in, r_eq);
            write_balanced_out_bits(cols, r_lo, &out_bal[0..27], 27);
            write_balanced_out_bits(cols, r_hi, &out_bal[27..51], 24);
            write_mul_carry_bits(cols, r_lo, &carries[0..9]);
            write_mul_carry_bits(cols, r_hi, &carries[9..17]);
            cols[COL_C_LINK][r_lo] = i64_to_m31(carries[8]);
            cols[COL_C_WRAP][r_lo] = i64_to_m31(carries[16]);
            cols[COL_C_WRAP][r_hi] = i64_to_m31(carries[16]);
        };

        // --- mul 1 (phases 0, 1): t * U(t2) == V(C) ---
        for p in 0..=1 {
            write_reg(cols, COL_REG_X, base + p, &xi);
            write_reg(cols, COL_REG_Y, base + p, &yi);
            write_reg(cols, COL_REG_T, base + p, &ti);
            write_reg(cols, COL_REG_U, base + p, &ut2i);
            write_reg(cols, COL_REG_V, base + p, &ci);
        }
        write_mul_pair(cols, base, &ti, &ut2i, &ci, &c_bal);

        // --- mul 2 (phases 2, 3): (y - x) * U(ymx) == V(A), t <- C ---
        let ymx_op: [i64; 51] = core::array::from_fn(|l| yi[l] - xi[l]);
        for p in 2..=3 {
            write_reg(cols, COL_REG_X, base + p, &xi);
            write_reg(cols, COL_REG_Y, base + p, &yi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &uymxi);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        write_mul_pair(cols, base + 2, &ymx_op, &uymxi, &ai, &a_bal);

        // --- mul 3 (phases 4, 5): x(=x+y) * U(ypx) == y(B) ---
        let xpy_op: [i64; 51] = core::array::from_fn(|l| xi[l] + yi[l]);
        for p in 4..=5 {
            write_reg(cols, COL_REG_X, base + p, &xpy_op);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &uypxi);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        write_mul_pair(cols, base + 4, &xpy_op, &uypxi, &bi, &b_bal);

        // --- mul 4 (phases 6, 7): x(x_new) * (2 + t) == y(B) - V(A) ---
        let two_plus_c: [i64; 51] = core::array::from_fn(|l| if l == 0 { 2 + ci[0] } else { ci[l] });
        let b_minus_a: [i64; 51] = core::array::from_fn(|l| bi[l] - ai[l]);
        for p in 6..=7 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        write_mul_pair(cols, base + 6, &xni, &two_plus_c, &b_minus_a, &x_new_bal);

        // --- mul 5 (phases 8, 9): U(y_new) * (2 - t) == y(B) + V(A) ---
        let two_minus_c: [i64; 51] = core::array::from_fn(|l| if l == 0 { 2 - ci[0] } else { -ci[l] });
        let b_plus_a: [i64; 51] = core::array::from_fn(|l| bi[l] + ai[l]);
        for p in 8..=9 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &yni);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        write_mul_pair(cols, base + 8, &yni, &two_minus_c, &b_plus_a, &y_new_bal);

        // --- mul 6 (phases 10, 11): x(x_new) * y(y_new) == t(t_new) ---
        for p in 10..=11 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &yni);
            write_reg(cols, COL_REG_T, base + p, &tni);
        }
        write_mul_pair(cols, base + 10, &xni, &yni, &tni, &t_new_bal);

        // On phase 11 of windows k = 3, 7, 11, ..., 59 (is_sc_shift rows): shift sc and unpack next 4 nibbles
        if (k % 4 == 3) && (k < ED_N_WINDOWS - 1) {
            let r_shift = base + 11;
            let mut next_sc = [0u32; 16];
            for i in 0..15 {
                next_sc[i] = sc_cur[i + 1];
            }
            sc_cur = next_sc;
            for i in 0..16 {
                cols[COL_SC + i][r_shift] = sc_cur[i];
            }
            write_nib_unpack(cols, r_shift, sc_cur[0]);
            nib_cur = [
                cols[COL_NIB][r_shift],
                cols[COL_NIB + 1][r_shift],
                cols[COL_NIB + 2][r_shift],
                cols[COL_NIB + 3][r_shift],
            ];
        }

        acc_x = fq_x_new;
        acc_y = fq_y_new;
        acc_t = fq_t_new;
        dc = dc_next;
    }

    // --- 4. Final canonical reduction rows 856, 857, 858 ---
    let final_x_bal = acc_x.to_balanced();
    let final_y_bal = acc_y.to_balanced();
    let final_x_le = acc_x.to_le_bytes();
    let final_y_le = acc_y.to_le_bytes();
    let xc_limbs = unpack_fq_51x5(&final_x_le);
    let yc_limbs = unpack_fq_51x5(&final_y_le);

    let fxi: [i64; 51] = core::array::from_fn(|l| final_x_bal[l] as i64);
    let fyi: [i64; 51] = core::array::from_fn(|l| final_y_bal[l] as i64);

    // Row 856: is_final_x_lo
    write_reg(cols, COL_REG_X, ROW_FINAL_X_LO, &fxi);
    write_reg(cols, COL_REG_Y, ROW_FINAL_X_LO, &fyi);
    for l in 0..27 {
        cols[COL_REG_V + l][ROW_FINAL_X_LO] = xc_limbs[l] as u32;
        for b in 0..5 {
            cols[l * 5 + b][ROW_FINAL_X_LO] = ((xc_limbs[l] >> b) & 1) as u32;
        }
    }
    let b0: u32 = if xc_limbs[0] >= 13 { 1 } else { 0 };
    let u_cmp: u32 = (12i32 - xc_limbs[0] as i32 + 32 * b0 as i32) as u32;
    debug_assert!(u_cmp < 32);
    for b in 0..5 {
        cols[135 + b][ROW_FINAL_X_LO] = (u_cmp >> b) & 1;
    }
    cols[140][ROW_FINAL_X_LO] = b0;
    let (q_neg_x, cx) = solve_canon_carries(&final_x_bal, &xc_limbs);
    cols[141][ROW_FINAL_X_LO] = q_neg_x;
    for m in 0..9 {
        cols[142 + 2 * m][ROW_FINAL_X_LO] = if cx[m] > 0 { 1 } else { 0 };
        cols[142 + 2 * m + 1][ROW_FINAL_X_LO] = if cx[m] < 0 { 1 } else { 0 };
    }
    cols[COL_C_LINK][ROW_FINAL_X_LO] = i64_to_m31(cx[8] as i64);
    cols[COL_DC_NEXT][ROW_FINAL_X_LO] = q_neg_x;
    cols[COL_B0_HOLD][ROW_FINAL_X_LO] = b0;
    let s_gap_lo: u32 = (1..27).map(|l| (31 - xc_limbs[l]) as u32).sum();
    cols[COL_S_GAP_LO][ROW_FINAL_X_LO] = s_gap_lo;

    // Row 857: is_final_x_hi
    write_reg(cols, COL_REG_X, ROW_FINAL_X_HI, &fxi);
    write_reg(cols, COL_REG_Y, ROW_FINAL_X_HI, &fyi);
    for l in 0..24 {
        cols[COL_REG_V + 27 + l][ROW_FINAL_X_HI] = xc_limbs[27 + l] as u32;
        for b in 0..5 {
            cols[l * 5 + b][ROW_FINAL_X_HI] = ((xc_limbs[27 + l] >> b) & 1) as u32;
        }
    }
    for idx in 0..8 {
        let m = 9 + idx;
        cols[120 + 2 * idx][ROW_FINAL_X_HI] = if cx[m] > 0 { 1 } else { 0 };
        cols[120 + 2 * idx + 1][ROW_FINAL_X_HI] = if cx[m] < 0 { 1 } else { 0 };
    }
    cols[COL_DC_NEXT][ROW_FINAL_X_HI] = q_neg_x;
    cols[COL_B0_HOLD][ROW_FINAL_X_HI] = b0;
    cols[COL_S_GAP_LO][ROW_FINAL_X_HI] = s_gap_lo;
    let s_gap_hi: u32 = (27..51).map(|l| (31 - xc_limbs[l]) as u32).sum();
    let nz_val = s_gap_lo + s_gap_hi + (1 - b0);
    assert!(nz_val > 0, "canonical x must be < q");
    cols[136][ROW_FINAL_X_HI] = BaseField::from_u32_unchecked(nz_val).inverse().0;

    // Row 858: is_final_y
    write_reg(cols, COL_REG_Y, ROW_FINAL_Y, &fyi);
    let (q_neg_y, cy) = solve_canon_carries(&final_y_bal, &yc_limbs);
    for m in 0..17 {
        cols[2 * m][ROW_FINAL_Y] = if cy[m] > 0 { 1 } else { 0 };
        cols[2 * m + 1][ROW_FINAL_Y] = if cy[m] < 0 { 1 } else { 0 };
    }
    cols[34][ROW_FINAL_Y] = q_neg_y;

    let mut pk = final_y_le;
    pk[31] |= (final_x_le[0] & 1) << 7;
    pk
}
