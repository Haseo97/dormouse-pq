//! WARNING: This proof reveals the Ed25519 scalar (private key); NEVER use it with an active account or real key.
//! Trace and preprocessed table generator for SHA-512 one-block + Ed25519 clamp.

#![allow(dead_code)]

use sha2::{Digest, Sha256, Sha512};
use stwo::core::ColumnVec;
use stwo::core::fields::m31::BaseField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::bit_reverse_coset_to_circle_domain_order;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use crate::sha512_air::{LOG_N_ROWS, N_PREPROCESSED_COLS, N_ROWS, N_TRACE_COLS};

pub const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

pub const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

// Trace column offsets (260 columns total = 236 base + 12 aux + 12 rho blinding)
pub const COL_A_BITS: usize = 0;       // 64 cols
pub const COL_E_BITS: usize = 64;      // 64 cols
pub const COL_W_BITS: usize = 128;     // 64 cols
pub const COL_AL: usize = 192;         // 4 cols
pub const COL_EL: usize = 196;         // 4 cols
pub const COL_WL: usize = 200;         // 4 cols
pub const COL_CA: usize = 204;         // 12 cols (4 limbs x 3 bits)
pub const COL_CE: usize = 216;         // 12 cols (4 limbs x 3 bits)
pub const COL_CW: usize = 228;         // 8 cols (4 limbs x 2 bits)
pub const COL_S0A_MAJ: usize = 236;    // 4 cols (aux: Sigma0(a[-1]) + Maj(a[-1..3]) + (1-is_round)*rho_s0a)
pub const COL_S1E: usize = 240;        // 4 cols (aux: Sigma1(e[-1]) + (1-is_round)*rho_s1e)
pub const COL_SS_W: usize = 244;       // 4 cols (aux: sigma0(w[-15]) + sigma1(w[-2]) + (1-is_sched)*rho_ssw)
pub const COL_RHO_S0A: usize = 248;    // 4 cols (blinding rho for s0a_maj)
pub const COL_RHO_S1E: usize = 252;    // 4 cols (blinding rho for s1e)
pub const COL_RHO_SSW: usize = 256;    // 4 cols (blinding rho for ss_w)

/// Sample a fresh uniform element in `[0, P)` (`P = 2^31 - 1`) directly from the OS CSPRNG
/// using rejection sampling (only `0x7FFF_FFFF` is rejected; zero modulo bias).
pub fn os_random_m31() -> u32 {
    let mut buf = [0u8; 4];
    loop {
        getrandom::fill(&mut buf).expect("OS CSPRNG getrandom failed");
        let v = u32::from_le_bytes(buf) & 0x7FFF_FFFF;
        if v < stwo::core::fields::m31::P {
            return v;
        }
    }
}

/// Apply fresh OS-CSPRNG blinding to all free trace cells and all 12 `rho` columns,
/// then recompute the 12 auxiliary columns (`236..248`) over all 256 rows.
pub fn apply_blinding(cols: &mut [Vec<u32>]) {
    // 1. Rows 88..=255 in columns 0..236
    for col in 0..236 {
        for r in 88..N_ROWS {
            cols[col][r] = os_random_m31();
        }
    }
    // 2. e bits (64..128) and el (196..200) in rows 84..=87
    for r in 84..=87 {
        for col in COL_E_BITS..COL_E_BITS + 64 {
            cols[col][r] = os_random_m31();
        }
        for col in COL_EL..COL_EL + 4 {
            cols[col][r] = os_random_m31();
        }
    }
    // 3. w bits (128..192) and wl (200..204) in rows 0..=3 and 84..=87
    for r in (0..=3).chain(84..=87) {
        for col in COL_W_BITS..COL_W_BITS + 64 {
            cols[col][r] = os_random_m31();
        }
        for col in COL_WL..COL_WL + 4 {
            cols[col][r] = os_random_m31();
        }
    }
    // 4. All 12 rho columns (248..260) in all 256 rows
    for col in COL_RHO_S0A..N_TRACE_COLS {
        for r in 0..N_ROWS {
            cols[col][r] = os_random_m31();
        }
    }
    // 5. Recompute aux columns 236..248 with (1 - gate) * rho
    fill_aux_columns(cols);
}

/// Return the exact list of free/blinding row indices for a given trace column (0..260).
pub fn blinding_rows_for_col(col: usize) -> Vec<usize> {
    if (COL_E_BITS..COL_E_BITS + 64).contains(&col) || (COL_EL..COL_EL + 4).contains(&col) {
        (84..N_ROWS).collect() // 172 rows
    } else if (COL_W_BITS..COL_W_BITS + 64).contains(&col) || (COL_WL..COL_WL + 4).contains(&col) {
        (0..=3).chain(84..N_ROWS).collect() // 176 rows
    } else if col < 236 {
        (88..N_ROWS).collect() // 168 rows (a, al, ca, ce, cw)
    } else if col >= COL_RHO_S0A {
        (0..N_ROWS).collect() // 256 rows (rho)
    } else {
        Vec::new() // aux cols (236..248) are derived from base cols + rho
    }
}

#[inline]
pub fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
pub fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
pub fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
pub fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

#[inline]
pub fn ch64(e: u64, f: u64, g: u64) -> u64 {
    (e & f) ^ ((!e) & g)
}

#[inline]
pub fn maj64(a: u64, b: u64, c: u64) -> u64 {
    (a & b) ^ (a & c) ^ (b & c)
}

#[inline]
pub fn word_limbs(w: u64) -> [u32; 4] {
    [
        (w & 0xFFFF) as u32,
        ((w >> 16) & 0xFFFF) as u32,
        ((w >> 32) & 0xFFFF) as u32,
        ((w >> 48) & 0xFFFF) as u32,
    ]
}

pub fn clamp_ed25519_scalar_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let hash = Sha512::digest(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&hash[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

pub fn clamp_from_h0_h3(h0: u64, h1: u64, h2: u64, h3: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0..8].copy_from_slice(&h0.to_be_bytes());
    s[8..16].copy_from_slice(&h1.to_be_bytes());
    s[16..24].copy_from_slice(&h2.to_be_bytes());
    s[24..32].copy_from_slice(&h3.to_be_bytes());
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

/// Write a 64-bit word into 64 bit columns + 4 limb columns at `row`.
pub fn set_word_bits_and_limbs(
    table: &mut [Vec<u32>],
    bit_base: usize,
    limb_base: usize,
    row: usize,
    w: u64,
) {
    for i in 0..64 {
        table[bit_base + i][row] = ((w >> i) & 1) as u32;
    }
    let limbs = word_limbs(w);
    for l in 0..4 {
        table[limb_base + l][row] = limbs[l];
    }
}

pub fn set_carry_bits(
    table: &mut [Vec<u32>],
    col_base: usize,
    bits_per_limb: usize,
    row: usize,
    carries: [u32; 4],
) {
    for l in 0..4 {
        let c = carries[l];
        assert!(c < (1u32 << bits_per_limb), "carry {c} overflows {bits_per_limb} bits");
        for b in 0..bits_per_limb {
            table[col_base + l * bits_per_limb + b][row] = (c >> b) & 1;
        }
    }
}

/// Generate the 16 preprocessed columns in natural row order `0..128`.
pub fn generate_preprocessed_natural() -> Vec<Vec<u32>> {
    let mut cols = vec![vec![0u32; N_ROWS]; N_PREPROCESSED_COLS];

    // Selectors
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

    // k0..k3 (cols 8..12) and m0..m3 (cols 12..16)
    for r in 0..=3 {
        let a_iv = word_limbs(SHA512_IV[3 - r]);
        let e_iv = word_limbs(SHA512_IV[7 - r]);
        for l in 0..4 {
            cols[8 + l][r] = a_iv[l];
            cols[12 + l][r] = e_iv[l];
        }
    }
    for t in 0..80 {
        let r = 4 + t;
        let kl = word_limbs(SHA512_K[t]);
        for l in 0..4 {
            cols[8 + l][r] = kl[l];
        }
    }
    // Padding in m0..m3 on rows 8..=19 (W4 = 0x8000...0, W5..14 = 0, W15 = 256)
    let pad_w4 = word_limbs(0x8000_0000_0000_0000u64);
    let pad_w15 = word_limbs(256u64);
    for l in 0..4 {
        cols[12 + l][8] = pad_w4[l];
        cols[12 + l][19] = pad_w15[l];
    }
    // Final IV[3], IV[2], IV[1], IV[0] in k0..k3 on rows 84..=87
    for idx in 0..4 {
        let r = 84 + idx;
        let ivl = word_limbs(SHA512_IV[3 - idx]);
        for l in 0..4 {
            cols[8 + l][r] = ivl[l];
        }
    }

    cols
}

/// Generate the 260 trace columns in natural row order `0..256` for a 32-byte seed.
/// If `blinded` is true, fills all free cells and `rho` columns with fresh OS CSPRNG values
/// before computing the 12 auxiliary columns.
pub fn generate_trace_natural_with_blinding(seed: &[u8; 32], blinded: bool) -> (Vec<Vec<u32>>, [u8; 32]) {
    let mut w = [0u64; 80];
    for i in 0..4 {
        w[i] = u64::from_be_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    w[4] = 0x8000_0000_0000_0000u64;
    // w[5..15] = 0
    w[15] = 256u64;
    let (mut cols, scalar) = generate_trace_from_initial_and_words(SHA512_IV, &mut w, true);
    if blinded {
        apply_blinding(&mut cols);
    }
    (cols, scalar)
}

/// Default honest trace generator (WITH fresh OS-CSPRNG blinding).
pub fn generate_trace_natural(seed: &[u8; 32]) -> (Vec<Vec<u32>>, [u8; 32]) {
    generate_trace_natural_with_blinding(seed, true)
}

/// General trace builder given initial IV and message schedule `w` (if `compute_sched` is true,
/// computes `w[16..80]` from `w[0..16]`). Used for both honest traces and Step E attacks!
pub fn generate_trace_from_initial_and_words(
    iv: [u64; 8],
    w: &mut [u64; 80],
    compute_sched: bool,
) -> (Vec<Vec<u32>>, [u8; 32]) {
    let mut cols = vec![vec![0u32; N_ROWS]; N_TRACE_COLS];
    let mut a_words = [0u64; 88];
    let mut e_words = [0u64; 84];

    // Rows 0..=3: initial state
    for r in 0..=3 {
        a_words[r] = iv[3 - r];
        e_words[r] = iv[7 - r];
        set_word_bits_and_limbs(&mut cols, COL_A_BITS, COL_AL, r, a_words[r]);
        set_word_bits_and_limbs(&mut cols, COL_E_BITS, COL_EL, r, e_words[r]);
    }

    // Rows 4..=83: rounds t = 0..80
    for t in 0..80 {
        let r = 4 + t;
        if t >= 16 {
            let s1 = word_limbs(small_sigma1(w[t - 2]));
            let w7 = word_limbs(w[t - 7]);
            let s0 = word_limbs(small_sigma0(w[t - 15]));
            let w16 = word_limbs(w[t - 16]);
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
                set_carry_bits(&mut cols, COL_CW, 2, r, cw);
            } else {
                // Recompute cw against provided w[t] only if it matches schedule, else leave cw from schedule
                set_carry_bits(&mut cols, COL_CW, 2, r, cw);
            }
        }
        set_word_bits_and_limbs(&mut cols, COL_W_BITS, COL_WL, r, w[t]);

        let a_prev = a_words[r - 1];
        let b_prev = a_words[r - 2];
        let c_prev = a_words[r - 3];
        let d_prev = a_words[r - 4];

        let e_prev = e_words[r - 1];
        let f_prev = e_words[r - 2];
        let g_prev = e_words[r - 3];
        let h_prev = e_words[r - 4];

        let hl = word_limbs(h_prev);
        let s1e = word_limbs(big_sigma1(e_prev));
        let chl = word_limbs(ch64(e_prev, f_prev, g_prev));
        let kl = word_limbs(SHA512_K[t]);
        let wl = word_limbs(w[t]);

        let s0a = word_limbs(big_sigma0(a_prev));
        let majl = word_limbs(maj64(a_prev, b_prev, c_prev));
        let dl = word_limbs(d_prev);

        // rounda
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
        set_carry_bits(&mut cols, COL_CA, 3, r, ca);

        // rounde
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
        set_carry_bits(&mut cols, COL_CE, 3, r, ce);
    }

    // Rows 84..=87: final addition H3, H2, H1, H0 = a[r-4] + SHA512_IV[3..=0]
    for idx in 0..4 {
        let r = 84 + idx;
        let al4 = word_limbs(a_words[r - 4]);
        let ivl = word_limbs(SHA512_IV[3 - idx]);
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
        set_carry_bits(&mut cols, COL_CA, 3, r, ca);
    }

    // Fill the 12 degree-reduction auxiliary columns (cols 236..248) over all 128 rows
    // using exact M31 polynomial formulas matching Sha512SeedEval.
    fill_aux_columns(&mut cols);

    // H0 is row 87, H1 row 86, H2 row 85, H3 row 84
    let scalar = clamp_from_h0_h3(a_words[87], a_words[86], a_words[85], a_words[84]);
    (cols, scalar)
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

/// Compute the 12 degree-reduction auxiliary columns (`s0a_maj`, `s1e`, `ss_w`) for all 128 rows
/// in exact M31 arithmetic from the bit columns `a`, `e`, `w`. Works for both boolean rows and
/// arbitrary M31 values (e.g. random blinding rows 88..=127 or non-boolean Step E Attack #10).
pub fn fill_aux_columns(cols: &mut [Vec<u32>]) {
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
            // Add (1 - gate) * rho in M31:
            // is_round = 1 on rows 4..=83; is_sched = 1 on rows 20..=83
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

/// Hash a natural-order table: each column is 128 u32 little-endian values concatenated in column order.
pub fn sha256_table(cols: &[Vec<u32>]) -> [u8; 32] {
    let mut h = Sha256::new();
    for col in cols {
        assert_eq!(col.len(), N_ROWS);
        for &v in col {
            h.update(v.to_le_bytes());
        }
    }
    h.finalize().into()
}

/// Convert natural-row-order u32 columns to S-two bit-reversed circle domain evaluations.
pub fn natural_cols_to_circle_evals(
    cols: &[Vec<u32>],
) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
    let domain = CanonicCoset::new(LOG_N_ROWS).circle_domain();
    cols.iter()
        .map(|col| {
            assert_eq!(col.len(), N_ROWS);
            let mut felts: Vec<BaseField> =
                col.iter().map(|&v| BaseField::from_u32_unchecked(v)).collect();
            bit_reverse_coset_to_circle_domain_order(&mut felts);
            CircleEvaluation::<SimdBackend, _, BitReversedOrder>::new(
                domain,
                BaseColumn::from_iter(felts),
            )
        })
        .collect()
}
