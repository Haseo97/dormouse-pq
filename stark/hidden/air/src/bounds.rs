//! Compile-time M31 non-wrap bound proofs for every integer accumulator in the circuit.
//!
//! Every identity over `Z` is checked modulo `M31_P = 2^31 - 1 = 2,147,483,647`.
//! For an equation `LHS == 0 (mod P)` to imply `LHS == 0` over `Z`, we MUST prove that
//! `|LHS| < P` holds even for an ADVERSARIAL prover who picks every range-checked variable
//! at its extreme allowed bound. All bounds below are enforced at compile time via `const` asserts.

use crate::params::{M31_P, N_LIMBS_FQ};

/// M31 prime modulus as i128 for overflow-free compile-time calculations.
pub const P_I128: i128 = M31_P as i128; // 2_147_483_647

/// Balanced 5-bit limb range: `u5 - 16 in [-16, +15]`.
pub const LIMB_MIN: i128 = -16;
pub const LIMB_MAX: i128 = 15;
pub const LIMB_ABS_MAX: i128 = 16;

/// Signed 15-bit multiplication carry range: `u15 - 16384 in [-16384, +16383]`.
pub const CARRY_BITS: usize = 15;
pub const CARRY_BIAS: i128 = 1i128 << (CARRY_BITS - 1); // 16384
pub const CARRY_MIN: i128 = -CARRY_BIAS; // -16384
pub const CARRY_MAX: i128 = CARRY_BIAS - 1; // +16383
pub const CARRY_ABS_MAX: i128 = CARRY_BIAS; // 16384

/// Triplet radix: 3 limbs of 5 bits = 2^15 = 32768.
pub const TRIPLET_BASE: i128 = 1i128 << 15; // 32768
pub const TRIPLET_WEIGHT_SUM: i128 = 1 + 32 + 1024; // 1057

/// Worst-case operand limb magnitudes across all 6 multiplications:
/// - mul 1: `t * U`            -> |P| <= 16, |Q| <= 16 -> prod <= 256,  |R| <= 16
/// - mul 2: `(y - x) * U`      -> |P| <= 31, |Q| <= 16 -> prod <= 496,  |R| <= 16
/// - mul 3: `(x + y) * U`      -> |P| <= 32, |Q| <= 16 -> prod <= 512,  |R| <= 16
/// - mul 4: `x * (2 + t)`      -> |P| <= 16, |Q| <= 17 -> prod <= 272,  |R| <= 31 (y - V)
/// - mul 5: `U * (2 - t)`      -> |P| <= 16, |Q| <= 18 -> prod <= 288,  |R| <= 32 (y + V)
/// - mul 6: `x * y`            -> |P| <= 16, |Q| <= 16 -> prod <= 256,  |R| <= 16
pub const MAX_PROD_LIMB: i128 = 32 * 16; // 512
pub const MAX_TARGET_LIMB: i128 = 32; // |y + V| on mul 5

/// Exact maximum weight `(k + 1) + 19 * (50 - k)` for limb `k` in folded mod (2^255 - 19) convolution.
pub const fn conv_weight(k: usize) -> i128 {
    ((k as i128) + 1) + 19 * ((N_LIMBS_FQ as i128) - 1 - (k as i128))
}

/// Exact maximum `|T_m|` for triplet `m in 0..17`.
pub const fn max_triplet_conv(m: usize) -> i128 {
    let k0 = 3 * m;
    let s0 = conv_weight(k0) * MAX_PROD_LIMB;
    let s1 = conv_weight(k0 + 1) * MAX_PROD_LIMB;
    let s2 = conv_weight(k0 + 2) * MAX_PROD_LIMB;
    s0 + 32 * s1 + 1024 * s2
}

/// Worst-case `|T_0|` (largest of all 17 triplets).
pub const MAX_T0: i128 = max_triplet_conv(0); // 495_496_704

/// Maximum honest carry magnitude needed at `m = 0`:
/// `(|T_0| + 19 * |c_16| + |R_triplet|) / 32768`.
pub const MAX_HONEST_CARRY_0: i128 =
    (MAX_T0 + 19 * CARRY_ABS_MAX + MAX_TARGET_LIMB * TRIPLET_WEIGHT_SUM) / TRIPLET_BASE + 1;

/// Worst-case ADVERSARIAL magnitude of `T_0 + 19 * c_16 - R_triplet_0 - 32768 * c_0`:
pub const MAX_ADVERSARIAL_MUL_LHS: i128 =
    MAX_T0 + 19 * CARRY_ABS_MAX + MAX_TARGET_LIMB * TRIPLET_WEIGHT_SUM + TRIPLET_BASE * CARRY_ABS_MAX;

/// Canonical reduction (`is_final_x_lo/hi`, `is_final_y`):
/// Per limb: `x_l in [-16, 15]`, `q_neg * q_l in [0, 31]`, `-xc_l in [-31, 0]` => `[-47, +46]`.
pub const MAX_CANON_TRIPLET: i128 = 47 * TRIPLET_WEIGHT_SUM + 1; // 49_680
pub const MAX_ADVERSARIAL_CANON_LHS: i128 = MAX_CANON_TRIPLET + TRIPLET_BASE; // 82_448

/// Strict `< q` non-zero gap value: `S_gap + (1 - b_0)` where `S_gap = sum_{l=1..50} (31 - xc[l])`.
pub const MAX_NZ_VAL: i128 = 50 * 31 + 1; // 1_551

/// One-hot digit selector sum: `any_nz = sum_{j=1..8} (pos_j + neg_j)`.
pub const MAX_ANY_NZ: i128 = 16;

/// Digit recoding equation: `nib[0] + dc - d_k - 16 * dc_next`.
/// `nib[0] in [0, 15]`, `dc in [0, 1]`, `d_k in [-8, +8]`, `dc_next in [0, 1]`.
pub const MAX_DIGIT_EQ_ABS: i128 = 15 + 1 + 8 + 16; // 40

/// SHA-512 16-bit limb accumulators (all non-negative limbs <= 65535, carries <= 7):
/// - `sha_sched`: `ss_w (<= 2*65535) + w7 + w16 + cw_prev (<= 3) - w - 2^16 * cw`
/// - `sha_rounda`: `e4 + s1e + ch + k + w + s0a_maj (<= 2*65535) + ca_prev (<= 7) - a - 2^16 * ca`
pub const SHA_LIMB_MAX: i128 = 65_535;
pub const SHA_CARRY_MAX: i128 = 7;
pub const MAX_SHA_ACCUM_ABS: i128 = 7 * SHA_LIMB_MAX + SHA_CARRY_MAX + (1i128 << 16) * SHA_CARRY_MAX;

// Compile-time assertions proving ZERO M31 wrap-around and sufficient carry bit-width!
const _: () = {
    // 1. Every honest carry fits strictly inside signed 15-bit [-16384, +16383]
    assert!(MAX_HONEST_CARRY_0 <= CARRY_MAX);

    // 2. Adversarial mul LHS is strictly less than P (in fact < P / 2!)
    assert!(MAX_ADVERSARIAL_MUL_LHS < P_I128);
    assert!(MAX_ADVERSARIAL_MUL_LHS * 2 < P_I128);

    // 3. Canonical reduction carries strictly in {-1, 0, +1} (|D_m| < 2 * 32768)
    assert!(MAX_CANON_TRIPLET < 2 * TRIPLET_BASE);
    assert!(MAX_ADVERSARIAL_CANON_LHS < P_I128);

    // 4. Strict `< q` check `nz_val` cannot wrap M31
    assert!(MAX_NZ_VAL < P_I128);

    // 5. One-hot digit check `any_nz * (any_nz - 1)` cannot wrap M31
    assert!(MAX_ANY_NZ * (MAX_ANY_NZ - 1) < P_I128);

    // 6. Digit recoding equation cannot wrap M31
    assert!(MAX_DIGIT_EQ_ABS < P_I128);

    // 7. u_cmp = 12 - xc[0] + 32 * b_0 cannot wrap M31 (in [-19, +44])
    assert!(12 + 32 < P_I128);

    // 8. SHA-512 limb accumulators cannot wrap M31
    assert!(MAX_SHA_ACCUM_ABS < P_I128);
};
