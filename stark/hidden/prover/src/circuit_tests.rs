//! Step 3 direct trace tests:
//! 1. RFC 8032 test vectors, SEP-0005 vector 1, and 1,000 random seeds matching `ed25519-dalek`
//!    and satisfying all 2,135 constraints (blinded and unblinded).
//! 2. All Step 3 forged witnesses (every single one rejected under `ConstraintMask::ALL`).
//! 3. Constraint-removal test across all 18 constraint groups: disabling any single group allows
//!    at least one forged witness to pass.

use ed25519_dalek::SigningKey;
use pq_recovery_core::decode_stellar_secret_seed;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha512};
use stark_hidden_air::constraints::{
    AirField, ConstraintMask, ConstraintSink, N_CONSTRAINTS, PublicKeyUnpacked, TraceView,
    evaluate_all_constraints,
};
use stark_hidden_air::generate_public_columns_natural;
use stark_hidden_air::params::*;
use stark_hidden_air::sha512_consts::SHA512_IV;
use stark_hidden_air::table_data::unpack_fq_51x5;
use stwo::core::fields::m31::{BaseField, P};

use crate::trace_gen::{
    Fq, apply_blinding, fill_ed25519_rows, fill_sha_aux_columns, generate_trace,
    generate_trace_from_sha_inputs, i64_to_m31,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct M31Air(BaseField);

impl core::ops::Add for M31Air {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}
impl core::ops::Sub for M31Air {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}
impl core::ops::Mul for M31Air {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}
impl core::ops::Neg for M31Air {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl AirField for M31Air {
    #[inline(always)]
    fn zero() -> Self {
        Self(BaseField::from_u32_unchecked(0))
    }
    #[inline(always)]
    fn one() -> Self {
        Self(BaseField::from_u32_unchecked(1))
    }
    #[inline(always)]
    fn from_u32(v: u32) -> Self {
        Self(BaseField::from_u32_unchecked(v))
    }
    #[inline(always)]
    fn mul_m31(self, c: u32) -> Self {
        Self(self.0 * BaseField::from_u32_unchecked(c))
    }
}

struct RowView<'a> {
    pub_cols: &'a [Vec<u32>],
    trace: &'a [Vec<u32>],
    row: usize,
}

impl<'a> RowView<'a> {
    #[inline(always)]
    fn at(&self, col: usize, offset: isize) -> M31Air {
        let r = ((self.row as isize + offset).rem_euclid(N_ROWS as isize)) as usize;
        M31Air(BaseField::from_u32_unchecked(self.trace[col][r]))
    }
}

impl<'a> TraceView<M31Air> for RowView<'a> {
    #[inline(always)]
    fn cur(&self, col: usize) -> M31Air {
        M31Air(BaseField::from_u32_unchecked(self.trace[col][self.row]))
    }
    #[inline(always)]
    fn prev1(&self, col: usize) -> M31Air {
        self.at(col, -1)
    }
    #[inline(always)]
    fn prev2(&self, col: usize) -> M31Air {
        self.at(col, -2)
    }
    #[inline(always)]
    fn prev3(&self, col: usize) -> M31Air {
        self.at(col, -3)
    }
    #[inline(always)]
    fn prev4(&self, col: usize) -> M31Air {
        self.at(col, -4)
    }
    #[inline(always)]
    fn prev7(&self, col: usize) -> M31Air {
        self.at(col, -7)
    }
    #[inline(always)]
    fn prev15(&self, col: usize) -> M31Air {
        self.at(col, -15)
    }
    #[inline(always)]
    fn prev16(&self, col: usize) -> M31Air {
        self.at(col, -16)
    }
    #[inline(always)]
    fn pub_col(&self, idx: usize) -> M31Air {
        M31Air(BaseField::from_u32_unchecked(self.pub_cols[idx][self.row]))
    }
}

struct CheckingSink {
    count: usize,
    first_fail: Option<usize>,
}

impl ConstraintSink<M31Air> for CheckingSink {
    #[inline(always)]
    fn add(&mut self, val: M31Air) {
        if val.0.0 != 0 && self.first_fail.is_none() {
            self.first_fail = Some(self.count);
        }
        self.count += 1;
    }
}

/// Evaluate all constraints across all 1,024 rows directly over M31.
/// Returns `Ok(())` if every constraint is zero on every row, or `Err((row, constraint_idx))`.
pub fn check_trace_constraints(
    pub_cols: &[Vec<u32>],
    trace: &[Vec<u32>],
    pubkey: &[u8; 32],
    mask: ConstraintMask,
) -> Result<(), (usize, usize)> {
    let pk = PublicKeyUnpacked::from_pubkey(pubkey).ok_or((ROW_FINAL_Y, 0))?;
    for row in 0..N_ROWS {
        let view = RowView { pub_cols, trace, row };
        let mut sink = CheckingSink { count: 0, first_fail: None };
        evaluate_all_constraints(&view, &pk, &mask, &mut sink);
        if mask == ConstraintMask::ALL {
            assert_eq!(sink.count, N_CONSTRAINTS, "N_CONSTRAINTS mismatch");
        }
        if let Some(c_idx) = sink.first_fail {
            return Err((row, c_idx));
        }
    }
    Ok(())
}

// RFC 8032 Section 7.1 test vector secret seeds (public test vectors).
const RFC_8032_SEEDS: [&str; 5] = [
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
];

// Public SEP-0005 Test Vector 1 (not a real key).
const SEP_0005_SEED_STRKEY: &str = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";

#[test]
fn test_honest_rfc8032_sep0005_and_1000_random_seeds() {
    let pub_cols = generate_public_columns_natural();

    // 1. All 5 RFC 8032 vectors (blinded)
    for (idx, seed_hex) in RFC_8032_SEEDS.iter().enumerate() {
        let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
        let expected_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let (trace, derived_pk) = generate_trace(&seed, true);
        assert_eq!(derived_pk, expected_pk, "RFC 8032 vector {idx} pubkey mismatch");
        check_trace_constraints(&pub_cols, &trace, &expected_pk, ConstraintMask::ALL)
            .unwrap_or_else(|(r, c)| panic!("RFC 8032 vector {idx} failed at row {r}, constraint {c}"));
    }

    // 2. SEP-0005 Test Vector 1 (blinded)
    let sep_seed = decode_stellar_secret_seed(SEP_0005_SEED_STRKEY).unwrap();
    let sep_expected = SigningKey::from_bytes(&sep_seed).verifying_key().to_bytes();
    let (sep_trace, sep_pk) = generate_trace(&sep_seed, true);
    assert_eq!(sep_pk, sep_expected, "SEP-0005 pubkey mismatch");
    check_trace_constraints(&pub_cols, &sep_trace, &sep_expected, ConstraintMask::ALL)
        .expect("SEP-0005 vector must satisfy all constraints");

    // 3. 1,000 random seeds: verify pubkey parity with ed25519-dalek on all 1,000,
    // and check full trace constraints on all 1,000!
    let mut rng = StdRng::seed_from_u64(0xD0A0_2026_1000);
    for i in 0..1000 {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let expected_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let (trace, derived_pk) = generate_trace(&seed, i < 20); // blind first 20 + verify all 1000
        assert_eq!(derived_pk, expected_pk, "random seed {i} pubkey mismatch vs ed25519-dalek");
        check_trace_constraints(&pub_cols, &trace, &expected_pk, ConstraintMask::ALL)
            .unwrap_or_else(|(r, c)| panic!("random seed {i} failed at row {r}, constraint {c}"));
    }
}

/// Add Ed25519 group order `L = 2^252 + 27742317777372353535851937790883648493` to a 32-byte LE scalar.
/// Returns `Some(s + L)` if `s + L < 2^255` (fits in 255 bits!).
fn add_ed25519_order_l(scalar: &[u8; 32]) -> Option<[u8; 32]> {
    // L in little-endian bytes (RFC 8032):
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = scalar[i] as u16 + L_LE[i] as u16 + carry;
        out[i] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    if carry == 0 && (out[31] & 0x80) == 0 {
        Some(out)
    } else {
        None
    }
}

fn clamp_scalar(seed: &[u8; 32]) -> [u8; 32] {
    let h = Sha512::digest(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&h[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

/// Build a forged trace that satisfies ALL constraints EXCEPT the specified attack/group.
fn build_named_attack(name: &str, seed: &[u8; 32]) -> (Vec<Vec<u32>>, [u8; 32]) {
    let (honest_trace, honest_pk) = generate_trace(seed, false);
    match name {
        // --- Step 3 explicit forged witnesses ---
        "wrong_seed" => {
            let mut other = *seed;
            other[0] ^= 1;
            let (tr, _) = generate_trace(&other, false);
            (tr, honest_pk)
        }
        "seed_of_another_account" => {
            let other: [u8; 32] = hex::decode(RFC_8032_SEEDS[1]).unwrap().try_into().unwrap();
            let (tr, _) = generate_trace(&other, false);
            (tr, honest_pk)
        }
        "flipped_sign_bit" => {
            let mut pk = honest_pk;
            pk[31] ^= 0x80;
            (honest_trace, pk)
        }
        "scalar_plus_L" => {
            // Find a seed whose clamped scalar s satisfies s + L < 2^255 (fits in 255 bits and yields same pubkey!)
            let mut chosen = *seed;
            let mut s_plus_l = None;
            for bump in 0u8..=255 {
                chosen[31] = bump;
                let s = clamp_scalar(&chosen);
                if let Some(sl) = add_ed25519_order_l(&s) {
                    s_plus_l = Some(sl);
                    break;
                }
            }
            let sl = s_plus_l.expect("must find scalar with s + L < 2^255");
            let pk = SigningKey::from_bytes(&chosen).verifying_key().to_bytes();
            let (mut tr, _) = generate_trace(&chosen, false);
            // Replace sc[0..16] on row 87 and all Ed25519 rows with s + L (gives SAME pubkey, violates clamp_capture!)
            let sc_sl: [u32; 16] =
                core::array::from_fn(|i| u16::from_be_bytes([sl[2 * i], sl[2 * i + 1]]) as u32);
            for i in 0..16 {
                tr[COL_SC + i][87] = sc_sl[i];
            }
            // Re-unpack nibbles on row 87 for sc_sl[0]
            let sc0 = sc_sl[0];
            let nibs = [(sc0 >> 8) & 0xF, (sc0 >> 12) & 0xF, sc0 & 0xF, (sc0 >> 4) & 0xF];
            for n in 0..4 {
                tr[COL_NIB + n][87] = nibs[n];
                for b in 0..4 {
                    tr[COL_NIB_BITS + n * 4 + b][87] = (nibs[n] >> b) & 1;
                }
            }
            let pk2 = fill_ed25519_rows(&mut tr, sc_sl, sl);
            assert_eq!(pk2, pk, "scalar + L must derive the exact same Ed25519 public key");
            fill_sha_aux_columns(&mut tr);
            (tr, pk)
        }
        "x_plus_q" => {
            // Keep honest trace except claim xc = x + q on final_x_lo/hi (impossible < q, violates final_canon)
            let mut tr = honest_trace;
            // Construct a non-canonical x_canon >= q on row 856-857 (all 31s -> 2^255 - 1 >= q)
            for l in 0..27 {
                tr[COL_REG_V + l][ROW_FINAL_X_LO] = 31;
                for b in 0..5 {
                    tr[l * 5 + b][ROW_FINAL_X_LO] = 1;
                }
            }
            for l in 0..24 {
                tr[COL_REG_V + 27 + l][ROW_FINAL_X_HI] = 31;
                for b in 0..5 {
                    tr[l * 5 + b][ROW_FINAL_X_HI] = 1;
                }
            }
            tr[140][ROW_FINAL_X_LO] = 1; // b0 = 1
            tr[COL_B0_HOLD][ROW_FINAL_X_LO] = 1;
            tr[COL_B0_HOLD][ROW_FINAL_X_HI] = 1;
            tr[COL_S_GAP_LO][ROW_FINAL_X_LO] = 0;
            tr[COL_S_GAP_LO][ROW_FINAL_X_HI] = 0;
            fill_sha_aux_columns(&mut tr);
            (tr, honest_pk)
        }
        "y_plus_q" => {
            // Public key with y >= q = 2^255 - 19 (all 0xFF except top sign bit)
            let mut bad_pk = [0xFFu8; 32];
            bad_pk[31] = 0x7F; // 2^255 - 1 >= q
            (honest_trace, bad_pk)
        }
        "zero_table_entries_selected" => {
            // On a window where digit != 0 (find first non-zero window), zero all pos/neg
            let mut tr = honest_trace;
            let mut target_w = 0;
            for k in 0..ED_N_WINDOWS {
                let r = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
                if (0..8).any(|j| tr[COL_POS + j][r] == 1 || tr[COL_NEG + j][r] == 1) {
                    target_w = k;
                    break;
                }
            }
            let r0 = ED_START_ROW + target_w * ED_ROWS_PER_WINDOW;
            for p in 0..=5 {
                for j in 0..8 {
                    tr[COL_POS + j][r0 + p] = 0;
                    tr[COL_NEG + j][r0 + p] = 0;
                }
            }
            (tr, honest_pk)
        }
        "two_table_entries_selected" => {
            // Select two entries simultaneously (pos[0] = 1 and pos[1] = 1) on window 1
            let mut tr = honest_trace;
            let r0 = ED_START_ROW + ED_ROWS_PER_WINDOW;
            for p in 0..=5 {
                tr[COL_POS][r0 + p] = 1;
                tr[COL_POS + 1][r0 + p] = 1;
            }
            (tr, honest_pk)
        }
        "wrong_digit_sign" => {
            // Swap pos[j] <-> neg[j] on the first non-zero window
            let mut tr = honest_trace;
            for k in 0..ED_N_WINDOWS {
                let r0 = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
                if (0..8).any(|j| tr[COL_POS + j][r0] == 1 || tr[COL_NEG + j][r0] == 1) {
                    for p in 0..=5 {
                        for j in 0..8 {
                            let tmp = tr[COL_POS + j][r0 + p];
                            tr[COL_POS + j][r0 + p] = tr[COL_NEG + j][r0 + p];
                            tr[COL_NEG + j][r0 + p] = tmp;
                        }
                    }
                    break;
                }
            }
            (tr, honest_pk)
        }
        "dropped_carry" => {
            // Flip dc_next (dropped digit carry) on first window where dc_next == 1
            let mut tr = honest_trace;
            for k in 0..ED_N_WINDOWS {
                let r0 = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
                if tr[COL_DC_NEXT][r0] == 1 {
                    for p in 0..ED_ROWS_PER_WINDOW {
                        tr[COL_DC_NEXT][r0 + p] = 0;
                    }
                    break;
                }
            }
            (tr, honest_pk)
        }
        "quotient_off_by_one" => {
            // Perturb c_wrap (cyclic mod-q quotient c_16) by +1 on window 2, mul 1
            let mut tr = honest_trace;
            let r_lo = ED_START_ROW + 2 * ED_ROWS_PER_WINDOW;
            tr[COL_C_WRAP][r_lo] = (tr[COL_C_WRAP][r_lo] + 1) % P;
            tr[COL_C_WRAP][r_lo + 1] = tr[COL_C_WRAP][r_lo];
            (tr, honest_pk)
        }
        "skipped_step" => {
            // Skip window 5: copy window 4's final (x, y, t) directly to window 6's start
            let mut tr = honest_trace;
            let r_src = ED_START_ROW + 4 * ED_ROWS_PER_WINDOW + 11;
            let r_dst = ED_START_ROW + 6 * ED_ROWS_PER_WINDOW;
            for l in 0..51 {
                tr[COL_REG_X + l][r_dst] = tr[COL_REG_X + l][r_src];
                tr[COL_REG_Y + l][r_dst] = tr[COL_REG_Y + l][r_src];
                tr[COL_REG_T + l][r_dst] = tr[COL_REG_T + l][r_src];
            }
            (tr, honest_pk)
        }
        "repeated_step" => {
            // Repeat window 3's table selection & computation in window 4
            let mut tr = honest_trace;
            let r3 = ED_START_ROW + 3 * ED_ROWS_PER_WINDOW;
            let r4 = ED_START_ROW + 4 * ED_ROWS_PER_WINDOW;
            for p in 0..=5 {
                for j in 0..8 {
                    tr[COL_POS + j][r4 + p] = tr[COL_POS + j][r3 + p];
                    tr[COL_NEG + j][r4 + p] = tr[COL_NEG + j][r3 + p];
                }
                for l in 0..51 {
                    tr[COL_REG_U + l][r4 + p] = tr[COL_REG_U + l][r3 + p];
                }
            }
            (tr, honest_pk)
        }
        "wrong_starting_point" => {
            // Start at (x, y, t) = (0, -1, 0) instead of neutral (0, 1, 0) on row 88
            let mut tr = honest_trace;
            tr[COL_REG_Y][ED_START_ROW] = i64_to_m31(-1);
            (tr, honest_pk)
        }
        "changed_padding_word" => {
            // Honest SHA-512 over a modified padding word W[4] != 0x8000...0 -> violates ONLY sha_pad!
            let mut w = [0u64; 80];
            for i in 0..4 {
                w[i] = u64::from_be_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            w[4] = 0x8000_0000_0000_0001u64; // bad padding!
            w[15] = 256u64;
            generate_trace_from_sha_inputs(SHA512_IV, &mut w, true)
        }

        // --- Targeted single-group witnesses for the 18-group constraint-removal test ---
        "only_sha_bool" => {
            // On row 85 (fin1, H2): a_bits is checked by sha_bool and sha_link, NEVER by rounda/rounde/clamp!
            let mut tr2 = honest_trace;
            let r_fin = 85;
            // Replace (b_j, b_{j+1}) with (b_j + 2, 0) preserving b_j + 2*b_{j+1}, violating ONLY sha_bool!
            for j in 0..15 {
                if tr2[COL_A_BITS + j + 1][r_fin] == 1 {
                    tr2[COL_A_BITS + j][r_fin] += 2;
                    tr2[COL_A_BITS + j + 1][r_fin] = 0;
                    break;
                }
            }
            fill_sha_aux_columns(&mut tr2);
            (tr2, honest_pk)
        }
        "only_sha_carrybool" => {
            // On row 84 (fin0): replace ca carry bits (b0, b1) -> (b0 + 2, b1 - 1) preserving packed carry!
            // Find any active SHA row where a carry bit b1 == 1 (or set b0=2, b1=P-1+b1 so b0+2*b1 unchanged)
            let mut tr = honest_trace;
            let r = 84;
            let b0 = tr[COL_CA][r];
            let b1 = tr[COL_CA + 1][r];
            // Replace (b0, b1) -> (b0 + 2, b1 - 1 mod P): packed value (b0+2) + 2*(b1-1) == b0 + 2*b1 mod P!
            tr[COL_CA][r] = (b0 + 2) % P;
            tr[COL_CA + 1][r] = (b1 + P - 1) % P;
            (tr, honest_pk)
        }
        "only_sha_link" => {
            // On row 85 (fin1, H2): flip bit 0 of a_bits without updating al[0] (H2's a_bits aren't used anywhere else!)
            let mut tr = honest_trace;
            tr[COL_A_BITS][85] ^= 1;
            fill_sha_aux_columns(&mut tr);
            (tr, honest_pk)
        }
        "only_sha_init" => {
            // Honest SHA-512 with wrong initial IV -> violates ONLY sha_init!
            let mut bad_iv = SHA512_IV;
            bad_iv[0] ^= 1;
            let mut w = [0u64; 80];
            for i in 0..4 {
                w[i] = u64::from_be_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            w[4] = 0x8000_0000_0000_0000u64;
            w[15] = 256u64;
            generate_trace_from_sha_inputs(bad_iv, &mut w, true)
        }
        "only_sha_aux" => {
            // Perturb s0a_maj[0] on blinding row 900 -> violates ONLY sha_aux!
            let mut tr = honest_trace;
            tr[COL_S0A_MAJ][900] = (tr[COL_S0A_MAJ][900] + 1) % P;
            (tr, honest_pk)
        }
        "only_sha_sched" => {
            // Honest SHA-512 rounds with a forged W[20] (compute_sched=false) -> violates ONLY sha_sched!
            let mut w = [0u64; 80];
            for i in 0..4 {
                w[i] = u64::from_be_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            w[4] = 0x8000_0000_0000_0000u64;
            w[15] = 256u64;
            // Compute honest schedule first, then tamper w[20]
            let _ = generate_trace_from_sha_inputs(SHA512_IV, &mut w, true);
            w[20] ^= 1;
            generate_trace_from_sha_inputs(SHA512_IV, &mut w, false)
        }
        "only_sha_rounda" => {
            // Tamper a_word on round 0 (row 4) while keeping e, w, link, bool, aux, final valid -> violates ONLY sha_rounda!
            // Actually simplest: flip carry ca_bits[3] (top limb carry out, unused by next limb!) on row 4!
            let mut tr = honest_trace;
            tr[COL_CA + 3 * 3][4] ^= 1;
            (tr, honest_pk)
        }
        "only_sha_rounde" => {
            // Flip top-limb carry ce_bits[3] on row 4 (unused by next limb!) -> violates ONLY sha_rounde!
            let mut tr = honest_trace;
            tr[COL_CE + 3 * 3][4] ^= 1;
            (tr, honest_pk)
        }
        "only_sha_final" => {
            // Flip top-limb carry ca_bits[3] on row 84 (fin0) -> violates ONLY sha_final!
            let mut tr = honest_trace;
            tr[COL_CA + 3 * 3][84] ^= 1;
            (tr, honest_pk)
        }
        "only_scalar_shift" => {
            // Tamper sc[15] on row 135 (is_sc_shift row) or sc[0] hold on row 89:
            // Even cleaner: flip sc[1] on row 89..855 (Wait: sc[1] is used later).
            // Simplest: on row 855 (last row of Ed25519, is_sc_hold=1, sc never read again!), tamper sc[0]!
            let mut tr = honest_trace;
            tr[COL_SC][ED_END_ROW] = (tr[COL_SC][ED_END_ROW] + 1) % P;
            (tr, honest_pk)
        }
        "only_digit_recode" => {
            // On window 63 (last window, row 844): tamper dc on row 844 (only checked by digit_recode!)
            let mut tr = honest_trace;
            let r_last = ED_START_ROW + (ED_N_WINDOWS - 1) * ED_ROWS_PER_WINDOW;
            tr[COL_DC][r_last] ^= 1;
            (tr, honest_pk)
        }
        "only_table_select" => {
            // On window 0, phase 0 (row 88): t == 0, so C = t * U = 0 regardless of U!
            // Perturbing U[0] by +1 on rows 88 & 89 keeps mul 1 (0 * U == 0) satisfied, violating ONLY table_select!
            let mut tr = honest_trace;
            tr[COL_REG_U][ED_START_ROW] = (tr[COL_REG_U][ED_START_ROW] + 1) % P;
            tr[COL_REG_U][ED_START_ROW + 1] = tr[COL_REG_U][ED_START_ROW];
            (tr, honest_pk)
        }
        "only_ed_bit_range" => {
            // On row 88 (mul1_lo): replace out_bits (b0, b1) -> (b0 + 2, b1 - 1 mod P) preserving packed V[0] -> violates ONLY ed_bit_range!
            let mut tr = honest_trace;
            let r = ED_START_ROW;
            tr[0][r] = (tr[0][r] + 2) % P;
            tr[1][r] = (tr[1][r] + P - 1) % P;
            fill_sha_aux_columns(&mut tr);
            (tr, honest_pk)
        }
        "only_ed_mul" => {
            // On row 88-89 (mul 1 of window 0): tamper c_wrap by +1 (still consistent across 88-89, violates ONLY ed_mul!)
            let mut tr = honest_trace;
            tr[COL_C_WRAP][ED_START_ROW] = (tr[COL_C_WRAP][ED_START_ROW] + 1) % P;
            tr[COL_C_WRAP][ED_START_ROW + 1] = tr[COL_C_WRAP][ED_START_ROW];
            (tr, honest_pk)
        }
        "only_ed_state_flow" => {
            // On row 855 (last mul6_hi): overwrite t[0] on row 855? No, t[0] is checked by ed_mul.
            // Simplest: on row 858 (is_final_y), perturb x[0] on row 856? Wait: x[0] is checked by final_canon.
            // On row 88 (is_win0_start): start at wrong point? That breaks mul 1..6.
            // Even cleaner: on row 88+10 = 98 (phase 10, mul6_lo): U is held on phase 9, copied to y on phase 10.
            // On row 88+6 = 94 (phase 6): V is held from phase 5; unused on phase 10 -> actually on row 855 (phase 11 of window 63),
            // x is held from 854, then used on 856. What about row 857 (is_final_x_hi): y is held from 856, then used on 858.
            // What about window 0, phase 0 (row 88): t is initialized to 0. If we instead forge a valid full scalar-mul trace
            // starting from a DIFFERENT point P_0 != (0, 1) (e.g. P_0 = B) so every mul/bit_range/final_canon passes for pk' = pk + B!
            // That violates ONLY ed_state_flow (the is_win0_start neutral check)!!
            let mut tr = honest_trace;
            // Construct valid Ed25519 run starting at (0, -1, 0) (order-2 point on curve! -0^2 + (-1)^2 = 1!):
            // Adding (0, -1) to final point negates y: (x, -y) which is STILL on curve!
            // Even simpler: compute honest trace with initial point (0, -1, 0) -> every single mul, digit, bit_range, and final_canon
            // is 100% valid for the resulting point (x, -y) -> violates ONLY ed_state_flow (y[0] == 1 at win0_start)!
            let mut sc_init = [0u32; 16];
            for i in 0..16 {
                sc_init[i] = tr[COL_SC + i][87];
            }
            let scalar = clamp_scalar(seed);
            let pk_shifted = fill_ed25519_rows_from_start(&mut tr, sc_init, scalar, Fq::ZERO, Fq::ZERO.sub(Fq::ONE), Fq::ZERO);
            fill_sha_aux_columns(&mut tr);
            (tr, pk_shifted)
        }
        other => panic!("unknown attack: {other}"),
    }
}

/// Helper used by `only_ed_state_flow` to build a completely valid Ed25519 trace starting from a
/// non-neutral point `(init_x, init_y, init_t)` so every constraint EXCEPT `ed_state_flow` passes.
fn fill_ed25519_rows_from_start(
    cols: &mut [Vec<u32>],
    sc_init: [u32; 16],
    scalar: [u8; 32],
    init_x: Fq,
    init_y: Fq,
    init_t: Fq,
) -> [u8; 32] {
    use stark_hidden_air::bounds::CARRY_BIAS;
    use stark_hidden_air::table_data::{
        BASEPOINT_TABLE, TABLE_N_MULTIPLES, TABLE_POINT_BYTES, unpack_fq_51x5_balanced,
    };
    use crate::trace_gen::compute_mul_carries;

    let mut sc_cur = sc_init;
    let mut nib_cur = [
        cols[COL_NIB][87],
        cols[COL_NIB + 1][87],
        cols[COL_NIB + 2][87],
        cols[COL_NIB + 3][87],
    ];
    let mut acc_x = init_x;
    let mut acc_y = init_y;
    let mut acc_t = init_t;
    let mut dc = 0i32;

    let write_reg = |cols: &mut [Vec<u32>], base: usize, row: usize, vals: &[i64; 51]| {
        for l in 0..51 {
            cols[base + l][row] = i64_to_m31(vals[l]);
        }
    };
    let write_out = |cols: &mut [Vec<u32>], row: usize, vals: &[i8], cnt: usize| {
        for l in 0..cnt {
            let u = (vals[l] + 16) as u32;
            for b in 0..5 {
                cols[l * 5 + b][row] = (u >> b) & 1;
            }
        }
    };
    let write_carries = |cols: &mut [Vec<u32>], row: usize, carries: &[i64]| {
        for (idx, &c) in carries.iter().enumerate() {
            let u = (c + CARRY_BIAS as i64) as u32;
            for b in 0..15 {
                cols[carry_bit_col(idx * 15 + b)][row] = (u >> b) & 1;
            }
        }
    };

    for k in 0..ED_N_WINDOWS {
        let base = ED_START_ROW + k * ED_ROWS_PER_WINDOW;
        if k % 4 != 0 {
            nib_cur = [nib_cur[1], nib_cur[2], nib_cur[3], 0];
        }
        let u_k = nib_cur[0] as i32;
        let val = u_k + dc;
        let (d_k, dc_next) = if k == ED_N_WINDOWS - 1 {
            (val, 0)
        } else if val <= 7 {
            (val, 0)
        } else {
            (val - 16, 1)
        };
        let mut pos = [0u32; 8];
        let mut neg = [0u32; 8];
        if d_k > 0 {
            pos[(d_k - 1) as usize] = 1;
        } else if d_k < 0 {
            neg[((-d_k) - 1) as usize] = 1;
        }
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
                let mut nt = [0i8; 51];
                for l in 0..51 {
                    nt[l] = -t2d[l];
                }
                (nt, ypx, ymx)
            }
        };
        let x_bal = acc_x.to_balanced();
        let y_bal = acc_y.to_balanced();
        let t_bal = acc_t.to_balanced();
        let fq_c = acc_t.mul(Fq::from_balanced(&u_t2_bal));
        let fq_a = acc_y.sub(acc_x).mul(Fq::from_balanced(&u_ymx_bal));
        let fq_b = acc_y.add(acc_x).mul(Fq::from_balanced(&u_ypx_bal));
        let fq_two = Fq::ONE.add(Fq::ONE);
        let fq_x_new = fq_b.sub(fq_a).mul(fq_two.add(fq_c).inv());
        let fq_y_new = fq_b.add(fq_a).mul(fq_two.sub(fq_c).inv());
        let fq_t_new = fq_x_new.mul(fq_y_new);

        let c_bal = fq_c.to_balanced();
        let a_bal = fq_a.to_balanced();
        let b_bal = fq_b.to_balanced();
        let x_new_bal = fq_x_new.to_balanced();
        let y_new_bal = fq_y_new.to_balanced();
        let t_new_bal = fq_t_new.to_balanced();
        let to64 = |a: &[i8; 51]| -> [i64; 51] { core::array::from_fn(|l| a[l] as i64) };
        let (xi, yi, ti) = (to64(&x_bal), to64(&y_bal), to64(&t_bal));
        let (ci, ai, bi) = (to64(&c_bal), to64(&a_bal), to64(&b_bal));
        let (xni, yni, tni) = (to64(&x_new_bal), to64(&y_new_bal), to64(&t_new_bal));
        let (ut2i, uymxi, uypxi) = (to64(&u_t2_bal), to64(&u_ymx_bal), to64(&u_ypx_bal));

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
        let mul_pair = |cols: &mut [Vec<u32>], r_lo: usize, p_in: &[i64; 51], q_in: &[i64; 51], r_eq: &[i64; 51], ob: &[i8; 51]| {
            let cs = compute_mul_carries(p_in, q_in, r_eq);
            write_out(cols, r_lo, &ob[0..27], 27);
            write_out(cols, r_lo + 1, &ob[27..51], 24);
            write_carries(cols, r_lo, &cs[0..9]);
            write_carries(cols, r_lo + 1, &cs[9..17]);
            cols[COL_C_LINK][r_lo] = i64_to_m31(cs[8]);
            cols[COL_C_WRAP][r_lo] = i64_to_m31(cs[16]);
            cols[COL_C_WRAP][r_lo + 1] = i64_to_m31(cs[16]);
        };
        for p in 0..=1 {
            write_reg(cols, COL_REG_X, base + p, &xi);
            write_reg(cols, COL_REG_Y, base + p, &yi);
            write_reg(cols, COL_REG_T, base + p, &ti);
            write_reg(cols, COL_REG_U, base + p, &ut2i);
            write_reg(cols, COL_REG_V, base + p, &ci);
        }
        mul_pair(cols, base, &ti, &ut2i, &ci, &c_bal);
        let ymx_op: [i64; 51] = core::array::from_fn(|l| yi[l] - xi[l]);
        for p in 2..=3 {
            write_reg(cols, COL_REG_X, base + p, &xi);
            write_reg(cols, COL_REG_Y, base + p, &yi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &uymxi);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        mul_pair(cols, base + 2, &ymx_op, &uymxi, &ai, &a_bal);
        let xpy_op: [i64; 51] = core::array::from_fn(|l| xi[l] + yi[l]);
        for p in 4..=5 {
            write_reg(cols, COL_REG_X, base + p, &xpy_op);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &uypxi);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        mul_pair(cols, base + 4, &xpy_op, &uypxi, &bi, &b_bal);
        let tpc: [i64; 51] = core::array::from_fn(|l| if l == 0 { 2 + ci[0] } else { ci[l] });
        let bma: [i64; 51] = core::array::from_fn(|l| bi[l] - ai[l]);
        for p in 6..=7 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        mul_pair(cols, base + 6, &xni, &tpc, &bma, &x_new_bal);
        let tmc: [i64; 51] = core::array::from_fn(|l| if l == 0 { 2 - ci[0] } else { -ci[l] });
        let bpa: [i64; 51] = core::array::from_fn(|l| bi[l] + ai[l]);
        for p in 8..=9 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &bi);
            write_reg(cols, COL_REG_T, base + p, &ci);
            write_reg(cols, COL_REG_U, base + p, &yni);
            write_reg(cols, COL_REG_V, base + p, &ai);
        }
        mul_pair(cols, base + 8, &yni, &tmc, &bpa, &y_new_bal);
        for p in 10..=11 {
            write_reg(cols, COL_REG_X, base + p, &xni);
            write_reg(cols, COL_REG_Y, base + p, &yni);
            write_reg(cols, COL_REG_T, base + p, &tni);
        }
        mul_pair(cols, base + 10, &xni, &yni, &tni, &t_new_bal);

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
            let sc0 = sc_cur[0];
            let nibs = [(sc0 >> 8) & 0xF, (sc0 >> 12) & 0xF, sc0 & 0xF, (sc0 >> 4) & 0xF];
            for n in 0..4 {
                cols[COL_NIB + n][r_shift] = nibs[n];
                for b in 0..4 {
                    cols[COL_NIB_BITS + n * 4 + b][r_shift] = (nibs[n] >> b) & 1;
                }
            }
            nib_cur = nibs;
        }
        acc_x = fq_x_new;
        acc_y = fq_y_new;
        acc_t = fq_t_new;
        dc = dc_next;
    }

    let _ = scalar;
    let final_x_bal = acc_x.to_balanced();
    let final_y_bal = acc_y.to_balanced();
    let final_x_le = acc_x.to_le_bytes();
    let final_y_le = acc_y.to_le_bytes();
    let xc_limbs = unpack_fq_51x5(&final_x_le);
    let yc_limbs = unpack_fq_51x5(&final_y_le);
    let fxi: [i64; 51] = core::array::from_fn(|l| final_x_bal[l] as i64);
    let fyi: [i64; 51] = core::array::from_fn(|l| final_y_bal[l] as i64);

    let solve = |bal: &[i8; 51], canon: &[u8; 51]| -> (u32, [i32; 17]) {
        let q_trip = |m: usize| if m == 0 { 32749i64 } else { 32767i64 };
        for q_neg in [0u32, 1u32] {
            let mut c = [0i32; 17];
            let mut ok = true;
            let mut cin = 0i64;
            for m in 0..17 {
                let x_t = (bal[3 * m] as i64) + 32 * (bal[3 * m + 1] as i64) + 1024 * (bal[3 * m + 2] as i64);
                let xc_t = (canon[3 * m] as i64) + 32 * (canon[3 * m + 1] as i64) + 1024 * (canon[3 * m + 2] as i64);
                let val = x_t + (q_neg as i64) * q_trip(m) - xc_t + cin;
                if val % 32768 != 0 { ok = false; break; }
                let cm = val / 32768;
                if !(-1..=1).contains(&cm) { ok = false; break; }
                c[m] = cm as i32;
                cin = cm;
            }
            if ok && c[16] == 0 { return (q_neg, c); }
        }
        panic!("solve failed");
    };

    write_reg(cols, COL_REG_X, ROW_FINAL_X_LO, &fxi);
    write_reg(cols, COL_REG_Y, ROW_FINAL_X_LO, &fyi);
    for l in 0..27 {
        cols[COL_REG_V + l][ROW_FINAL_X_LO] = xc_limbs[l] as u32;
        for b in 0..5 { cols[l * 5 + b][ROW_FINAL_X_LO] = ((xc_limbs[l] >> b) & 1) as u32; }
    }
    let b0: u32 = if xc_limbs[0] >= 13 { 1 } else { 0 };
    let u_cmp: u32 = (12i32 - xc_limbs[0] as i32 + 32 * b0 as i32) as u32;
    for b in 0..5 { cols[135 + b][ROW_FINAL_X_LO] = (u_cmp >> b) & 1; }
    cols[140][ROW_FINAL_X_LO] = b0;
    let (q_neg_x, cx) = solve(&final_x_bal, &xc_limbs);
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

    write_reg(cols, COL_REG_X, ROW_FINAL_X_HI, &fxi);
    write_reg(cols, COL_REG_Y, ROW_FINAL_X_HI, &fyi);
    for l in 0..24 {
        cols[COL_REG_V + 27 + l][ROW_FINAL_X_HI] = xc_limbs[27 + l] as u32;
        for b in 0..5 { cols[l * 5 + b][ROW_FINAL_X_HI] = ((xc_limbs[27 + l] >> b) & 1) as u32; }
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
    cols[136][ROW_FINAL_X_HI] = BaseField::from_u32_unchecked(nz_val).inverse().0;

    write_reg(cols, COL_REG_Y, ROW_FINAL_Y, &fyi);
    let (q_neg_y, cy) = solve(&final_y_bal, &yc_limbs);
    for m in 0..17 {
        cols[2 * m][ROW_FINAL_Y] = if cy[m] > 0 { 1 } else { 0 };
        cols[2 * m + 1][ROW_FINAL_Y] = if cy[m] < 0 { 1 } else { 0 };
    }
    cols[34][ROW_FINAL_Y] = q_neg_y;

    let mut pk = final_y_le;
    pk[31] |= (final_x_le[0] & 1) << 7;
    pk
}

#[test]
fn test_all_step3_forged_witnesses_rejected() {
    let pub_cols = generate_public_columns_natural();
    let seed: [u8; 32] = hex::decode(RFC_8032_SEEDS[0]).unwrap().try_into().unwrap();

    let forged_cases = [
        "wrong_seed",
        "seed_of_another_account",
        "flipped_sign_bit",
        "scalar_plus_L",
        "x_plus_q",
        "y_plus_q",
        "zero_table_entries_selected",
        "two_table_entries_selected",
        "wrong_digit_sign",
        "dropped_carry",
        "quotient_off_by_one",
        "skipped_step",
        "repeated_step",
        "wrong_starting_point",
        "changed_padding_word",
    ];

    for case in forged_cases {
        let (tr, pk) = build_named_attack(case, &seed);
        let res = check_trace_constraints(&pub_cols, &tr, &pk, ConstraintMask::ALL);
        assert!(
            res.is_err(),
            "Forged witness '{case}' MUST be rejected under ConstraintMask::ALL"
        );
        let (row, cidx) = res.unwrap_err();
        eprintln!("[FORGED REJECTED] {case:30} -> rejected at row {row}, constraint {cidx}");
    }
}

#[test]
fn test_constraint_removal_every_group_necessary() {
    let pub_cols = generate_public_columns_natural();
    let seed: [u8; 32] = hex::decode(RFC_8032_SEEDS[0]).unwrap().try_into().unwrap();

    let group_to_witness: [(&str, &str); 18] = [
        ("sha_bool", "only_sha_bool"),
        ("sha_carrybool", "only_sha_carrybool"),
        ("sha_link", "only_sha_link"),
        ("sha_init", "only_sha_init"),
        ("sha_pad", "changed_padding_word"),
        ("sha_aux", "only_sha_aux"),
        ("sha_sched", "only_sha_sched"),
        ("sha_rounda", "only_sha_rounda"),
        ("sha_rounde", "only_sha_rounde"),
        ("sha_final", "only_sha_final"),
        ("clamp_capture", "scalar_plus_L"),
        ("scalar_shift", "only_scalar_shift"),
        ("digit_recode", "only_digit_recode"),
        ("table_select", "only_table_select"),
        ("ed_bit_range", "only_ed_bit_range"),
        ("ed_mul", "only_ed_mul"),
        ("ed_state_flow", "only_ed_state_flow"),
        ("final_canon", "flipped_sign_bit"),
    ];

    assert_eq!(group_to_witness.len(), ConstraintMask::GROUP_NAMES.len());

    for (group, attack_name) in group_to_witness {
        let (tr, pk) = build_named_attack(attack_name, &seed);
        // Must FAIL when all constraints are enabled
        let full_res = check_trace_constraints(&pub_cols, &tr, &pk, ConstraintMask::ALL);
        assert!(
            full_res.is_err(),
            "Control witness '{attack_name}' for group '{group}' must FAIL under ALL"
        );
        // Must PASS when ONLY `group` is disabled
        let weakened = ConstraintMask::without(group);
        let weak_res = check_trace_constraints(&pub_cols, &tr, &pk, weakened);
        assert!(
            weak_res.is_ok(),
            "Disabling group '{group}' did not let witness '{attack_name}' pass: still failed at {:?}",
            weak_res.err()
        );
        eprintln!(
            "[CONSTRAINT REMOVAL] disabled={group:16} | witness={attack_name:24} | full=REJECTED | weakened=PASSED"
        );
    }
}

#[test]
fn test_unused_blinding_rows_are_unconstrained() {
    let pub_cols = generate_public_columns_natural();
    let seed: [u8; 32] = hex::decode(RFC_8032_SEEDS[0]).unwrap().try_into().unwrap();
    let (mut tr, pk) = generate_trace(&seed, false);
    // Applying fresh random M31 values across ALL blinding rows (859..=1023) and free cells must keep ALL constraints 0
    for _ in 0..5 {
        apply_blinding(&mut tr);
        check_trace_constraints(&pub_cols, &tr, &pk, ConstraintMask::ALL)
            .expect("blinded trace with random unused rows must satisfy all constraints");
    }
}
