//! Pinned parameters, domain tags, and trace/table layout constants for the scalar-hiding STARK.

pub const LOG_N_ROWS: u32 = 10;
pub const N_ROWS: usize = 1 << LOG_N_ROWS; // 1024

/// Fixed 32-byte domain tag for the scalar-hiding STARK recovery path (v0002).
pub const DOMAIN_TAG_V2: [u8; 32] = *b"dormouse-pq/stark-recovery/v0002";

/// Pinned SHA-256 digest of all circuit constants:
/// `SHA-256("dormouse-pq/stark-recovery/v0002/constants" || SHA-256(ed25519_table.bin) ||
///          SHA512_IV (64B BE) || SHA512_K (640B BE) || LOG_N_ROWS (u32 LE) ||
///          N_TRACE_COLS (u32 LE) || N_PUBLIC_COLS (u32 LE) || N_CONSTRAINTS (u32 LE))`.
/// Verified by unit test in `stark-hidden-air`.
pub const CIRCUIT_CONSTANTS_DIGEST: [u8; 32] = [
    0x41, 0x30, 0xe2, 0x55, 0xc3, 0xd2, 0x29, 0xd6,
    0x9b, 0xbb, 0x3d, 0xac, 0x7b, 0xbf, 0xe3, 0xbd,
    0xa7, 0x03, 0xa4, 0x69, 0x77, 0x45, 0x57, 0x71,
    0x49, 0x6c, 0x44, 0xb3, 0x7e, 0x95, 0x65, 0xda,
];

/// Primary PCS configuration: log_blowup = 8, n_queries = 21, pow_bits = 20, fold_step = 3,
/// log_last_layer_degree_bound = 4 (gives folds 10 -> 7 -> 4 on 1024 rows -> 1 first layer + 1 inner layer,
/// 16 canonical QM31 last-layer coefficients).
pub const DEFAULT_LOG_BLOWUP: u32 = 8;
pub const DEFAULT_N_QUERIES: usize = 21;
pub const DEFAULT_POW_BITS: u32 = 20;
pub const DEFAULT_FOLD_STEP: u32 = 3;
pub const DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND: u32 = 4;
pub const DEFAULT_MIN_LIFTING_LOG_SIZE: u32 = 0;

/// Alternative PCS configuration (19 queries, log_blowup = 9, pow_bits = 16).
pub const ALT_LOG_BLOWUP: u32 = 9;
pub const ALT_N_QUERIES: usize = 19;

/// Number of composition polynomial base columns (2 * SECURE_EXTENSION_DEGREE = 8).
pub const N_COMPOSITION_COLS: usize = 8;

/// Number of inner FRI layers for LOG_N_ROWS = 10, fold_step = 3, log_last_layer = 4 (10 -> 7 -> 4).
pub const N_FRI_INNER_LAYERS: usize = 1;

/// Number of QM31 coefficients in the last FRI layer polynomial (`1 << 4 = 16`).
pub const N_FRI_LAST_LAYER_COEFFS: usize = 1 << DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND;

/// M31 modulus `2^31 - 1`.
pub const M31_P: u32 = (1u32 << 31) - 1;

// --- Public table column layout (852 cols, evaluated on-chain by stark-hidden-table) ---
// 0..16:   SHA-512 preprocessed columns (is_init, is_round, is_sched, is_pad, fin0..3, k0..3, m0..3)
// 16..36:  Ed25519 schedule selectors (20 cols):
//            16: is_win0_start   (row 88)
//            17: is_win_last     (row 88 + 12*63 = 844)
//            18: is_sc_shift     (row 87 + 48*m, m = 1..=15 -> 15 rows on phase 11)
//            19..31: is_mul_phase[0..12] (row 88 + 12*k + p, k = 0..63)
//            31: is_sc_hold      (rows 88..=855 where is_sc_shift == 0)
//            32: is_nib_shift    (row 88 + 12*k where k % 4 != 0 -> 48 rows)
//            33: is_final_x_lo   (row 856)
//            34: is_final_x_hi   (row 857)
//            35: is_final_y      (row 858)
// 36..444:  T_a[0..8][0..51] (408 cols: balanced 5-bit limbs of t2d at +0, ymx at +2, ypx at +4)
// 444..852: T_b[0..8][0..51] (408 cols: balanced 5-bit limbs of 0 at +0, ypx at +2, ymx at +4)
pub const PUB_SHA512_BASE: usize = 0;
pub const N_PUB_SHA512: usize = 16;

pub const PUB_IS_WIN0_START: usize = 16;
pub const PUB_IS_WIN_LAST: usize = 17;
pub const PUB_IS_SC_SHIFT: usize = 18;
pub const PUB_IS_MUL_PHASE_BASE: usize = 19; // 12 cols: 19..31
pub const PUB_IS_SC_HOLD: usize = 31;
pub const PUB_IS_NIB_SHIFT: usize = 32;
pub const PUB_IS_FINAL_X_LO: usize = 33;
pub const PUB_IS_FINAL_X_HI: usize = 34;
pub const PUB_IS_FINAL_Y: usize = 35;
pub const N_PUB_ED_SELECTORS: usize = 20;

pub const PUB_TA_BASE: usize = 36; // 8 * 51 = 408 cols (36..444)
pub const PUB_TB_BASE: usize = 444; // 8 * 51 = 408 cols (444..852)
pub const N_LIMBS_FQ: usize = 51;
pub const N_TABLE_MULTIPLES: usize = 8;
pub const N_PUB_TABLE_HALF: usize = N_TABLE_MULTIPLES * N_LIMBS_FQ; // 408
pub const N_PUBLIC_COLS: usize = PUB_TB_BASE + N_PUB_TABLE_HALF; // 852

// --- Row layout in 1,024-row trace ---
pub const SHA512_END_ROW: usize = 87; // rows 0..=87
pub const ED_START_ROW: usize = 88;
pub const ED_ROWS_PER_WINDOW: usize = 12;
pub const ED_N_WINDOWS: usize = 64;
pub const ED_END_ROW: usize = ED_START_ROW + ED_N_WINDOWS * ED_ROWS_PER_WINDOW - 1; // 855
pub const ROW_FINAL_X_LO: usize = ED_END_ROW + 1; // 856
pub const ROW_FINAL_X_HI: usize = ED_END_ROW + 2; // 857
pub const ROW_FINAL_Y: usize = ED_END_ROW + 3; // 858
pub const N_ACTIVE_ROWS: usize = ROW_FINAL_Y + 1; // 859 (rows 0..=858; 859..=1023 = 165 free blinding rows)

// --- Committed trace column map (592 columns total) ---
// SHA-512 base (0..236), aux (236..248), rho (248..260):
pub const COL_A_BITS: usize = 0; // 64 cols [0, -1, -2, -3]
pub const COL_E_BITS: usize = 64; // 64 cols [0, -1, -2, -3]
pub const COL_W_BITS: usize = 128; // 64 cols [0, -2, -15]
pub const COL_AL: usize = 192; // 4 cols [0, -4]
pub const COL_EL: usize = 196; // 4 cols [0, -4]
pub const COL_WL: usize = 200; // 4 cols [0, -7, -16]
pub const COL_CA: usize = 204; // 12 cols [0]
pub const COL_CE: usize = 216; // 12 cols [0]
pub const COL_CW: usize = 228; // 8 cols [0]
pub const COL_S0A_MAJ: usize = 236; // 4 cols [0]
pub const COL_S1E: usize = 240; // 4 cols [0]
pub const COL_SS_W: usize = 244; // 4 cols [0]
pub const COL_RHO_S0A: usize = 248; // 4 cols [0]
pub const COL_RHO_S1E: usize = 252; // 4 cols [0]
pub const COL_RHO_SSW: usize = 256; // 4 cols [0]

// Extra Ed25519 bit columns (260..295, 35 cols, offset [0]):
// On mul_lo: out_bits = 0..135 (135 bits); carry_bits = 135..236 (101) + 260..294 (34) = 135 bits.
// On mul_hi: out_bits = 0..120 (120 bits); carry_bits = 135..236 (101) + 260..279 (19) = 120 bits.
// On is_nibble_unpack (row 87 and is_sc_shift rows): nb_bits = 279..295 (16 bits).
pub const COL_ED_EXTRA_BITS: usize = 260; // 35 cols [0]
pub const COL_NIB_BITS: usize = 279; // 16 cols [0] (inside 260..295)

// 5 balanced 51x5 F_q registers (295..550, 255 cols, offsets [0, -1]):
pub const COL_REG_X: usize = 295; // 51 cols
pub const COL_REG_Y: usize = 346; // 51 cols
pub const COL_REG_T: usize = 397; // 51 cols
pub const COL_REG_U: usize = 448; // 51 cols
pub const COL_REG_V: usize = 499; // 51 cols

// Scalar shift register, nibbles, digit selectors, carry links (550..592, 42 cols):
pub const COL_SC: usize = 550; // 16 cols [0, -1]
pub const COL_NIB: usize = 566; // 4 cols [0, -1]
pub const COL_POS: usize = 570; // 8 cols [0, -1]
pub const COL_NEG: usize = 578; // 8 cols [0, -1]
pub const COL_DC: usize = 586; // 1 col [0]
pub const COL_DC_NEXT: usize = 587; // 1 col [0, -1]
pub const COL_C_LINK: usize = 588; // 1 col [0, -1]
pub const COL_C_WRAP: usize = 589; // 1 col [0, -1]
pub const COL_S_GAP_LO: usize = 590; // 1 col [0, -1]
pub const COL_B0_HOLD: usize = 591; // 1 col [0, -1]

pub const N_TRACE_COLS: usize = 592;

/// Maps logical carry bit index `idx in 0..135` to its physical trace column index.
/// First 101 bits reuse SHA-512 cols `135..236`; remaining 34 bits use `260..294`.
#[inline]
pub const fn carry_bit_col(idx: usize) -> usize {
    if idx < 101 {
        135 + idx
    } else {
        COL_ED_EXTRA_BITS + (idx - 101)
    }
}

/// Exact mask length for every committed column in the real 592-column circuit.
#[inline]
pub const fn trace_mask_len(col: usize) -> usize {
    if col < 128 {
        4 // a, e bits: [0, -1, -2, -3]
    } else if col < 192 {
        3 // w bits: [0, -2, -15]
    } else if col < 200 {
        2 // al, el limbs: [0, -4]
    } else if col < 204 {
        3 // wl limbs: [0, -7, -16]
    } else if col < 295 {
        1 // ca, ce, cw, aux, rho, extra ed bits: [0]
    } else if col == COL_DC {
        1 // dc: [0]
    } else {
        2 // x, y, t, U, V, sc, nib, pos, neg, dc_next, c_link, c_wrap, s_gap_lo, b0_hold: [0, -1]
    }
}

/// Step 2 skeleton mask helper (retained for Step 2 probe compatibility).
#[inline]
pub const fn skeleton_mask_len(col: usize, n_trace_cols: usize) -> usize {
    let _ = n_trace_cols;
    if col < 128 {
        4
    } else if col < 192 {
        3
    } else if col < 200 {
        2
    } else if col < 204 {
        3
    } else if col < 260 {
        1
    } else if col < 515 {
        2
    } else {
        1
    }
}
