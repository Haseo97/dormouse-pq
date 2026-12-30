//! Pinned parameters, domain tags, and trace/table layout constants for the scalar-hiding STARK.

pub const LOG_N_ROWS: u32 = 10;
pub const N_ROWS: usize = 1 << LOG_N_ROWS; // 1024

/// Fixed 32-byte domain tag for the scalar-hiding STARK recovery path (v0002).
pub const DOMAIN_TAG_V2: [u8; 32] = *b"dormouse-pq/stark-recovery/v0002";

/// Primary PCS configuration: log_blowup = 8, n_queries = 22, pow_bits = 16, fold_step = 3,
/// log_last_layer_degree_bound = 1 (gives folds 3, 3, 3 on 1024 rows -> 1 first layer + 2 inner layers).
pub const DEFAULT_LOG_BLOWUP: u32 = 8;
pub const DEFAULT_N_QUERIES: usize = 22;
pub const DEFAULT_POW_BITS: u32 = 16;
pub const DEFAULT_FOLD_STEP: u32 = 3;
pub const DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND: u32 = 1;
pub const DEFAULT_MIN_LIFTING_LOG_SIZE: u32 = 0;

/// Alternative PCS configuration (19 queries, log_blowup = 9, pow_bits = 16).
pub const ALT_LOG_BLOWUP: u32 = 9;
pub const ALT_N_QUERIES: usize = 19;

/// Number of composition polynomial base columns (2 * SECURE_EXTENSION_DEGREE = 8).
pub const N_COMPOSITION_COLS: usize = 8;

/// Number of inner FRI layers for LOG_N_ROWS = 10, fold_step = 3, log_last_layer = 1:
/// First layer folds 10 -> 7; inner 0 folds 7 -> 4; inner 1 folds 4 -> 1.
pub const N_FRI_INNER_LAYERS: usize = 2;

/// Number of QM31 coefficients in the last FRI layer polynomial (`1 << 1 = 2`).
pub const N_FRI_LAST_LAYER_COEFFS: usize = 1 << DEFAULT_LOG_LAST_LAYER_DEGREE_BOUND;

// --- Public table column layout (evaluated on-chain by stark-hidden-table) ---
// 0..16:   SHA-512 preprocessed columns (is_init, is_round, is_sched, is_pad, fin0..3, k0..3, m0..3)
// 16..34:  Ed25519 schedule selectors (18 cols):
//            16: is_win0_start   (row 88)
//            17: is_win_last     (row 88 + 12*63 = 844)
//            18: is_nibble_load  (row 88 + 12*4*m, m = 0..15)
//            19..31: is_mul_phase[0..12] (row 88 + 12*k + p, k = 0..63)
//            31: is_sc_hold      (rows where sc[0..16] copies unchanged from r-1)
//            32: is_nib_shift    (rows where nib[0..4] shifts by 1 nibble)
//            33: is_final_check  (row 856)
// 34..442: T_a[0..8][0..51] (408 cols: t2d at +0, ymx at +2, ypx at +4)
// 442..850: T_b[0..8][0..51] (408 cols: 0 at +0, ypx at +2, ymx at +4)
pub const PUB_SHA512_BASE: usize = 0;
pub const N_PUB_SHA512: usize = 16;

pub const PUB_IS_WIN0_START: usize = 16;
pub const PUB_IS_WIN_LAST: usize = 17;
pub const PUB_IS_NIBBLE_LOAD: usize = 18;
pub const PUB_IS_MUL_PHASE_BASE: usize = 19; // 12 cols: 19..31
pub const PUB_IS_SC_HOLD: usize = 31;
pub const PUB_IS_NIB_SHIFT: usize = 32;
pub const PUB_IS_FINAL_CHECK: usize = 33;
pub const N_PUB_ED_SELECTORS: usize = 18;

pub const PUB_TA_BASE: usize = 34; // 8 * 51 = 408 cols (34..442)
pub const PUB_TB_BASE: usize = 442; // 8 * 51 = 408 cols (442..850)
pub const N_LIMBS_FQ: usize = 51;
pub const N_TABLE_MULTIPLES: usize = 8;
pub const N_PUB_TABLE_HALF: usize = N_TABLE_MULTIPLES * N_LIMBS_FQ; // 408
pub const N_PUBLIC_COLS: usize = PUB_TB_BASE + N_PUB_TABLE_HALF; // 850

// Row layout in 1024-row trace:
pub const SHA512_END_ROW: usize = 87; // rows 0..=87
pub const ED_START_ROW: usize = 88;
pub const ED_ROWS_PER_WINDOW: usize = 12;
pub const ED_N_WINDOWS: usize = 64;
pub const ED_FINAL_CHECK_ROW: usize = ED_START_ROW + ED_N_WINDOWS * ED_ROWS_PER_WINDOW; // 856
pub const N_ACTIVE_ROWS: usize = ED_FINAL_CHECK_ROW + 1; // 857 (rows 0..=856; 857..=1023 are free)

/// M31 modulus `2^31 - 1`.
pub const M31_P: u32 = (1u32 << 31) - 1;

/// Realistic mask length per column for Step 2 skeleton cost probes (460, 520, 584, 650 cols).
/// Matches the real circuit's opening structure:
/// - 0..128:   4 openings (SHA-512 a, e bits: [0, -1, -2, -3])
/// - 128..192: 3 openings (SHA-512 w bits: [0, -2, -15])
/// - 192..200: 2 openings (SHA-512 al, el limbs: [0, -4])
/// - 200..204: 3 openings (SHA-512 wl limbs: [0, -7, -16])
/// - 204..260: 1 opening  (SHA-512 carries, aux, rho: [0])
/// - 260..460+:
///     - First 200 curve register cols (x, y, t, U or similar): 2 openings ([0, -1])
///     - Remaining cols (curve bits, digits, controls): 1 opening ([0])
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
        // 5 registers * 51 limbs = 255 cols with [0, -1] transition checks
        2
    } else {
        1
    }
}
