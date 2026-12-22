//! WARNING: The seed is masked (blinding) with random rows and `rho` columns; there is no formal
//! zero-knowledge proof and no independent cryptographic review.
//! This proof still reveals the Ed25519 `public_key` and `scalar` (the Ed25519 private key), so it
//! is intended exclusively for after Ed25519 is retired on Stellar; NEVER use it with an active account.
//!
//! SHA-512 one-block + Ed25519 clamp AIR for S-two (256 rows, 260 trace cols, 16 preprocessed cols, 292 constraints).

#![allow(dead_code)]

use num_traits::One;
use stwo::core::channel::Channel;
use stwo::core::fields::m31::BaseField;
use stwo::core::pcs::PcsConfig;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval, ORIGINAL_TRACE_IDX, TraceLocationAllocator};

pub const LOG_N_ROWS: u32 = 8;
pub const N_ROWS: usize = 1 << LOG_N_ROWS; // 256
pub const N_BASE_TRACE_COLS: usize = 236;
pub const N_AUX_TRACE_COLS: usize = 12; // s0a_maj[4], s1e[4], ss_w[4]
pub const N_RHO_TRACE_COLS: usize = 12; // rho_s0a[4], rho_s1e[4], rho_ssw[4]
pub const N_TRACE_COLS: usize = N_BASE_TRACE_COLS + N_AUX_TRACE_COLS + N_RHO_TRACE_COLS; // 260
pub const N_PREPROCESSED_COLS: usize = 16;

/// Fixed 32-byte domain tag mixed into the Fiat-Shamir channel before all public inputs.
pub const DOMAIN_TAG: [u8; 32] = *b"dormouse-pq/stark-recovery/v0001";

pub const PREPROCESSED_COL_NAMES: [&str; N_PREPROCESSED_COLS] = [
    "is_init", "is_round", "is_sched", "is_pad", "fin0", "fin1", "fin2", "fin3", "k0", "k1", "k2",
    "k3", "m0", "m1", "m2", "m3",
];

pub fn preprocessed_column_ids() -> Vec<PreProcessedColumnId> {
    PREPROCESSED_COL_NAMES
        .iter()
        .map(|s| PreProcessedColumnId { id: (*s).to_string() })
        .collect()
}

pub fn make_trace_allocator() -> TraceLocationAllocator {
    TraceLocationAllocator::new_with_preprocessed_columns(&preprocessed_column_ids())
}

/// Mix ALL public inputs into the channel BEFORE the first commitment in fixed order:
/// 1. 32-byte domain tag
/// 2. 32-byte Ed25519 public key
/// 3. 32-byte claimed clamped scalar
/// 4. 32-byte caller context
/// 5. PcsConfig::mix_into
pub fn init_channel(
    channel: &mut impl Channel,
    public_key: &[u8; 32],
    scalar: &[u8; 32],
    context: &[u8; 32],
    config: &PcsConfig,
) {
    let mut words = [0u32; 32];
    for (block_idx, block) in [DOMAIN_TAG, *public_key, *scalar, *context].iter().enumerate() {
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            words[block_idx * 8 + i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
    }
    channel.mix_u32s(&words);
    config.mix_into(channel);
}

pub fn scalar_to_public_limbs(scalar: &[u8; 32]) -> [[u32; 4]; 4] {
    let mut out = [[0u32; 4]; 4];
    for h in 0..4 {
        let w = u64::from_be_bytes(scalar[h * 8..(h + 1) * 8].try_into().unwrap());
        for l in 0..4 {
            out[h][l] = ((w >> (16 * l)) & 0xFFFF) as u32;
        }
    }
    out
}

/// Bitmask for disabling a single constraint group ONLY in Step E control tests.
/// Production / full AIR always uses `ConstraintMask::ALL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstraintMask {
    pub bool_bits: bool,
    pub carrybool: bool,
    pub link: bool,
    pub init: bool,
    pub pad: bool,
    pub aux: bool,
    pub sched: bool,
    pub rounda: bool,
    pub rounde: bool,
    pub final_add: bool,
    pub output: bool,
}

impl ConstraintMask {
    pub const ALL: Self = Self {
        bool_bits: true,
        carrybool: true,
        link: true,
        init: true,
        pad: true,
        aux: true,
        sched: true,
        rounda: true,
        rounde: true,
        final_add: true,
        output: true,
    };

    pub fn without(group: &str) -> Self {
        let mut m = Self::ALL;
        match group {
            "bool" => m.bool_bits = false,
            "carrybool" => m.carrybool = false,
            "link" => m.link = false,
            "init" => m.init = false,
            "pad" => m.pad = false,
            "aux" => m.aux = false,
            "sched" => m.sched = false,
            "rounda" => m.rounda = false,
            "rounde" => m.rounde = false,
            "final" => m.final_add = false,
            "output" => m.output = false,
            other => panic!("unknown constraint group: {other}"),
        }
        m
    }
}

#[derive(Clone)]
pub struct Sha512SeedEval {
    pub public_limbs: [[u32; 4]; 4],
    pub mask: ConstraintMask,
}

impl Sha512SeedEval {
    pub fn new(scalar: &[u8; 32]) -> Self {
        Self { public_limbs: scalar_to_public_limbs(scalar), mask: ConstraintMask::ALL }
    }

    pub fn with_mask(scalar: &[u8; 32], mask: ConstraintMask) -> Self {
        Self { public_limbs: scalar_to_public_limbs(scalar), mask }
    }
}

#[inline]
fn xor3<F>(x: F, y: F, z: F) -> F
where
    F: Clone
        + core::ops::Add<Output = F>
        + core::ops::Sub<Output = F>
        + core::ops::Mul<Output = F>
        + core::ops::Mul<BaseField, Output = F>,
{
    let two = BaseField::from_u32_unchecked(2);
    let four = BaseField::from_u32_unchecked(4);
    let xy = x.clone() * y.clone();
    let yz = y.clone() * z.clone();
    let xz = x.clone() * z.clone();
    let xyz = xy.clone() * z.clone();
    (x + y + z) - (xy + yz + xz) * two + xyz * four
}

#[inline]
fn xor2<F>(x: F, y: F) -> F
where
    F: Clone
        + core::ops::Add<Output = F>
        + core::ops::Sub<Output = F>
        + core::ops::Mul<Output = F>
        + core::ops::Mul<BaseField, Output = F>,
{
    let two = BaseField::from_u32_unchecked(2);
    let xy = x.clone() * y.clone();
    (x + y) - xy * two
}

#[inline]
fn ch_bit<F>(e: F, f: F, g: F) -> F
where
    F: Clone
        + core::ops::Add<Output = F>
        + core::ops::Sub<Output = F>
        + core::ops::Mul<Output = F>
        + From<BaseField>,
{
    let one = F::from(BaseField::one());
    e.clone() * f + (one - e) * g
}

#[inline]
fn maj_bit<F>(a: F, b: F, c: F) -> F
where
    F: Clone
        + core::ops::Add<Output = F>
        + core::ops::Sub<Output = F>
        + core::ops::Mul<Output = F>
        + core::ops::Mul<BaseField, Output = F>,
{
    let two = BaseField::from_u32_unchecked(2);
    let ab = a.clone() * b.clone();
    let ac = a.clone() * c.clone();
    let bc = b.clone() * c.clone();
    let abc = ab.clone() * c;
    ab + ac + bc - abc * two
}

fn pack_16_bits<F>(bits: &[F]) -> F
where
    F: Clone
        + core::ops::Add<Output = F>
        + core::ops::Mul<BaseField, Output = F>
        + num_traits::Zero,
{
    let mut acc = F::zero();
    for (j, b) in bits.iter().enumerate() {
        let coeff = BaseField::from_u32_unchecked(1u32 << j);
        acc = acc + b.clone() * coeff;
    }
    acc
}

fn pack_3_bits<F>(bits: &[F; 3]) -> F
where
    F: Clone + core::ops::Add<Output = F> + core::ops::Mul<BaseField, Output = F>,
{
    let two = BaseField::from_u32_unchecked(2);
    let four = BaseField::from_u32_unchecked(4);
    bits[0].clone() + bits[1].clone() * two + bits[2].clone() * four
}

fn pack_2_bits<F>(bits: &[F; 2]) -> F
where
    F: Clone + core::ops::Add<Output = F> + core::ops::Mul<BaseField, Output = F>,
{
    let two = BaseField::from_u32_unchecked(2);
    bits[0].clone() + bits[1].clone() * two
}

impl FrameworkEval for Sha512SeedEval {
    fn log_size(&self) -> u32 {
        LOG_N_ROWS
    }

    /// Highest constraint degree is 3, so quotient degree <= 2*N and
    /// `max_constraint_log_degree_bound = log_n_rows + 1 = 9`.
    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let one = E::F::from(BaseField::one());
        let two_16 = BaseField::from_u32_unchecked(65536);

        // --- Preprocessed columns (16, fixed order) ---
        let is_init = eval.get_preprocessed_column(PreProcessedColumnId { id: "is_init".into() });
        let is_round = eval.get_preprocessed_column(PreProcessedColumnId { id: "is_round".into() });
        let is_sched = eval.get_preprocessed_column(PreProcessedColumnId { id: "is_sched".into() });
        let is_pad = eval.get_preprocessed_column(PreProcessedColumnId { id: "is_pad".into() });
        let fin0 = eval.get_preprocessed_column(PreProcessedColumnId { id: "fin0".into() });
        let fin1 = eval.get_preprocessed_column(PreProcessedColumnId { id: "fin1".into() });
        let fin2 = eval.get_preprocessed_column(PreProcessedColumnId { id: "fin2".into() });
        let fin3 = eval.get_preprocessed_column(PreProcessedColumnId { id: "fin3".into() });

        let k: [E::F; 4] = [
            eval.get_preprocessed_column(PreProcessedColumnId { id: "k0".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "k1".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "k2".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "k3".into() }),
        ];
        let m: [E::F; 4] = [
            eval.get_preprocessed_column(PreProcessedColumnId { id: "m0".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "m1".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "m2".into() }),
            eval.get_preprocessed_column(PreProcessedColumnId { id: "m3".into() }),
        ];

        let fin = fin0.clone() + fin1.clone() + fin2.clone() + fin3.clone();
        let act_e = is_init.clone() + is_round.clone();
        let act = act_e.clone() + fin.clone();
        let not_round = one.clone() - is_round.clone();
        let not_sched = one - is_sched.clone();

        // --- Trace columns (260, fixed order & fixed row offsets) ---
        let mut a0 = Vec::with_capacity(64);
        let mut a1 = Vec::with_capacity(64);
        let mut a2 = Vec::with_capacity(64);
        let mut a3 = Vec::with_capacity(64);
        for _ in 0..64 {
            let [c0, c1, c2, c3] =
                eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1, -2, -3]);
            a0.push(c0);
            a1.push(c1);
            a2.push(c2);
            a3.push(c3);
        }

        let mut e0 = Vec::with_capacity(64);
        let mut e1 = Vec::with_capacity(64);
        let mut e2 = Vec::with_capacity(64);
        let mut e3 = Vec::with_capacity(64);
        for _ in 0..64 {
            let [c0, c1, c2, c3] =
                eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1, -2, -3]);
            e0.push(c0);
            e1.push(c1);
            e2.push(c2);
            e3.push(c3);
        }

        let mut w0 = Vec::with_capacity(64);
        let mut w2 = Vec::with_capacity(64);
        let mut w15 = Vec::with_capacity(64);
        for _ in 0..64 {
            let [c0, c2, c15] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -2, -15]);
            w0.push(c0);
            w2.push(c2);
            w15.push(c15);
        }

        let mut al0 = Vec::with_capacity(4);
        let mut al4 = Vec::with_capacity(4);
        for _ in 0..4 {
            let [c0, c4] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -4]);
            al0.push(c0);
            al4.push(c4);
        }

        let mut el0 = Vec::with_capacity(4);
        let mut el4 = Vec::with_capacity(4);
        for _ in 0..4 {
            let [c0, c4] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -4]);
            el0.push(c0);
            el4.push(c4);
        }

        let mut wl0 = Vec::with_capacity(4);
        let mut wl7 = Vec::with_capacity(4);
        let mut wl16 = Vec::with_capacity(4);
        for _ in 0..4 {
            let [c0, c7, c16] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -7, -16]);
            wl0.push(c0);
            wl7.push(c7);
            wl16.push(c16);
        }

        let mut ca_bits: Vec<[E::F; 3]> = Vec::with_capacity(4);
        for _ in 0..4 {
            let [b0] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            let [b1] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            let [b2] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            ca_bits.push([b0, b1, b2]);
        }

        let mut ce_bits: Vec<[E::F; 3]> = Vec::with_capacity(4);
        for _ in 0..4 {
            let [b0] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            let [b1] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            let [b2] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            ce_bits.push([b0, b1, b2]);
        }

        let mut cw_bits: Vec<[E::F; 2]> = Vec::with_capacity(4);
        for _ in 0..4 {
            let [b0] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            let [b1] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            cw_bits.push([b0, b1]);
        }

        // Auxiliary columns (12 cols, indices 236..248, offset [0])
        let mut s0a_maj = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            s0a_maj.push(v);
        }
        let mut s1e = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            s1e.push(v);
        }
        let mut ss_w = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            ss_w.push(v);
        }

        // Blinding rho columns (12 cols, indices 248..260, offset [0])
        let mut rho_s0a = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            rho_s0a.push(v);
        }
        let mut rho_s1e = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            rho_s1e.push(v);
        }
        let mut rho_ssw = Vec::with_capacity(4);
        for _ in 0..4 {
            let [v] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
            rho_ssw.push(v);
        }

        // 1. bool (192): a -> act, e -> is_init + is_round, w -> is_round
        if self.mask.bool_bits {
            for i in 0..64 {
                eval.add_constraint(
                    act.clone() * (a0[i].clone() * a0[i].clone() - a0[i].clone()),
                );
            }
            for i in 0..64 {
                eval.add_constraint(
                    act_e.clone() * (e0[i].clone() * e0[i].clone() - e0[i].clone()),
                );
            }
            for i in 0..64 {
                eval.add_constraint(
                    is_round.clone() * (w0[i].clone() * w0[i].clone() - w0[i].clone()),
                );
            }
        }

        // 2. carrybool (32): act * (x^2 - x) for ca, ce, cw bits
        if self.mask.carrybool {
            for l in 0..4 {
                for b in &ca_bits[l] {
                    eval.add_constraint(act.clone() * (b.clone() * b.clone() - b.clone()));
                }
            }
            for l in 0..4 {
                for b in &ce_bits[l] {
                    eval.add_constraint(act.clone() * (b.clone() * b.clone() - b.clone()));
                }
            }
            for l in 0..4 {
                for b in &cw_bits[l] {
                    eval.add_constraint(act.clone() * (b.clone() * b.clone() - b.clone()));
                }
            }
        }

        // 3. link (12): al -> act, el -> is_init + is_round, wl -> is_round
        if self.mask.link {
            for l in 0..4 {
                let s = pack_16_bits(&a0[l * 16..(l + 1) * 16]);
                eval.add_constraint(act.clone() * (al0[l].clone() - s));
            }
            for l in 0..4 {
                let s = pack_16_bits(&e0[l * 16..(l + 1) * 16]);
                eval.add_constraint(act_e.clone() * (el0[l].clone() - s));
            }
            for l in 0..4 {
                let s = pack_16_bits(&w0[l * 16..(l + 1) * 16]);
                eval.add_constraint(is_round.clone() * (wl0[l].clone() - s));
            }
        }

        // 4. init (8): is_init * (al - k) and is_init * (el - m)
        if self.mask.init {
            for l in 0..4 {
                eval.add_constraint(is_init.clone() * (al0[l].clone() - k[l].clone()));
            }
            for l in 0..4 {
                eval.add_constraint(is_init.clone() * (el0[l].clone() - m[l].clone()));
            }
        }

        // 5. pad (4): is_pad * (wl - m)
        if self.mask.pad {
            for l in 0..4 {
                eval.add_constraint(is_pad.clone() * (wl0[l].clone() - m[l].clone()));
            }
        }

        let ca: [E::F; 4] = [
            pack_3_bits(&ca_bits[0]),
            pack_3_bits(&ca_bits[1]),
            pack_3_bits(&ca_bits[2]),
            pack_3_bits(&ca_bits[3]),
        ];
        let ce: [E::F; 4] = [
            pack_3_bits(&ce_bits[0]),
            pack_3_bits(&ce_bits[1]),
            pack_3_bits(&ce_bits[2]),
            pack_3_bits(&ce_bits[3]),
        ];
        let cw: [E::F; 4] = [
            pack_2_bits(&cw_bits[0]),
            pack_2_bits(&cw_bits[1]),
            pack_2_bits(&cw_bits[2]),
            pack_2_bits(&cw_bits[3]),
        ];

        // Auxiliary degree-3 definitions with rho blinding (12 constraints, group `aux`):
        if self.mask.aux {
            // 1. ss_w[l] - (sigma0(w[-15]) + sigma1(w[-2])) - (1 - is_sched) * rho_ssw[l]
            let mut s0_bits = Vec::with_capacity(64);
            let mut s1_bits = Vec::with_capacity(64);
            for i in 0..64 {
                let b0 = if i + 7 < 64 {
                    xor3(w15[(i + 1) % 64].clone(), w15[(i + 8) % 64].clone(), w15[i + 7].clone())
                } else {
                    xor2(w15[(i + 1) % 64].clone(), w15[(i + 8) % 64].clone())
                };
                s0_bits.push(b0);

                let b1 = if i + 6 < 64 {
                    xor3(w2[(i + 19) % 64].clone(), w2[(i + 61) % 64].clone(), w2[i + 6].clone())
                } else {
                    xor2(w2[(i + 19) % 64].clone(), w2[(i + 61) % 64].clone())
                };
                s1_bits.push(b1);
            }
            for l in 0..4 {
                let s1_limb = pack_16_bits(&s1_bits[l * 16..(l + 1) * 16]);
                let s0_limb = pack_16_bits(&s0_bits[l * 16..(l + 1) * 16]);
                eval.add_constraint(
                    ss_w[l].clone() - s1_limb - s0_limb - not_sched.clone() * rho_ssw[l].clone(),
                );
            }

            // 2. s1e[l] - Sigma1(e[-1]) - (1 - is_round) * rho_s1e[l]
            let mut big_s1_bits = Vec::with_capacity(64);
            for i in 0..64 {
                big_s1_bits.push(xor3(
                    e1[(i + 14) % 64].clone(),
                    e1[(i + 18) % 64].clone(),
                    e1[(i + 41) % 64].clone(),
                ));
            }
            for l in 0..4 {
                let s1_l = pack_16_bits(&big_s1_bits[l * 16..(l + 1) * 16]);
                eval.add_constraint(
                    s1e[l].clone() - s1_l - not_round.clone() * rho_s1e[l].clone(),
                );
            }

            // 3. s0a_maj[l] - (Sigma0(a[-1]) + Maj(a[-1..3])) - (1 - is_round) * rho_s0a[l]
            let mut big_s0_bits = Vec::with_capacity(64);
            let mut maj_bits = Vec::with_capacity(64);
            for i in 0..64 {
                big_s0_bits.push(xor3(
                    a1[(i + 28) % 64].clone(),
                    a1[(i + 34) % 64].clone(),
                    a1[(i + 39) % 64].clone(),
                ));
                maj_bits.push(maj_bit(a1[i].clone(), a2[i].clone(), a3[i].clone()));
            }
            for l in 0..4 {
                let s0_l = pack_16_bits(&big_s0_bits[l * 16..(l + 1) * 16]);
                let maj_l = pack_16_bits(&maj_bits[l * 16..(l + 1) * 16]);
                eval.add_constraint(
                    s0a_maj[l].clone() - s0_l - maj_l - not_round.clone() * rho_s0a[l].clone(),
                );
            }
        }

        // 6. sched (4): is_sched * (ss_w + wl[-7] + wl[-16] + cin - wl - 65536*cw)
        if self.mask.sched {
            for l in 0..4 {
                let sum = if l == 0 {
                    ss_w[l].clone() + wl7[l].clone() + wl16[l].clone()
                } else {
                    ss_w[l].clone() + wl7[l].clone() + wl16[l].clone() + cw[l - 1].clone()
                };
                eval.add_constraint(
                    is_sched.clone() * (sum - wl0[l].clone() - cw[l].clone() * two_16),
                );
            }
        }

        // Precompute T1 limbs
        if self.mask.rounda || self.mask.rounde {
            let mut ch_bits = Vec::with_capacity(64);
            for i in 0..64 {
                ch_bits.push(ch_bit(e1[i].clone(), e2[i].clone(), e3[i].clone()));
            }
            let t1_limbs: [E::F; 4] = core::array::from_fn(|l| {
                let ch_l = pack_16_bits(&ch_bits[l * 16..(l + 1) * 16]);
                el4[l].clone() + s1e[l].clone() + ch_l + k[l].clone() + wl0[l].clone()
            });

            // 7. rounda (4)
            if self.mask.rounda {
                for l in 0..4 {
                    let sum = if l == 0 {
                        t1_limbs[l].clone() + s0a_maj[l].clone()
                    } else {
                        t1_limbs[l].clone() + s0a_maj[l].clone() + ca[l - 1].clone()
                    };
                    eval.add_constraint(
                        is_round.clone() * (sum - al0[l].clone() - ca[l].clone() * two_16),
                    );
                }
            }

            // 8. rounde (4)
            if self.mask.rounde {
                for l in 0..4 {
                    let sum = if l == 0 {
                        al4[l].clone() + t1_limbs[l].clone()
                    } else {
                        al4[l].clone() + t1_limbs[l].clone() + ce[l - 1].clone()
                    };
                    eval.add_constraint(
                        is_round.clone() * (sum - el0[l].clone() - ce[l].clone() * two_16),
                    );
                }
            }
        }

        // 9. final (4)
        if self.mask.final_add {
            for l in 0..4 {
                let sum = if l == 0 {
                    al4[l].clone() + k[l].clone()
                } else {
                    al4[l].clone() + k[l].clone() + ca[l - 1].clone()
                };
                eval.add_constraint(fin.clone() * (sum - al0[l].clone() - ca[l].clone() * two_16));
            }
        }

        // 10. output (16)
        if self.mask.output {
            let fin_sels = [&fin3, &fin2, &fin1, &fin0];
            let c64 = BaseField::from_u32_unchecked(64);
            let c128 = BaseField::from_u32_unchecked(128);
            let c256 = BaseField::from_u32_unchecked(256);
            let c512 = BaseField::from_u32_unchecked(512);
            let c1024 = BaseField::from_u32_unchecked(1024);

            for h in 0..4 {
                for l in 0..4 {
                    let pub_limb = BaseField::from_u32_unchecked(self.public_limbs[h][l]);
                    let lhs = if h == 0 && l == 3 {
                        al0[3].clone()
                            - a0[56].clone() * c256
                            - a0[57].clone() * c512
                            - a0[58].clone() * c1024
                            - E::F::from(pub_limb)
                    } else if h == 3 && l == 0 {
                        al0[0].clone()
                            - a0[6].clone() * c64
                            - a0[7].clone() * c128
                            - E::F::from(pub_limb - c64)
                    } else {
                        al0[l].clone() - E::F::from(pub_limb)
                    };
                    eval.add_constraint(fin_sels[h].clone() * lhs);
                }
            }
        }

        eval
    }
}
