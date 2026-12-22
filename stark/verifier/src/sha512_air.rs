//! WARNING: The seed is masked (blinding) with random rows and `rho` columns; there is no formal
//! zero-knowledge proof and no independent cryptographic review.
//! This proof still reveals the Ed25519 `public_key` and `scalar` (the Ed25519 private key), so it
//! is intended exclusively for after Ed25519 is retired on Stellar; NEVER use it with an active account.
//!
//! SHA-512 one-block + Ed25519 clamp AIR implemented directly via `stwo::core::air::Component`
//! (256 rows, 260 trace cols, 16 preprocessed cols, 292 constraints, max degree 3).

use alloc::vec;
use alloc::vec::Vec;

use num_traits::{One, Zero};
use stwo::core::ColumnVec;
use stwo::core::air::Component;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::Channel;
use stwo::core::circle::CirclePoint;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;

pub const LOG_N_ROWS: u32 = 8;
pub const N_PREPROCESSED_COLS: usize = 16;
pub const N_TRACE_COLS: usize = 260; // 236 base + 12 aux + 12 rho blinding
pub const N_COMPOSITION_COLS: usize = 8;
pub const N_CONSTRAINTS: usize = 292; // 280 original + 12 aux (with rho blinding)

/// Fixed 32-byte domain tag mixed into the Fiat-Shamir channel before all public inputs.
pub const DOMAIN_TAG: [u8; 32] = *b"dormouse-pq/stark-recovery/v0001";

/// Mix ALL public inputs into the channel BEFORE the first commitment in fixed order:
/// domain_tag || public_key || scalar || context, followed by config.mix_into.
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
        let w = u64::from_be_bytes([
            scalar[h * 8],
            scalar[h * 8 + 1],
            scalar[h * 8 + 2],
            scalar[h * 8 + 3],
            scalar[h * 8 + 4],
            scalar[h * 8 + 5],
            scalar[h * 8 + 6],
            scalar[h * 8 + 7],
        ]);
        for l in 0..4 {
            out[h][l] = ((w >> (16 * l)) & 0xFFFF) as u32;
        }
    }
    out
}

#[derive(Clone)]
pub struct Sha512SeedComponent {
    pub public_limbs: [[u32; 4]; 4],
}

impl Sha512SeedComponent {
    pub fn new(scalar: &[u8; 32]) -> Self {
        Self { public_limbs: scalar_to_public_limbs(scalar) }
    }
}

#[inline(always)]
fn xor3(x: SecureField, y: SecureField, z: SecureField) -> SecureField {
    let two = BaseField::from_u32_unchecked(2);
    let four = BaseField::from_u32_unchecked(4);
    let xy = x * y;
    let yz = y * z;
    let xz = x * z;
    let xyz = xy * z;
    (x + y + z) - (xy + yz + xz) * two + xyz * four
}

#[inline(always)]
fn xor2(x: SecureField, y: SecureField) -> SecureField {
    let two = BaseField::from_u32_unchecked(2);
    (x + y) - (x * y) * two
}

#[inline(always)]
fn ch_bit(e: SecureField, f: SecureField, g: SecureField) -> SecureField {
    let one = SecureField::one();
    e * f + (one - e) * g
}

#[inline(always)]
fn maj_bit(a: SecureField, b: SecureField, c: SecureField) -> SecureField {
    let two = BaseField::from_u32_unchecked(2);
    let ab = a * b;
    ab + a * c + b * c - (ab * c) * two
}

#[inline(always)]
fn pack_16_bits(bits: &[SecureField]) -> SecureField {
    let mut acc = SecureField::zero();
    let mut j = 0usize;
    while j < 16 {
        acc += bits[j] * BaseField::from_u32_unchecked(1u32 << j);
        j += 1;
    }
    acc
}

#[inline(always)]
fn pack_3_bits(b0: SecureField, b1: SecureField, b2: SecureField) -> SecureField {
    b0 + b1 * BaseField::from_u32_unchecked(2) + b2 * BaseField::from_u32_unchecked(4)
}

#[inline(always)]
fn pack_2_bits(b0: SecureField, b1: SecureField) -> SecureField {
    b0 + b1 * BaseField::from_u32_unchecked(2)
}

impl Component for Sha512SeedComponent {
    fn n_constraints(&self) -> usize {
        N_CONSTRAINTS
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1
    }

    fn trace_log_degree_bounds(&self) -> TreeVec<ColumnVec<u32>> {
        TreeVec::new(vec![
            vec![LOG_N_ROWS; N_PREPROCESSED_COLS],
            vec![LOG_N_ROWS; N_TRACE_COLS],
        ])
    }

    fn mask_points(
        &self,
        point: CirclePoint<SecureField>,
        max_log_degree_bound: u32,
    ) -> TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>> {
        // Compute ONLY the 8 unique shifted points: offsets 0, -1, -2, -3, -4, -7, -15, -16.
        let step = CanonicCoset::new(max_log_degree_bound).step();
        let neg1 = step.mul_signed(-1).into_ef();
        let neg2 = step.mul_signed(-2).into_ef();
        let neg3 = step.mul_signed(-3).into_ef();
        let neg4 = step.mul_signed(-4).into_ef();
        let neg7 = step.mul_signed(-7).into_ef();
        let neg15 = step.mul_signed(-15).into_ef();
        let neg16 = step.mul_signed(-16).into_ef();

        let p0 = point;
        let pm1 = point + neg1;
        let pm2 = point + neg2;
        let pm3 = point + neg3;
        let pm4 = point + neg4;
        let pm7 = point + neg7;
        let pm15 = point + neg15;
        let pm16 = point + neg16;

        let mut trace_masks = Vec::with_capacity(N_TRACE_COLS);
        // a0..63 and e0..63: [0, -1, -2, -3]
        for _ in 0..128 {
            trace_masks.push(vec![p0, pm1, pm2, pm3]);
        }
        // w0..63: [0, -2, -15]
        for _ in 0..64 {
            trace_masks.push(vec![p0, pm2, pm15]);
        }
        // al0..3, el0..3: [0, -4]
        for _ in 0..8 {
            trace_masks.push(vec![p0, pm4]);
        }
        // wl0..3: [0, -7, -16]
        for _ in 0..4 {
            trace_masks.push(vec![p0, pm7, pm16]);
        }
        // ca[12], ce[12], cw[8], s0a_maj[4], s1e[4], ss_w[4], rho[12]: [0] (56 cols total)
        for _ in 0..56 {
            trace_masks.push(vec![p0]);
        }

        TreeVec::new(vec![vec![], trace_masks])
    }

    fn preprocessed_column_indices(&self) -> ColumnVec<usize> {
        (0..N_PREPROCESSED_COLS).collect()
    }

    fn evaluate_constraint_quotients_at_point(
        &self,
        point: CirclePoint<SecureField>,
        mask: &TreeVec<ColumnVec<Vec<SecureField>>>,
        acc: &mut PointEvaluationAccumulator,
        max_log_degree_bound: u32,
    ) {
        let denom_inv =
            coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let one = SecureField::one();
        let two_16 = BaseField::from_u32_unchecked(65536);

        let pp = &mask[0];
        let tr = &mask[1];

        let is_init = pp[0][0];
        let is_round = pp[1][0];
        let is_sched = pp[2][0];
        let is_pad = pp[3][0];
        let fin0 = pp[4][0];
        let fin1 = pp[5][0];
        let fin2 = pp[6][0];
        let fin3 = pp[7][0];
        let k = [pp[8][0], pp[9][0], pp[10][0], pp[11][0]];
        let m = [pp[12][0], pp[13][0], pp[14][0], pp[15][0]];

        let fin = fin0 + fin1 + fin2 + fin3;
        let act_e = is_init + is_round;
        let act = act_e + fin;
        let not_round = one - is_round;
        let not_sched = one - is_sched;

        // Pre-multiply selectors by denom_inv (algebraically identical by distributivity)
        let act_d = denom_inv * act;
        let act_e_d = denom_inv * act_e;
        let is_init_d = denom_inv * is_init;
        let is_pad_d = denom_inv * is_pad;
        let is_sched_d = denom_inv * is_sched;
        let is_round_d = denom_inv * is_round;
        let fin_d = denom_inv * fin;

        // 1. bool (192): a -> act, e -> is_init + is_round, w -> is_round
        for col in 0..64 {
            let x = tr[col][0];
            acc.accumulate(act_d * (x * x - x));
        }
        for col in 64..128 {
            let x = tr[col][0];
            acc.accumulate(act_e_d * (x * x - x));
        }
        for col in 128..192 {
            let x = tr[col][0];
            acc.accumulate(is_round_d * (x * x - x));
        }

        // 2. carrybool (32): act * (x^2 - x) for ca (204..216), ce (216..228), cw (228..236)
        for col in 204..236 {
            let x = tr[col][0];
            acc.accumulate(act_d * (x * x - x));
        }

        // 3. link (12): al -> act, el -> is_init + is_round, wl -> is_round
        for l in 0..4 {
            let mut sum = SecureField::zero();
            for j in 0..16 {
                sum += tr[l * 16 + j][0] * BaseField::from_u32_unchecked(1u32 << j);
            }
            acc.accumulate(act_d * (tr[192 + l][0] - sum));
        }
        for l in 0..4 {
            let mut sum = SecureField::zero();
            for j in 0..16 {
                sum += tr[64 + l * 16 + j][0] * BaseField::from_u32_unchecked(1u32 << j);
            }
            acc.accumulate(act_e_d * (tr[196 + l][0] - sum));
        }
        for l in 0..4 {
            let mut sum = SecureField::zero();
            for j in 0..16 {
                sum += tr[128 + l * 16 + j][0] * BaseField::from_u32_unchecked(1u32 << j);
            }
            acc.accumulate(is_round_d * (tr[200 + l][0] - sum));
        }

        // 4. init (8): is_init * (al - k) and is_init * (el - m)
        for l in 0..4 {
            acc.accumulate(is_init_d * (tr[192 + l][0] - k[l]));
        }
        for l in 0..4 {
            acc.accumulate(is_init_d * (tr[196 + l][0] - m[l]));
        }

        // 5. pad (4): is_pad * (wl - m)
        for l in 0..4 {
            acc.accumulate(is_pad_d * (tr[200 + l][0] - m[l]));
        }

        let ca: [SecureField; 4] = core::array::from_fn(|l| {
            pack_3_bits(tr[204 + l * 3][0], tr[204 + l * 3 + 1][0], tr[204 + l * 3 + 2][0])
        });
        let ce: [SecureField; 4] = core::array::from_fn(|l| {
            pack_3_bits(tr[216 + l * 3][0], tr[216 + l * 3 + 1][0], tr[216 + l * 3 + 2][0])
        });
        let cw: [SecureField; 4] = core::array::from_fn(|l| {
            pack_2_bits(tr[228 + l * 2][0], tr[228 + l * 2 + 1][0])
        });

        let s0a_maj: [SecureField; 4] = core::array::from_fn(|l| tr[236 + l][0]);
        let s1e: [SecureField; 4] = core::array::from_fn(|l| tr[240 + l][0]);
        let ss_w: [SecureField; 4] = core::array::from_fn(|l| tr[244 + l][0]);
        let rho_s0a: [SecureField; 4] = core::array::from_fn(|l| tr[248 + l][0]);
        let rho_s1e: [SecureField; 4] = core::array::from_fn(|l| tr[252 + l][0]);
        let rho_ssw: [SecureField; 4] = core::array::from_fn(|l| tr[256 + l][0]);

        // Auxiliary degree-3 definitions with rho blinding (12 constraints: ss_w[4], s1e[4], s0a_maj[4])
        {
            let mut s0_bits = [SecureField::zero(); 64];
            let mut s1_bits = [SecureField::zero(); 64];
            for i in 0..64 {
                s0_bits[i] = if i + 7 < 64 {
                    xor3(tr[128 + (i + 1) % 64][2], tr[128 + (i + 8) % 64][2], tr[128 + i + 7][2])
                } else {
                    xor2(tr[128 + (i + 1) % 64][2], tr[128 + (i + 8) % 64][2])
                };
                s1_bits[i] = if i + 6 < 64 {
                    xor3(tr[128 + (i + 19) % 64][1], tr[128 + (i + 61) % 64][1], tr[128 + i + 6][1])
                } else {
                    xor2(tr[128 + (i + 19) % 64][1], tr[128 + (i + 61) % 64][1])
                };
            }
            for l in 0..4 {
                let s1_l = pack_16_bits(&s1_bits[l * 16..(l + 1) * 16]);
                let s0_l = pack_16_bits(&s0_bits[l * 16..(l + 1) * 16]);
                acc.accumulate(denom_inv * (ss_w[l] - s1_l - s0_l - not_sched * rho_ssw[l]));
            }
        }
        {
            let mut big_s1_bits = [SecureField::zero(); 64];
            for i in 0..64 {
                big_s1_bits[i] = xor3(
                    tr[64 + (i + 14) % 64][1],
                    tr[64 + (i + 18) % 64][1],
                    tr[64 + (i + 41) % 64][1],
                );
            }
            for l in 0..4 {
                let s1_l = pack_16_bits(&big_s1_bits[l * 16..(l + 1) * 16]);
                acc.accumulate(denom_inv * (s1e[l] - s1_l - not_round * rho_s1e[l]));
            }
        }
        {
            let mut big_s0_bits = [SecureField::zero(); 64];
            let mut maj_bits = [SecureField::zero(); 64];
            for i in 0..64 {
                big_s0_bits[i] = xor3(
                    tr[(i + 28) % 64][1],
                    tr[(i + 34) % 64][1],
                    tr[(i + 39) % 64][1],
                );
                maj_bits[i] = maj_bit(tr[i][1], tr[i][2], tr[i][3]);
            }
            for l in 0..4 {
                let s0_l = pack_16_bits(&big_s0_bits[l * 16..(l + 1) * 16]);
                let maj_l = pack_16_bits(&maj_bits[l * 16..(l + 1) * 16]);
                acc.accumulate(denom_inv * (s0a_maj[l] - s0_l - maj_l - not_round * rho_s0a[l]));
            }
        }

        // 6. sched (4)
        for l in 0..4 {
            let base = ss_w[l] + tr[200 + l][1] + tr[200 + l][2];
            let sum = if l == 0 { base } else { base + cw[l - 1] };
            acc.accumulate(is_sched_d * (sum - tr[200 + l][0] - cw[l] * two_16));
        }

        // Precompute T1 limbs
        let mut ch_bits = [SecureField::zero(); 64];
        for i in 0..64 {
            ch_bits[i] = ch_bit(tr[64 + i][1], tr[64 + i][2], tr[64 + i][3]);
        }
        let t1_limbs: [SecureField; 4] = core::array::from_fn(|l| {
            let ch_l = pack_16_bits(&ch_bits[l * 16..(l + 1) * 16]);
            tr[196 + l][1] + s1e[l] + ch_l + k[l] + tr[200 + l][0]
        });

        // 7. rounda (4)
        for l in 0..4 {
            let sum = if l == 0 {
                t1_limbs[l] + s0a_maj[l]
            } else {
                t1_limbs[l] + s0a_maj[l] + ca[l - 1]
            };
            acc.accumulate(is_round_d * (sum - tr[192 + l][0] - ca[l] * two_16));
        }

        // 8. rounde (4)
        for l in 0..4 {
            let sum = if l == 0 {
                tr[192 + l][1] + t1_limbs[l]
            } else {
                tr[192 + l][1] + t1_limbs[l] + ce[l - 1]
            };
            acc.accumulate(is_round_d * (sum - tr[196 + l][0] - ce[l] * two_16));
        }

        // 9. final (4)
        for l in 0..4 {
            let sum = if l == 0 {
                tr[192 + l][1] + k[l]
            } else {
                tr[192 + l][1] + k[l] + ca[l - 1]
            };
            acc.accumulate(fin_d * (sum - tr[192 + l][0] - ca[l] * two_16));
        }

        // 10. output (16)
        let fin_sels_d = [denom_inv * fin3, denom_inv * fin2, denom_inv * fin1, denom_inv * fin0];
        let c64 = BaseField::from_u32_unchecked(64);
        let c128 = BaseField::from_u32_unchecked(128);
        let c256 = BaseField::from_u32_unchecked(256);
        let c512 = BaseField::from_u32_unchecked(512);
        let c1024 = BaseField::from_u32_unchecked(1024);

        for h in 0..4 {
            for l in 0..4 {
                let pub_limb = BaseField::from_u32_unchecked(self.public_limbs[h][l]);
                let lhs = if h == 0 && l == 3 {
                    tr[192 + 3][0]
                        - tr[56][0] * c256
                        - tr[57][0] * c512
                        - tr[58][0] * c1024
                        - SecureField::from(pub_limb)
                } else if h == 3 && l == 0 {
                    tr[192][0]
                        - tr[6][0] * c64
                        - tr[7][0] * c128
                        - SecureField::from(pub_limb - c64)
                } else {
                    tr[192 + l][0] - SecureField::from(pub_limb)
                };
                acc.accumulate(fin_sels_d[h] * lhs);
            }
        }
    }
}
