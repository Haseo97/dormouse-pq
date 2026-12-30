//! Integer-only QM31 kernels for the verifier. They return exactly the same canonical values as
//! the generic code in `constraints.rs` (see the unit tests below), with fewer reductions.
//!
//! A QM31 value is `[a0, a1, a2, a3]` = `(a0 + a1*i) + (a2 + a3*i)*u`, `i^2 = -1`, `u^2 = 2 + i`,
//! with every coordinate in `0..P`, `P = 2^31 - 1`.

use crate::params::{M31_P, N_LIMBS_FQ, N_TABLE_MULTIPLES};

pub type Q = [u32; 4];
const P64: u64 = M31_P as u64;

/// Largest operand length multiplied directly. Larger operands are split (Karatsuba).
const LEAF: usize = 13;
const LEAF_OUT: usize = 2 * LEAF - 1;

/// `v mod P` for ANY `u64`.
#[inline(always)]
fn reduce_wide(v: u64) -> u32 {
    let v = (v & P64).wrapping_add(v >> 31); // < 2^31 + 2^33
    let v = ((v & P64).wrapping_add(v >> 31)) as u32; // < 2^31 + 8
    if v >= M31_P { v.wrapping_sub(M31_P) } else { v }
}

/// Congruent to `v` mod P and `< 2^34`, so 2^30 of these fit in one `u64`.
#[inline(always)]
fn partial(v: u64) -> u64 {
    (v & P64).wrapping_add(v >> 31)
}

#[inline(always)]
fn add1(a: u32, b: u32) -> u32 {
    let s = a.wrapping_add(b); // < 2^32
    if s >= M31_P { s.wrapping_sub(M31_P) } else { s }
}

#[inline(always)]
fn sub1(a: u32, b: u32) -> u32 {
    if a >= b { a.wrapping_sub(b) } else { a.wrapping_add(M31_P).wrapping_sub(b) }
}

#[inline(always)]
fn add4(a: Q, b: Q) -> Q {
    [add1(a[0], b[0]), add1(a[1], b[1]), add1(a[2], b[2]), add1(a[3], b[3])]
}

#[inline(always)]
fn sub4(a: Q, b: Q) -> Q {
    [sub1(a[0], b[0]), sub1(a[1], b[1]), sub1(a[2], b[2]), sub1(a[3], b[3])]
}

/// The rows of the matrix "multiply by `a`", computed once per left operand.
#[derive(Clone, Copy)]
struct Prep {
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    n1: u64,
    n3: u64,
    t: u64,
    s: u64,
    ns: u64,
}

impl Prep {
    #[inline(always)]
    fn new(a: Q) -> Self {
        let [a0, a1, a2, a3] = [a[0] as u64, a[1] as u64, a[2] as u64, a[3] as u64];
        let (n1, n3) = (P64.wrapping_sub(a1), P64.wrapping_sub(a3));
        // (2 + i)(a2 + a3*i) = t + s*i
        let t = reduce_wide(a2.wrapping_add(a2).wrapping_add(n3)) as u64;
        let s = reduce_wide(a3.wrapping_add(a3).wrapping_add(a2)) as u64;
        Self { a0, a1, a2, a3, n1, n3, t, s, ns: P64.wrapping_sub(s) }
    }

    /// Adds `a * b` to `acc`. Each row is a sum of four products of values `<= P`, so it is
    /// below `4 * P^2 < 2^64` before `partial`.
    #[inline(always)]
    fn mul_acc(&self, b: &Q, acc: &mut [u64; 4]) {
        let [b0, b1, b2, b3] = [b[0] as u64, b[1] as u64, b[2] as u64, b[3] as u64];
        #[inline(always)]
        fn row(x: [u64; 4], b0: u64, b1: u64, b2: u64, b3: u64) -> u64 {
            partial(
                x[0].wrapping_mul(b0)
                    .wrapping_add(x[1].wrapping_mul(b1))
                    .wrapping_add(x[2].wrapping_mul(b2))
                    .wrapping_add(x[3].wrapping_mul(b3)),
            )
        }
        acc[0] = acc[0].wrapping_add(row([self.a0, self.n1, self.t, self.ns], b0, b1, b2, b3));
        acc[1] = acc[1].wrapping_add(row([self.a1, self.a0, self.s, self.t], b0, b1, b2, b3));
        acc[2] = acc[2].wrapping_add(row([self.a2, self.n3, self.a0, self.n1], b0, b1, b2, b3));
        acc[3] = acc[3].wrapping_add(row([self.a3, self.a2, self.a1, self.a0], b0, b1, b2, b3));
    }
}

#[inline(always)]
fn finish(acc: &[u64; 4]) -> Q {
    [reduce_wide(acc[0]), reduce_wide(acc[1]), reduce_wide(acc[2]), reduce_wide(acc[3])]
}

/// `out[0..2n-1] = a * b` for `n = a.len() = b.len() <= LEAF`.
#[inline(never)]
fn mul_leaf(a: &[Q], b: &[Q], out: &mut [Q]) {
    let n = a.len();
    let mut acc = [[0u64; 4]; LEAF_OUT];
    for (i, x) in a.iter().enumerate() {
        let p = Prep::new(*x);
        for (y, slot) in b.iter().zip(acc[i..].iter_mut()) {
            p.mul_acc(y, slot);
        }
    }
    for (o, s) in out[..2 * n - 1].iter_mut().zip(acc.iter()) {
        *o = finish(s);
    }
}

/// `out[0..2n-1] = a * b` as polynomials. `scratch` needs at least `4 * n + 8` entries.
fn mul_poly(a: &[Q], b: &[Q], out: &mut [Q], scratch: &mut [Q]) {
    let n = a.len();
    if n <= LEAF {
        mul_leaf(a, b, out);
        return;
    }
    let m = n / 2;
    let h = n - m; // h == m or h == m + 1
    let (a0, a1) = a.split_at(m);
    let (b0, b1) = b.split_at(m);

    let (sa, rest) = scratch.split_at_mut(h);
    let (sb, rest) = rest.split_at_mut(h);
    let (z1, rest) = rest.split_at_mut(2 * h - 1);
    sa.copy_from_slice(a1);
    sb.copy_from_slice(b1);
    for i in 0..m {
        sa[i] = add4(sa[i], a0[i]);
        sb[i] = add4(sb[i], b0[i]);
    }
    mul_poly(sa, sb, z1, rest);

    mul_poly(a0, b0, &mut out[..2 * m - 1], rest);
    out[2 * m - 1] = [0; 4];
    mul_poly(a1, b1, &mut out[2 * m..2 * n - 1], rest);

    for i in 0..2 * h - 1 {
        let mut z = sub4(z1[i], out[2 * m + i]);
        if i < 2 * m - 1 {
            z = sub4(z, out[i]);
        }
        z1[i] = z;
    }
    for i in 0..2 * h - 1 {
        out[m + i] = add4(out[m + i], z1[i]);
    }
}

/// `S_k = sum_{i+j=k} p_i q_j + 19 * sum_{i+j=k+51} p_i q_j` for `k in 0..51`.
#[inline(never)]
pub fn fold_conv51(p: &[Q; N_LIMBS_FQ], q: &[Q; N_LIMBS_FQ]) -> [Q; N_LIMBS_FQ] {
    let mut c = [[0u32; 4]; 2 * N_LIMBS_FQ - 1];
    let mut scratch = [[0u32; 4]; 4 * N_LIMBS_FQ + 8];
    mul_poly(p, q, &mut c, &mut scratch);
    core::array::from_fn(|k| {
        if k + N_LIMBS_FQ < c.len() {
            let (lo, hi) = (c[k], c[k + N_LIMBS_FQ]);
            core::array::from_fn(|x| {
                reduce_wide((lo[x] as u64).wrapping_add((hi[x] as u64).wrapping_mul(19)))
            })
        } else {
            c[k]
        }
    })
}

/// For every limb `l`: `sel_t[l] = sum_j (pos_j - neg_j) * ta_{j,l}` and
/// `sel_xy[l] = sum_j (pos_j * ta_{j,l} + neg_j * tb_{j,l})`.
/// `ta` and `tb` hold `8 * 51` values, index `j * 51 + l`.
#[inline(never)]
pub fn table_select_sums(
    pos: &[Q; N_TABLE_MULTIPLES],
    neg: &[Q; N_TABLE_MULTIPLES],
    ta: &[Q],
    tb: &[Q],
) -> ([Q; N_LIMBS_FQ], [Q; N_LIMBS_FQ]) {
    let mut acc_t = [[0u64; 4]; N_LIMBS_FQ];
    let mut acc_xy = [[0u64; 4]; N_LIMBS_FQ];
    for j in 0..N_TABLE_MULTIPLES {
        let (pp, pn, pd) =
            (Prep::new(pos[j]), Prep::new(neg[j]), Prep::new(sub4(pos[j], neg[j])));
        let row_a = &ta[j * N_LIMBS_FQ..(j + 1) * N_LIMBS_FQ];
        let row_b = &tb[j * N_LIMBS_FQ..(j + 1) * N_LIMBS_FQ];
        for l in 0..N_LIMBS_FQ {
            pd.mul_acc(&row_a[l], &mut acc_t[l]);
            pp.mul_acc(&row_a[l], &mut acc_xy[l]);
            pn.mul_acc(&row_b[l], &mut acc_xy[l]);
        }
    }
    (core::array::from_fn(|l| finish(&acc_t[l])), core::array::from_fn(|l| finish(&acc_xy[l])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mul_ref(a: Q, b: Q) -> Q {
        let p = M31_P as u128;
        let m = |x: u32, y: u32| (x as u128) * (y as u128) % p;
        let cm = |x: [u32; 2], y: [u32; 2]| -> [u128; 2] {
            [(m(x[0], y[0]) + p - m(x[1], y[1])) % p, (m(x[0], y[1]) + m(x[1], y[0])) % p]
        };
        let (a0, a1, b0, b1) = ([a[0], a[1]], [a[2], a[3]], [b[0], b[1]], [b[2], b[3]]);
        let (ac, bd, ad, bc) = (cm(a0, b0), cm(a1, b1), cm(a0, b1), cm(a1, b0));
        // (2 + i) * bd
        let r = [(2 * bd[0] + p - bd[1]) % p, (bd[0] + 2 * bd[1]) % p];
        [
            ((ac[0] + r[0]) % p) as u32,
            ((ac[1] + r[1]) % p) as u32,
            ((ad[0] + bc[0]) % p) as u32,
            ((ad[1] + bc[1]) % p) as u32,
        ]
    }

    fn add_ref(a: Q, b: Q) -> Q {
        core::array::from_fn(|i| ((a[i] as u64 + b[i] as u64) % P64) as u32)
    }

    struct Rng(u64);
    impl Rng {
        /// Every fourth coordinate or so is an edge value (0, 1, P - 1, P - 2).
        fn m31(&mut self) -> u32 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            match z >> 60 {
                0 => 0,
                1 => 1,
                2 => M31_P - 1,
                3 => M31_P - 2,
                _ => ((z & 0xFFFF_FFFF_FFFF) % P64) as u32,
            }
        }
        fn q(&mut self) -> Q {
            core::array::from_fn(|_| self.m31())
        }
    }

    fn check_conv(p: &[Q; 51], q: &[Q; 51]) {
        let fast = fold_conv51(p, q);
        for k in 0..51 {
            let (mut lo, mut hi) = ([0u32; 4], [0u32; 4]);
            for i in 0..51 {
                for j in 0..51 {
                    if i + j == k {
                        lo = add_ref(lo, mul_ref(p[i], q[j]));
                    } else if i + j == k + 51 {
                        hi = add_ref(hi, mul_ref(p[i], q[j]));
                    }
                }
            }
            assert_eq!(fast[k], add_ref(lo, mul_ref(hi, [19, 0, 0, 0])), "limb {k}");
        }
    }

    #[test]
    fn fold_conv51_matches_schoolbook() {
        let mut r = Rng(7);
        for _ in 0..40 {
            let p: [Q; 51] = core::array::from_fn(|_| r.q());
            let q: [Q; 51] = core::array::from_fn(|_| r.q());
            check_conv(&p, &q);
        }
        // Largest possible values in every coordinate
        check_conv(&[[M31_P - 1; 4]; 51], &[[M31_P - 1; 4]; 51]);
        check_conv(&[[0; 4]; 51], &[[M31_P - 1; 4]; 51]);
        // One non-zero limb at a time: every (i, j) pair lands in the right output limb
        for i in 0..51 {
            let mut p = [[0u32; 4]; 51];
            p[i] = r.q();
            let q: [Q; 51] = core::array::from_fn(|_| r.q());
            check_conv(&p, &q);
        }
    }

    #[test]
    fn table_select_sums_matches_reference() {
        let mut r = Rng(11);
        for round in 0..20 {
            let mut v = || if round == 0 { [M31_P - 1; 4] } else { r.q() };
            let pos: [Q; 8] = core::array::from_fn(|_| v());
            let neg: [Q; 8] = core::array::from_fn(|_| v());
            let ta: [Q; 408] = core::array::from_fn(|_| v());
            let tb: [Q; 408] = core::array::from_fn(|_| v());
            let (st, sxy) = table_select_sums(&pos, &neg, &ta, &tb);
            for l in 0..51 {
                let (mut t, mut xy) = ([0u32; 4], [0u32; 4]);
                for j in 0..8 {
                    let minus = mul_ref(neg[j], [M31_P - 1, 0, 0, 0]);
                    t = add_ref(t, mul_ref(add_ref(pos[j], minus), ta[j * 51 + l]));
                    xy = add_ref(xy, mul_ref(pos[j], ta[j * 51 + l]));
                    xy = add_ref(xy, mul_ref(neg[j], tb[j * 51 + l]));
                }
                assert_eq!(st[l], t, "sel_t limb {l}");
                assert_eq!(sxy[l], xy, "sel_xy limb {l}");
            }
        }
    }
}
