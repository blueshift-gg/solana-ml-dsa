//! Reduction modulo Q on 64-bit coefficients. Products are reduced by
//! Plantard multiplication (Huang, Zhang, Zhao, Liu, Cheung, Koç, Chen,
//! *Improved Plantard Arithmetic for Lattice-based Cryptography*, TCHES 2022,
//! with the 2024 and 2026 corrections) instead of the reference's Montgomery
//! reduction, which `tests.rs` keeps as the oracle. Coefficients are `i64` in
//! memory: SBPF zero-extends 32-bit loads and sign extension costs two
//! instructions per multiply.

use crate::params::Q;

/// For `−2^31 ≤ a ≤ 2^31 − 2^22 − 1`, `r ≡ a (mod Q)` with
/// `−6283009 ≤ r ≤ 6283008`. PQClean's `reduce32`, on an `i64`: the lower
/// bound that `int32_t` implies there is a precondition here.
#[inline(always)]
pub fn reduce32(a: i64) -> i64 {
    let t = a.wrapping_add(1 << 22) >> 23;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// Adds Q if `a` is negative. Branchless because that is cheaper on SBPF;
/// nothing here is secret.
#[inline(always)]
pub const fn caddq(a: i64) -> i64 {
    a.wrapping_add((a >> 63) & Q)
}

/// The standard representative of an inverse-transform output, which is
/// below `2^30` in absolute value.
#[inline(always)]
pub fn canonicalize_invntt(a: i64) -> i64 {
    caddq(reduce32(a))
}

/// `Q^-1 mod 2^64`. `1` is the inverse modulo 2, and each Newton step
/// `x ← x·(2 − Q·x)` doubles the number of correct bits.
pub const QINV64: u64 = {
    let mut x = 1u64;
    let mut step = 0;
    while step < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub((Q as u64).wrapping_mul(x)));
        step += 1;
    }
    x
};

/// Improved Plantard multiplication (Algorithm 10, Theorem 1) with word
/// size `l = 32` and `α = 8`, admitted by `Q < 2^(l − α − 1) = 2^23`.
/// `b_qinv = b · Q^-1 mod 2^64` is precomputed for the constant operand.
/// For `|a|, |b| ≤ Q · 2^α`: `r ≡ a · b · (−2^-64) (mod Q)` and
/// `−(Q+1)/2 ≤ r < Q/2`.
#[inline(always)]
const fn plantard(a: i64, b_qinv: u64) -> i64 {
    const ALPHA: u32 = 8;
    const OFFSET: i64 = 1 << ALPHA;
    let r = a.wrapping_mul(b_qinv as i64) >> 32;
    r.wrapping_add(OFFSET).wrapping_mul(Q) >> 32
}

/// Plantard reduction (Algorithm 13): for `|c| ≤ Q^2 · 2^16`,
/// `r ≡ c · (−2^-64) (mod Q)` and `−(Q+1)/2 ≤ r < Q/2`.
#[inline(always)]
pub const fn plantard_reduce(c: i64) -> i64 {
    plantard(c, QINV64)
}

/// A constant factor `m` in the form Plantard multiplication takes:
/// `b · Q^-1 mod 2^64` with `b ≡ −m · 2^64 (mod Q)` centred.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PlantardConst(u64);

impl PlantardConst {
    /// Compile-time only: [`mul_mod`] is a software routine on SBPF.
    pub const fn for_factor(m: i64) -> Self {
        let mut b = mul_mod(-m, mul_mod(1 << 32, 1 << 32));
        if b > Q / 2 {
            b -= Q;
        }
        Self((b as u64).wrapping_mul(QINV64))
    }

    /// For `|a| ≤ Q · 2^8`: `r ≡ a · m (mod Q)` and `−(Q+1)/2 ≤ r < Q/2`.
    #[inline(always)]
    pub const fn mul(self, a: i64) -> i64 {
        plantard(a, self.0)
    }
}

/// `a · b mod Q` as a standard representative. Compile-time only: the
/// 128-bit remainder is a software routine on SBPF.
const fn mul_mod(a: i64, b: i64) -> i64 {
    ((a as i128 * b as i128).rem_euclid(Q as i128)) as i64
}

/// `base^exp mod Q` as a standard representative. Compile-time only.
pub const fn pow_mod(base: i64, exp: u8) -> i64 {
    let mut acc = 1;
    let mut i = 0;
    while i < exp {
        acc = mul_mod(acc, base);
        i += 1;
    }
    acc
}
