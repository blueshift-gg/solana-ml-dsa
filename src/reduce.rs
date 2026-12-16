//! Reduction modulo Q on 64-bit coefficients. `reduce32` and `caddq` are
//! PQClean `reduce.c`; products are reduced by Plantard multiplication
//! (Huang, Zhang, Zhao, Liu, Cheung, Koç, Chen, *Improved Plantard
//! Arithmetic for Lattice-based Cryptography*, TCHES 2022, with the 2024 and
//! 2026 corrections) instead of the reference's Montgomery reduction, which
//! `tests.rs` keeps as the oracle. Coefficients are `i64` in memory: SBPF
//! zero-extends 32-bit loads and sign extension costs two instructions per
//! multiply.

use crate::params::{Q, QINV};

/// For `a ≤ 2^31 − 2^22 − 1`, `r ≡ a (mod Q)` with `|r| ≤ 6283008`.
#[inline(always)]
pub const fn reduce32(a: i64) -> i64 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Adds Q if `a` is negative.
#[inline(always)]
pub const fn caddq(a: i64) -> i64 {
    a + ((a >> 63) & Q)
}

/// `Q^-1 mod 2^64`: one Newton step `x ← x·(2 − Q·x)` on `QINV`.
pub const QINV64: u64 = {
    let x = QINV as u64;
    x.wrapping_mul(2u64.wrapping_sub((Q as u64).wrapping_mul(x)))
};

/// Improved Plantard multiplication (Algorithm 10, Theorem 1) with word
/// size `l = 32` and `α = 8`, admitted by `Q < 2^(l − α − 1) = 2^23`.
/// `b_qinv = b · Q^-1 mod 2^64` is precomputed for the constant operand.
/// For `|a|, |b| ≤ Q · 2^8`: `r ≡ a · b · (−2^-64) (mod Q)` and
/// `−(Q+1)/2 ≤ r < Q/2`. With `b_qinv = QINV64` it is the Plantard
/// reduction (Algorithm 13): for `|c| ≤ Q^2 · 2^16`, `r ≡ c · (−2^-64)`.
#[inline(always)]
pub const fn plantard(a: i64, b_qinv: u64) -> i64 {
    const ALPHA: i64 = 1 << 8;
    let r = a.wrapping_mul(b_qinv as i64) >> 32;
    ((r + ALPHA) * Q) >> 32
}

/// The offset `s = ⌊2^31 / Q⌋ = 256` of [`plantard_canonical`].
const CANONICAL_OFFSET: u64 = (1 << 31) / Q as u64;

// Yang's conditions (Corollary 5.8): `2 ≤ s` and `Q · (s + 1) ≤ 2^32`.
const _: () = assert!(CANONICAL_OFFSET >= 2 && (CANONICAL_OFFSET as i64 + 1) * Q <= 1 << 32);

/// Plantard multiplication by a constant with the standard representative
/// as output: for `|a| ≤ 2^31` and `b_qinv = plantard_constant(m)` (or its
/// wrapping negation, for `−m`), `r = a · m mod Q ∈ [0, Q)`. It is
/// Yang's signed-input, unsigned-output variant (*Short-Limb Modular
/// Multiplication Techniques*, ePrint 2026/1743, Theorem 5.7 and
/// Corollary 5.8): the high word of `a · b_qinv` is read unsigned, offset
/// by `s = ⌊2^31 / Q⌋` modulo `2^32`, and scaled by `Q` into `[0, Q)`.
///
/// The offset is added to the 64-bit product, `s · 2^32`, before the shift:
/// the wrap modulo `2^32` is then the product's own, where a 32-bit add
/// costs three instructions on SBPF, which has no 32-bit arithmetic. Six
/// instructions, against `plantard`'s five plus the `caddq` it needs.
#[inline(always)]
pub const fn plantard_canonical(a: i64, b_qinv: u64) -> i64 {
    let x = (a as u64)
        .wrapping_mul(b_qinv)
        .wrapping_add(CANONICAL_OFFSET << 32)
        >> 32;
    ((x * Q as u64) >> 32) as i64
}

/// `a · b mod Q` as a standard representative. Compile-time only: the
/// 128-bit remainder is a software routine on SBPF.
pub const fn mul_mod(a: i64, b: i64) -> i64 {
    ((a as i128 * b as i128).rem_euclid(Q as i128)) as i64
}

/// The Plantard constant for multiplying by `m`: `b · Q^-1 mod 2^64` with
/// `b ≡ −m · 2^64 (mod Q)` centred, so that `plantard(a, plantard_constant(m))
/// ≡ a · m`. Compile-time only.
pub const fn plantard_constant(m: i64) -> u64 {
    let mut b = mul_mod(-m, mul_mod(1 << 32, 1 << 32));
    if b > Q / 2 {
        b -= Q;
    }
    (b as u64).wrapping_mul(QINV64)
}
