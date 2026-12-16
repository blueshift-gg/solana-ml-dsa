//! `UseHint ∘ Decompose` for `γ2 = (Q − 1) / 88`, FIPS 204 Algorithms 36
//! and 40, pinned against their definitions on every representative and
//! both hint values in `tests.rs`.

use crate::params::{GAMMA2, Q};

/// The `w1` coefficient of a standard representative `a` under hint `h`.
///
/// `a1` is PQClean's high-bits estimate `⌊(⌊(a + 127) / 128⌋ · 11275 +
/// 2^23) / 2^24⌋ ∈ [0, 44]`, exact except that 44 stands for the wrap
/// `r+ − r0 = Q − 1`, where Decompose yields `(0, r0 − 1)` with a negative
/// low part. Otherwise the low part is `a − a1 · 2γ2 ∈ (−γ2, γ2]`, so its
/// sign needs no reduction. UseHint then moves `a1` by one modulo 44 in the
/// direction of the low part's sign.
#[inline(always)]
pub const fn w1_coefficient(a: i64, hint: bool) -> i64 {
    let mut a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    let mut positive = a - a1 * 2 * GAMMA2 > 0;
    if a1 == 44 {
        a1 = 0;
        positive = false;
    }
    if !hint {
        a1
    } else if positive {
        if a1 == 43 { 0 } else { a1 + 1 }
    } else if a1 == 0 {
        43
    } else {
        a1 - 1
    }
}

/// The number of high-bits values, `(Q − 1) / 2γ2 = 44`.
const BUCKETS: u64 = ((Q - 1) / (2 * GAMMA2)) as u64;

/// The largest phase error [`w1_of_phase`] is exact under.
#[cfg(test)]
pub const W1_TOLERANCE: i64 = 1 << 33;

/// `w1_coefficient(a, false)` from the phase of `a` (`reduce::phase`),
/// without the residue: `HighBits(a) = ⌊44 · a / Q + 1/2⌋ mod 44`, and
/// `a / Q` is what a phase holds, so it is the top of `44 · (phase +
/// 2^64 / 88)` with the wrap modulo 44 being the phase's own modulo `2^64`.
///
/// The 44 values split the circle evenly where Decompose gives value 0 one
/// residue more than the others. Each boundary still falls between the
/// same two residues, at least `1/88` of their distance from either, which
/// is `2^64 / 88Q > 2^34` in phase units; pinned on every residue in
/// `tests.rs`.
#[inline(always)]
pub const fn w1_of_phase(p: i64) -> i64 {
    let x = (p as u64).wrapping_add(u64::MAX / (2 * BUCKETS)) >> 32;
    ((x * BUCKETS) >> 32) as i64
}
