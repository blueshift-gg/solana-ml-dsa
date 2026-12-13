//! `UseHint ∘ Decompose`, FIPS 204 Algorithms 36 and 40, for both `γ2` of
//! Table 1, pinned against their definitions on every representative and
//! both hint values in `tests.rs`.

use crate::params::Q;
use crate::scheme::Scheme;

/// The `w1` coefficient of a standard representative `a` under hint `h`.
///
/// `a1` is PQClean's high-bits estimate (`rounding.c`): `⌊(⌊(a + 127) /
/// 128⌋ · 11275 + 2^23) / 2^24⌋ ∈ [0, 44]` for `γ2 = (q − 1)/88`, and
/// `⌊(⌊(a + 127) / 128⌋ · 1025 + 2^21) / 2^22⌋ ∈ [0, 16]` for `(q − 1)/32`.
/// It is exact except that `m = (q − 1)/(2γ2)` stands for the wrap `r+ − r0
/// = q − 1`, where Decompose yields `(0, r0 − 1)` with a negative low part.
/// Otherwise the low part is `a − a1 · 2γ2 ∈ (−γ2, γ2]`, so its sign needs
/// no reduction. UseHint then moves `a1` by one modulo `m` in the direction
/// of the low part's sign.
#[inline(always)]
pub const fn w1_coefficient<S: Scheme>(a: i64, hint: bool) -> i64 {
    let m = const { (Q - 1) / (2 * S::GAMMA2) };
    // PQClean's constants for the two γ2 of Table 1, and no other.
    let (multiplier, shift) = const {
        match (Q - 1) / (2 * S::GAMMA2) {
            44 => (11275, 24),
            16 => (1025, 22),
            _ => panic!("γ2 outside FIPS 204 Table 1"),
        }
    };
    let mut a1 = (a + 127) >> 7;
    a1 = (a1 * multiplier + (1 << (shift - 1))) >> shift;
    let mut positive = a - a1 * 2 * S::GAMMA2 > 0;
    if a1 == m {
        a1 = 0;
        positive = false;
    }
    if !hint {
        a1
    } else if positive {
        if a1 == m - 1 { 0 } else { a1 + 1 }
    } else if a1 == 0 {
        m - 1
    } else {
        a1 - 1
    }
}
