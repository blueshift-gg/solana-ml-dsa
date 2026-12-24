//! `UseHint ∘ Decompose` for `γ2 = (Q − 1) / 88`, FIPS 204 Algorithms 36
//! and 40, pinned against their definitions on every representative and
//! both hint values in `tests.rs`.

use crate::params::{GAMMA2, Q};

/// `m = (Q − 1) / 2γ2`, the number of values of `w1`.
const M: i64 = (Q - 1) / (2 * GAMMA2);
/// The largest `w1`.
const MAX: i64 = M - 1;

/// The `w1` coefficient of a standard representative `a` under hint `h`.
///
/// `a1 = ⌊(⌊(a + 127) / 128⌋ · 11275 + 2^23) / 2^24⌋ ∈ [0, m]` estimates
/// `a / 2γ2` to the nearest integer: `2γ2 = 128 · 1488`, and `11275 =
/// round(2^24 / 1488)`. It is exact except that `m` stands for the wrap
/// `r+ − r0 = Q − 1`, where Decompose yields `(0, r0 − 1)` with a negative
/// low part. Otherwise the low part is `a − a1 · 2γ2 ∈ (−γ2, γ2]`, so its
/// sign needs no reduction. UseHint then moves `a1` by one modulo `m` in the
/// direction of the low part's sign.
///
/// The result is below `m` but stays an `i64`: returning `u8` makes SBPF mask
/// it at each use, 512 CU per verification.
#[inline(always)]
pub fn w1_coefficient(a: i64, hint: bool) -> i64 {
    let mut a1 = a.wrapping_add(127) >> 7;
    a1 = a1.wrapping_mul(11275).wrapping_add(1 << 23) >> 24;
    let mut positive = a > a1.wrapping_mul(2 * GAMMA2);
    // With or without a hint, so before the return below.
    if a1 == M {
        a1 = 0;
        positive = false;
    }
    if !hint {
        a1
    } else if positive {
        if a1 == MAX { 0 } else { a1 + 1 }
    } else if a1 == 0 {
        MAX
    } else {
        a1 - 1
    }
}
