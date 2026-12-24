//! Number-theoretic transform over `Z_Q[x]/(x^256 + 1)`, FIPS 204
//! Algorithms 41 and 42: forward to bit-reversed order without reductions
//! after additions, inverse without its final scaling pass (the prepared
//! tables carry that factor).
//!
//! Three departures from the standard's loop, each pinned in `tests.rs`:
//! the 1024 butterflies of each direction are unrolled, so every index and
//! twiddle is a constant (a loop costs a third of a butterfly on SBPF); they
//! are ordered in merged layer pairs, each group of four coefficients
//! crossing two layers while in registers (groups are disjoint and read only
//! their own outputs, so no value changes); and the twiddle product is
//! Plantard's.
//!
//! Plantard admits inputs up to `Q · 2^8`. Forward inputs are at most
//! `Q − 1` in absolute value (`t1 · 2^d`; `z` and `c` are smaller) and grow
//! by at most `(Q + 1)/2` per layer, so outputs are below `2^26`. Inverse
//! inputs are Plantard outputs and at most double per layer.

use crate::params::{N, ROOT_OF_UNITY};
use crate::reduce::{PlantardConst, pow_mod};

/// The twiddles `ζ^BitRev8(k)`; index 0 is unused and zero.
pub const PLANTARD: [PlantardConst; N] = {
    let mut table = [PlantardConst::for_factor(0); N];
    let mut k = 1;
    while k < N {
        table[k] = PlantardConst::for_factor(pow_mod(ROOT_OF_UNITY, (k as u8).reverse_bits()));
        k += 1;
    }
    table
};

// The bounds in tests.rs rule out coefficient overflow. Explicit wrapping
// keeps the unrolled butterflies within SBPF jump range even when the
// consuming program enables overflow checks.

/// `a[j], a[j + len] ← a[j] + t, a[j] − t` with `t ≡ ζ · a[j + len]`.
#[inline(always)]
const fn ct(a: &mut [i64; N], j: usize, len: usize, zeta: PlantardConst) {
    let t = zeta.mul(a[j + len]);
    a[j + len] = a[j].wrapping_sub(t);
    a[j] = a[j].wrapping_add(t);
}

/// `a[j], a[j + len] ← a[j] + a[j + len], t` with
/// `t ≡ −ζ · (a[j] − a[j + len])`: the standard's negated twiddle, moved into
/// the difference.
#[inline(always)]
fn gs(a: &mut [i64; N], j: usize, len: usize, zeta: PlantardConst) {
    let t = a[j];
    let u = a[j + len];
    a[j] = t.wrapping_add(u);
    a[j + len] = zeta.mul(u.wrapping_sub(t));
}

/// Group `g` of the 64 that cross forward layers `len` and `len / 2`.
#[inline(always)]
const fn ct4(a: &mut [i64; N], len: usize, g: usize) {
    let half = len / 2;
    let block = g / half;
    let j = 2 * len * block + g % half;
    let k = N / (2 * len) + block;
    ct(a, j, len, PLANTARD[k]);
    ct(a, j + half, len, PLANTARD[k]);
    ct(a, j, half, PLANTARD[2 * k]);
    ct(a, j + len, half, PLANTARD[2 * k + 1]);
}

/// Group `g` of the 64 that cross inverse layers `len` and `2 · len`.
#[inline(always)]
fn gs4(a: &mut [i64; N], len: usize, g: usize) {
    let block = g / len;
    let j = 4 * len * block + g % len;
    let k = N / (2 * len) - 1 - block;
    gs(a, j, len, PLANTARD[2 * k + 1]);
    gs(a, j + 2 * len, len, PLANTARD[2 * k]);
    gs(a, j, 2 * len, PLANTARD[k]);
    gs(a, j + len, 2 * len, PLANTARD[k]);
}

/// `$group(a, len, g)` for every `g` in `0..64`, written out.
macro_rules! unroll {
    ($group:ident, $a:ident, $len:literal) => {
        unroll!($group, $a, $len, 0 8 16 24 32 40 48 56)
    };
    ($group:ident, $a:ident, $len:literal, $($g:literal)*) => {$(
        $group($a, $len, $g);
        $group($a, $len, $g + 1);
        $group($a, $len, $g + 2);
        $group($a, $len, $g + 3);
        $group($a, $len, $g + 4);
        $group($a, $len, $g + 5);
        $group($a, $len, $g + 6);
        $group($a, $len, $g + 7);
    )*};
}

/// Forward NTT in place, output in bit-reversed order.
pub const fn ntt(a: &mut [i64; N]) {
    unroll!(ct4, a, 128);
    unroll!(ct4, a, 32);
    unroll!(ct4, a, 8);
    unroll!(ct4, a, 2);
}

/// Inverse NTT in place, without the standard's final `× 1/256`. Inputs in
/// `[−(Q+1)/2, (Q−1)/2]`; outputs unreduced, at most `128 · (Q + 1) < 2^30`
/// in absolute value.
pub fn invntt(a: &mut [i64; N]) {
    unroll!(gs4, a, 1);
    unroll!(gs4, a, 4);
    unroll!(gs4, a, 16);
    unroll!(gs4, a, 64);
}
