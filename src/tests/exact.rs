//! Exact oracle for the optimised row pipeline. Every departure from the
//! reference (64-bit storage, written-out merged transforms, Plantard
//! arithmetic, one reduction per row, the `−f` tables, the fused tail) is
//! checked here against plain modular arithmetic in `i128` from the FIPS
//! 204 definitions, on random inputs and on edge inputs no valid signature
//! produces: the packed `w1Encode` bytes must be identical.

extern crate std;

use std::{vec, vec::Vec};

use crate::hints::ValidatedHints;
use crate::ml_dsa_44::{INVNTT_SCALE, PreparedPoly};
use crate::params::{
    BETA, GAMMA1, GAMMA2, K, L, N, OMEGA, POLYVECH_PACKEDBYTES, POLYW1_PACKEDBYTES,
    POLYZ_PACKEDBYTES, Q, ROOT_OF_UNITY, TAU,
};
use crate::poly::Poly;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn modq(x: i128) -> i128 {
    x.rem_euclid(Q as i128)
}

fn pow(mut b: i128, mut e: u64) -> i128 {
    let mut r = 1;
    b = modq(b);
    while e > 0 {
        if e & 1 == 1 {
            r = modq(r * b);
        }
        b = modq(b * b);
        e >>= 1;
    }
    r
}

/// FIPS 204 Algorithm 41 in exact arithmetic (bit-reversed output order).
fn ntt_exact(a: &[i128; N]) -> [i128; N] {
    let mut a = *a;
    let mut m = 0usize;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let zeta = pow(ROOT_OF_UNITY as i128, (m as u8).reverse_bits() as u64);
            for j in start..start + len {
                let t = modq(zeta * a[j + len]);
                a[j + len] = modq(a[j] - t);
                a[j] = modq(a[j] + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    a
}

/// FIPS 204 Algorithm 42 in exact arithmetic, including the `1/256`.
fn invntt_exact(a: &[i128; N]) -> [i128; N] {
    let mut a = *a;
    let mut m = 256usize;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let zeta = modq(-pow(ROOT_OF_UNITY as i128, (m as u8).reverse_bits() as u64));
            for j in start..start + len {
                let t = a[j];
                a[j] = modq(t + a[j + len]);
                a[j + len] = modq(zeta * (t - a[j + len]));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    let inv256 = pow(256, Q as u64 - 2);
    a.map(|v| modq(v * inv256))
}

/// Algorithm 36.
fn decompose(r: i128) -> (i128, i128) {
    let alpha = 2 * GAMMA2 as i128;
    let mut r0 = r.rem_euclid(alpha);
    if r0 > alpha / 2 {
        r0 -= alpha;
    }
    if r - r0 == Q as i128 - 1 {
        (0, r0 - 1)
    } else {
        ((r - r0) / alpha, r0)
    }
}

/// Algorithm 40.
fn use_hint(h: bool, r: i128) -> i128 {
    let m = (Q as i128 - 1) / (2 * GAMMA2 as i128);
    let (r1, r0) = decompose(r);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

/// Exact `w1Encode(UseHint(h, INTT(Σ_j a_j ∘ NTT(z_j) − NTT(c) ∘ t)))`.
fn reference_row(
    a: &[[i128; N]; L],
    z: &[[i128; N]; L],
    c: &[i128; N],
    t: &[i128; N],
    bits: &[u64; 4],
) -> [u8; POLYW1_PACKEDBYTES] {
    let z_hat: Vec<[i128; N]> = z.iter().map(ntt_exact).collect();
    let c_hat = ntt_exact(c);
    let mut acc = [0i128; N];
    for k in 0..N {
        let mut s = 0;
        for j in 0..L {
            s += a[j][k] * z_hat[j][k];
        }
        acc[k] = modq(s - c_hat[k] * t[k]);
    }
    let w = invntt_exact(&acc);
    let mut out = [0u8; POLYW1_PACKEDBYTES];
    for i in 0..N / 4 {
        let w1: Vec<u8> = (0..4)
            .map(|d| {
                let k = 4 * i + d;
                use_hint((bits[k / 64] >> (k % 64)) & 1 == 1, w[k]) as u8
            })
            .collect();
        out[3 * i] = w1[0] | (w1[1] << 6);
        out[3 * i + 1] = (w1[1] >> 2) | (w1[2] << 4);
        out[3 * i + 2] = (w1[2] >> 4) | (w1[3] << 2);
    }
    out
}

/// The crate's pipeline on the same inputs: `z` through `z_unpack` (from
/// packed 18-bit fields) and `ntt`, `c` through `ntt`, then `row_lazy`,
/// `invntt`, `finish_row`.
fn optimised_row(
    row: &[PreparedPoly; L + 1],
    z_packed: &[[u8; POLYZ_PACKEDBYTES]; L],
    c: &[i128; N],
    bits: &[u64; 4],
) -> [u8; POLYW1_PACKEDBYTES] {
    let mut z_hat = [Poly::ZERO; L];
    for j in 0..L {
        // A bound of γ1 + 1 admits every encodable coefficient: the oracle
        // covers the arithmetic, not the norm check.
        z_hat[j].z_unpack::<{ GAMMA1 + 1 }>(&z_packed[j]).unwrap();
        z_hat[j].ntt();
    }
    let mut c_hat = Poly::ZERO;
    for (dst, &src) in c_hat.coeffs.iter_mut().zip(c) {
        *dst = src as i64;
    }
    c_hat.ntt();
    let mut w = Poly::ZERO;
    w.row_lazy(row, &z_hat.each_ref(), &c_hat);
    w.invntt();
    let mut out = [0u8; POLYW1_PACKEDBYTES];
    w.finish_row(bits, &mut out);
    out
}

/// Packs `z` coefficients (each in `(−γ1, γ1]`) as `γ1 − z` in 18-bit fields.
fn pack_z(z: &[i128; N]) -> [u8; POLYZ_PACKEDBYTES] {
    let mut out = [0u8; POLYZ_PACKEDBYTES];
    for i in 0..N / 4 {
        let f: Vec<u64> = (0..4)
            .map(|d| (GAMMA1 as i128 - z[4 * i + d]) as u64)
            .collect();
        let lo = f[0] | (f[1] << 18) | (f[2] << 36) | (f[3] << 54);
        out[9 * i..9 * i + 8].copy_from_slice(&lo.to_le_bytes());
        out[9 * i + 8] = (f[3] >> 10) as u8;
    }
    out
}

/// Asserts that both pipelines agree on one row. `word`, `z` and `sign`
/// produce each stored key word, `z` coefficient and nonzero challenge
/// coefficient; the challenge's positions and the hints are random.
fn check_row(
    rng: &mut Rng,
    word: impl Fn(&mut Rng) -> u32,
    z: impl Fn(&mut Rng) -> i64,
    sign: impl Fn(&mut Rng) -> i128,
    what: &str,
) {
    let mut row = [PreparedPoly::ZERO; L + 1];
    for poly in &mut row {
        for k in 0..N {
            poly.set_coefficient(k, word(rng));
        }
    }
    // A stored word is `−f` times the polynomial's coefficient, modulo Q.
    let unscale = pow(-INVNTT_SCALE as i128, Q as u64 - 2);
    let polys = row
        .each_ref()
        .map(|p| core::array::from_fn(|k| modq(p.coefficient(k) as i128 * unscale)));
    let (t, a) = polys.split_last().unwrap();
    let z: [[i128; N]; L] = core::array::from_fn(|_| core::array::from_fn(|_| z(rng) as i128));
    let mut c = [0i128; N];
    for _ in 0..TAU {
        loop {
            let i = rng.below(N as u64) as usize;
            if c[i] == 0 {
                c[i] = sign(rng);
                break;
            }
        }
    }
    let bits: [u64; 4] = core::array::from_fn(|_| rng.next());
    assert_eq!(
        reference_row(a.try_into().unwrap(), &z, &c, t, &bits),
        optimised_row(&row, &z.each_ref().map(pack_z), &c, &bits),
        "{what}"
    );
}

fn random_word(rng: &mut Rng) -> u32 {
    rng.below(Q as u64) as u32
}

/// Anywhere in the range the norm check accepts.
fn random_z(rng: &mut Rng) -> i64 {
    let max = GAMMA1 - BETA - 1;
    rng.below(2 * max as u64 + 1) as i64 - max
}

fn random_sign(rng: &mut Rng) -> i128 {
    1 - 2 * rng.below(2) as i128
}

/// Every combination of edge values: stored words at zero, at the largest
/// one preparation writes and at the largest `u32`; `z` at the two ends of
/// its encoding, alone and mixed; the challenge's signs all alike and mixed.
fn check_edges(rng: &mut Rng) {
    const Z_MIN: i64 = 1 - GAMMA1;
    const Z_MAX: i64 = GAMMA1;
    for word in [0, Q as u32 - 1, u32::MAX] {
        for z in [[Z_MIN; 2], [Z_MAX; 2], [Z_MIN, Z_MAX]] {
            for sign in [[-1; 2], [1; 2], [-1, 1]] {
                check_row(
                    rng,
                    |_| word,
                    |rng| z[rng.below(2) as usize],
                    |rng| sign[rng.below(2) as usize],
                    &std::format!("word {word}, z {z:?}, sign {sign:?}"),
                );
            }
        }
    }
}

#[test]
fn random_rows_match_exact_arithmetic() {
    let mut rng = Rng(0x6a09_e667_f3bc_c908);
    for i in 0..40 {
        check_row(
            &mut rng,
            random_word,
            random_z,
            random_sign,
            &std::format!("case {i}"),
        );
    }
}

/// Inputs at their edges. That no intermediate value leaves its range on any
/// input is `every_bound_the_arithmetic_relies_on_holds`.
#[test]
fn edge_rows_match_exact_arithmetic() {
    let mut rng = Rng(0xbb67_ae85_84ca_a73b);
    check_edges(&mut rng);
    // Any stored bytes are some key: words above Q act as their residues.
    check_row(
        &mut rng,
        |rng| rng.next() as u32,
        random_z,
        random_sign,
        "any u32 word",
    );
    // z = 0: the row is −c ∘ t alone.
    check_row(&mut rng, random_word, |_| 0, random_sign, "zero z");
}

#[test]
fn hint_bitmap_matches_the_encoding() {
    // A hint block with indices in every polynomial maps to the bits the
    // exact oracle reads.
    let mut hints = [0u8; POLYVECH_PACKEDBYTES];
    let lists: [Vec<u8>; K] = [vec![0, 1, 255], vec![7], vec![], vec![3, 64, 128, 200]];
    let mut k = 0;
    for (i, list) in lists.iter().enumerate() {
        for &idx in list {
            hints[k] = idx;
            k += 1;
        }
        hints[OMEGA + i] = k as u8;
    }
    let hints = ValidatedHints::new(&hints).unwrap();
    for (i, list) in lists.iter().enumerate() {
        let bits = hints.bitmap(i);
        for idx in 0..N {
            let set = (bits[idx / 64] >> (idx % 64)) & 1 == 1;
            assert_eq!(set, list.contains(&(idx as u8)), "poly {i}, index {idx}");
        }
    }
}

/// The heavy run:
/// `cargo +stable test --release --lib exact_oracle_campaign -- --ignored`.
#[test]
#[ignore]
fn exact_oracle_campaign() {
    let mut rng = Rng(0x3c6e_f372_fe94_f82b);
    for i in 0..20_000 {
        check_row(
            &mut rng,
            random_word,
            random_z,
            random_sign,
            &std::format!("case {i}"),
        );
    }
    for _ in 0..75 {
        check_edges(&mut rng);
    }
}
