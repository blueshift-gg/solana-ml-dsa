//! Exact oracle for the optimised row pipeline. Every departure from the
//! reference (64-bit storage, written-out merged transforms, Plantard
//! arithmetic, one reduction per row, the `−f` tables, the fused tail) is
//! checked here against plain modular arithmetic in `i128` from the FIPS
//! 204 definitions, on random inputs and on boundary inputs no valid
//! signature produces: the packed `w1Encode` bytes must be identical.

extern crate std;

use std::{vec, vec::Vec};

use crate::codec;
use crate::params::{N, Q};
use crate::poly::Poly;
use crate::scheme::{
    MAX_L, MAX_W1_BYTES, MlDsa44, MlDsa65, MlDsa87, Scheme, w1_bits, w1_bytes, z_bits,
};
use crate::verify::PreparedPoly;

const F: i128 = 41978;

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
            let zeta = pow(1753, (m as u8).reverse_bits() as u64);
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
            let zeta = modq(-pow(1753, (m as u8).reverse_bits() as u64));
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
fn decompose(r: i128, gamma2: i128) -> (i128, i128) {
    let alpha = 2 * gamma2;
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
fn use_hint(h: bool, r: i128, gamma2: i128) -> i128 {
    let m = (Q as i128 - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

/// FIPS 204 Algorithm 16, `SimpleBitPack`'s layout: `bits`-bit fields,
/// least significant bit first.
fn pack_bits(values: impl Iterator<Item = u64>, bits: usize) -> Vec<u8> {
    let mut out = vec![0u8; N * bits / 8];
    for (i, v) in values.enumerate() {
        for b in 0..bits {
            out[(i * bits + b) / 8] |= (((v >> b) & 1) as u8) << ((i * bits + b) % 8);
        }
    }
    out
}

/// Exact `w1Encode(UseHint(h, INTT(Σ_j a_j ∘ NTT(z_j) − NTT(c) ∘ t)))`.
fn reference_row<S: Scheme>(
    a: &[[i128; N]],
    z: &[[i128; N]],
    c: &[i128; N],
    t: &[i128; N],
    bits: &[u64; 4],
) -> Vec<u8> {
    let z_hat: Vec<[i128; N]> = z.iter().map(ntt_exact).collect();
    let c_hat = ntt_exact(c);
    let mut acc = [0i128; N];
    for k in 0..N {
        let mut s = 0;
        for j in 0..S::L {
            s += a[j][k] * z_hat[j][k];
        }
        acc[k] = modq(s - c_hat[k] * t[k]);
    }
    let w = invntt_exact(&acc);
    let w1 = (0..N)
        .map(|k| use_hint((bits[k / 64] >> (k % 64)) & 1 == 1, w[k], S::GAMMA2 as i128) as u64);
    pack_bits(w1, w1_bits::<S>())
}

/// The crate's pipeline on the same inputs: tables scaled by `−f`, `z`
/// through `z_unpack` and `ntt`, `c` through `ntt`, then `row_lazy`,
/// `invntt`, `finish_row`.
fn optimised_row<S: Scheme>(
    a: &[[i128; N]],
    z_packed: &[Vec<u8>],
    c: &[i128; N],
    t: &[i128; N],
    bits: &[u64; 4],
    lift: bool,
) -> Vec<u8> {
    // Lifted, a word is the largest 32-bit value with the same residue.
    let scale = |v: i128| {
        let r = modq(v * -F) as u32;
        r + if lift {
            (u32::MAX - r) / Q as u32 * Q as u32
        } else {
            0
        }
    };
    let mut row: Vec<PreparedPoly> = (0..=S::L).map(|_| PreparedPoly::ZERO).collect();
    for k in 0..N {
        for j in 0..S::L {
            row[j].0[k] = scale(a[j][k]);
        }
        row[S::L].0[k] = scale(t[k]);
    }
    let mut z_hat = [Poly::ZERO; MAX_L];
    for j in 0..S::L {
        // The oracle covers the arithmetic, not the norm check: every
        // coefficient is stored whatever the verdict.
        let _ = z_hat[j].z_unpack::<S>(&z_packed[j]);
        z_hat[j].ntt();
    }
    let mut c_hat = Poly::ZERO;
    for (dst, &src) in c_hat.c.iter_mut().zip(c) {
        *dst = src as i64;
    }
    c_hat.ntt();
    let mut w = Poly::ZERO;
    w.row_lazy::<S>(&row, core::array::from_fn(|j| &z_hat[j]), &c_hat);
    w.invntt();
    let mut out = [0u8; MAX_W1_BYTES];
    w.finish_row::<S>(bits, &mut out);
    out[..w1_bytes::<S>()].to_vec()
}

fn random_case<S: Scheme>(
    rng: &mut Rng,
    z_bound: i128,
    extreme_tables: bool,
    lift: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut coefficient = || {
        if extreme_tables {
            Q as i128 - 1
        } else {
            rng.below(Q as u64) as i128
        }
    };
    let a: Vec<[i128; N]> = (0..S::L)
        .map(|_| core::array::from_fn(|_| coefficient()))
        .collect();
    let t: [i128; N] = core::array::from_fn(|_| coefficient());
    // The encoding carries z ∈ [−γ1 + 1, γ1]: fields are γ1 − z.
    let z: Vec<[i128; N]> = (0..S::L)
        .map(|_| {
            core::array::from_fn(|_| {
                if z_bound == 0 {
                    0
                } else {
                    rng.below(2 * z_bound as u64) as i128 - (z_bound - 1)
                }
            })
        })
        .collect();
    let mut c = [0i128; N];
    for _ in 0..S::TAU {
        loop {
            let i = rng.below(N as u64) as usize;
            if c[i] == 0 {
                c[i] = if rng.below(2) == 0 { 1 } else { -1 };
                break;
            }
        }
    }
    let bits: [u64; 4] = core::array::from_fn(|_| rng.next());
    let z_packed: Vec<Vec<u8>> = z
        .iter()
        .map(|zj| {
            pack_bits(
                zj.iter().map(|&v| (S::GAMMA1 as i128 - v) as u64),
                z_bits::<S>(),
            )
        })
        .collect();
    (
        reference_row::<S>(&a, &z, &c, &t, &bits),
        optimised_row::<S>(&a, &z_packed, &c, &t, &bits, lift),
    )
}

fn random_rows<S: Scheme>(rng: &mut Rng, cases: usize) {
    for i in 0..cases {
        let valid = S::GAMMA1 as i128 - S::BETA as i128 - 1;
        let (reference, ours) = random_case::<S>(rng, valid, false, false);
        assert_eq!(reference, ours, "ℓ = {}, case {i}", S::L);
    }
}

fn boundary_rows<S: Scheme>(rng: &mut Rng, cases: usize) {
    // z at the largest magnitude the encoding carries, tables at Q − 1:
    // every bound in the crate's arithmetic is exercised at its edge.
    for i in 0..cases {
        let (reference, ours) = random_case::<S>(rng, S::GAMMA1 as i128, true, false);
        assert_eq!(reference, ours, "ℓ = {}, extreme case {i}", S::L);
    }
    // Prepared words above Q, up to the top of 32 bits, act as their
    // residues: any stored bytes are some key, never undefined arithmetic.
    for extreme in [false, true] {
        let (reference, ours) = random_case::<S>(rng, S::GAMMA1 as i128, extreme, true);
        assert_eq!(reference, ours, "ℓ = {}, lifted, extreme: {extreme}", S::L);
    }
    // z = 0: the row is −c ∘ t alone.
    let (reference, ours) = random_case::<S>(rng, 0, false, false);
    assert_eq!(reference, ours, "ℓ = {}, zero z", S::L);
}

#[test]
fn random_rows_match_exact_arithmetic() {
    let mut rng = Rng(0x6a09_e667_f3bc_c908);
    random_rows::<MlDsa44>(&mut rng, 40);
    random_rows::<MlDsa65>(&mut rng, 40);
    random_rows::<MlDsa87>(&mut rng, 40);
}

#[test]
fn boundary_rows_match_exact_arithmetic() {
    let mut rng = Rng(0xbb67_ae85_84ca_a73b);
    boundary_rows::<MlDsa44>(&mut rng, 8);
    boundary_rows::<MlDsa65>(&mut rng, 8);
    boundary_rows::<MlDsa87>(&mut rng, 8);
}

fn hint_bitmap<S: Scheme>() {
    // A hint block with indices in every polynomial maps to the bits the
    // exact oracle reads.
    let mut hints = vec![0u8; S::OMEGA + S::K];
    let lists: Vec<Vec<u8>> = (0..S::K)
        .map(|i| match i % 4 {
            0 => vec![0, 1, 255],
            1 => vec![7],
            2 => vec![],
            _ => vec![3, 64, 128, 200],
        })
        .collect();
    let mut k = 0;
    for (i, list) in lists.iter().enumerate() {
        for &idx in list {
            hints[k] = idx;
            k += 1;
        }
        hints[S::OMEGA + i] = k as u8;
    }
    let counts = codec::hint_counts::<S>(&hints).unwrap();
    for (i, list) in lists.iter().enumerate() {
        let bits = codec::hint_bitmap(&hints, &counts, i);
        for idx in 0..N {
            let set = (bits[idx / 64] >> (idx % 64)) & 1 == 1;
            assert_eq!(set, list.contains(&(idx as u8)), "poly {i}, index {idx}");
        }
    }
}

#[test]
fn hint_bitmap_matches_the_encoding() {
    hint_bitmap::<MlDsa44>();
    hint_bitmap::<MlDsa65>();
    hint_bitmap::<MlDsa87>();
}

/// The heavy run: `cargo test --release --lib -- --ignored`.
#[test]
#[ignore]
fn exact_oracle_campaign() {
    let mut rng = Rng(0x3c6e_f372_fe94_f82b);
    random_rows::<MlDsa44>(&mut rng, 20_000);
    random_rows::<MlDsa65>(&mut rng, 20_000);
    random_rows::<MlDsa87>(&mut rng, 20_000);
    boundary_rows::<MlDsa44>(&mut rng, 2_000);
    boundary_rows::<MlDsa65>(&mut rng, 2_000);
    boundary_rows::<MlDsa87>(&mut rng, 2_000);
}
