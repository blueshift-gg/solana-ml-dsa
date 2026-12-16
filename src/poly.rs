//! Polynomials in `Z_Q[x]/(x^256 + 1)`, the routines verification and key
//! preparation need, after PQClean `poly.c`. Every routine is a `const fn`
//! writing in place, so preparation runs at compile time and no polynomial
//! is returned by value into a frame. A polynomial is 2 KB.

use crate::ml_dsa_44::PreparedPoly;
use crate::ntt;
use crate::params::{
    CTILDEBYTES, D, GAMMA1, N, POLYT1_PACKEDBYTES, POLYW1_PACKEDBYTES, POLYZ_PACKEDBYTES, Q, TAU,
};
use crate::reduce::{QINV64, canonical, phase, plantard, plantard_canonical};
use crate::rounding::{w1_coefficient, w1_of_phase};
use solana_shake::Shake;

/// 256 coefficients.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Poly {
    /// Coefficients, in the range the producing routine documents.
    pub c: [i64; N],
}

/// `|a| ≥ bound` for `|a| < 2^62`, as one unsigned compare: `a + bound − 1`
/// lies in `[0, 2·bound − 1)` exactly when `−bound < a < bound`, and wraps
/// below zero otherwise. Pinned against `|a| ≥ bound` in `tests.rs`.
#[inline(always)]
pub(crate) const fn norm_at_least(a: i64, bound: i64) -> bool {
    debug_assert!(bound > 0 && bound < 1 << 62);
    (a + bound - 1) as u64 >= (2 * bound - 1) as u64
}

/// Byte `i` of a little-endian lane view, FIPS 202 byte order.
#[inline(always)]
const fn byte(lanes: &[u64], i: usize) -> u8 {
    (lanes[i / 8] >> (8 * (i % 8))) as u8
}

impl Poly {
    /// All coefficients zero.
    pub const ZERO: Poly = Poly { c: [0; N] };

    pub const fn ntt(&mut self) {
        ntt::ntt(&mut self.c);
    }

    pub const fn invntt(&mut self) {
        ntt::invntt(&mut self.c);
    }

    /// `RejNTTPoly` (FIPS 204 Algorithm 30): uniform coefficients in
    /// `[0, Q)` from `SHAKE128(seed ‖ nonce)`, 23-bit candidates from
    /// consecutive 3-byte groups of the output. A 168-byte block is 21 lanes,
    /// i.e. seven groups of three lanes holding eight candidates each; the
    /// candidates are cut out of the lanes with constant shifts, in the
    /// same order as the byte stream.
    pub const fn uniform<const TURBO: bool>(&mut self, seed: &[u8], nonce: u16) {
        const MASK: u64 = 0x7F_FFFF;
        let mut s = Shake::<128, TURBO>::new();
        s.absorb(seed);
        s.absorb(&nonce.to_le_bytes());
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut ctr = 0;
        loop {
            let lanes = s.rate_lanes();
            let mut g = 0;
            while g < Shake::<128, TURBO>::RATE / 24 {
                let l0 = lanes[3 * g];
                let l1 = lanes[3 * g + 1];
                let l2 = lanes[3 * g + 2];
                // Eight candidates, each tried in turn; `ctr < N` holds
                // whenever a candidate is stored because the loop returns
                // the moment `ctr` reaches N.
                macro_rules! take {
                    ($t:expr) => {{
                        let t = $t & MASK;
                        if t < Q as u64 {
                            self.c[ctr] = t as i64;
                            ctr += 1;
                            if ctr == N {
                                return;
                            }
                        }
                    }};
                }
                take!(l0);
                take!(l0 >> 24);
                take!((l0 >> 48) | (l1 << 16));
                take!(l1 >> 8);
                take!(l1 >> 32);
                take!((l1 >> 56) | (l2 << 8));
                take!(l2 >> 16);
                take!(l2 >> 40);
                g += 1;
            }
            s.permute();
        }
    }

    /// `SampleInBall` (Algorithm 29): τ coefficients in `{−1, 1}`, the
    /// rest zero, from `SHAKE256(c̃)`.
    pub const fn challenge<const TURBO: bool>(&mut self, seed: &[u8; CTILDEBYTES]) {
        let mut s = Shake::<256, TURBO>::new();
        s.absorb(seed);
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut signs = s.rate_lanes()[0];
        let mut pos = 8;
        *self = Poly::ZERO;
        let mut i = N - TAU;
        while i < N {
            let b = loop {
                if pos >= Shake::<256, TURBO>::RATE {
                    s.permute();
                    pos = 0;
                }
                let b = byte(s.rate_lanes(), pos) as usize;
                pos += 1;
                if b <= i {
                    break b;
                }
            };
            self.c[i] = self.c[b];
            self.c[b] = 1 - 2 * (signs & 1) as i64;
            signs >>= 1;
            i += 1;
        }
    }

    /// `t1 · 2^d` from 10-bit fields (the shift folded into the unpack).
    pub const fn t1_unpack_shifted(&mut self, a: &[u8; POLYT1_PACKEDBYTES]) {
        let mut i = 0;
        while i < N / 4 {
            let b = 5 * i;
            let f0 = (a[b] as u32 | (a[b + 1] as u32) << 8) & 0x3FF;
            let f1 = ((a[b + 1] as u32) >> 2 | (a[b + 2] as u32) << 6) & 0x3FF;
            let f2 = ((a[b + 2] as u32) >> 4 | (a[b + 3] as u32) << 4) & 0x3FF;
            let f3 = ((a[b + 3] as u32) >> 6 | (a[b + 4] as u32) << 2) & 0x3FF;
            self.c[4 * i] = (f0 as i64) << D;
            self.c[4 * i + 1] = (f1 as i64) << D;
            self.c[4 * i + 2] = (f2 as i64) << D;
            self.c[4 * i + 3] = (f3 as i64) << D;
            i += 1;
        }
    }

    /// `NTT(−z)` from 18-bit little-endian fields (four per nine bytes, at
    /// bit offsets 0, 18, 36, 54), where `z` is `γ1 − field`; returns true,
    /// with `self` unspecified, if some coefficient has absolute value
    /// `≥ bound` (the reference's `chknorm`).
    ///
    /// The sign is the cheaper one, `field − γ1` being one instruction on
    /// the field in place, and costs nothing later: the rows multiply by a
    /// constant that carries it back.
    ///
    /// The transform's first two layers take coefficients `j, j + 64,
    /// j + 128, j + 192` together, the same field of four chunks sixteen
    /// apart, so they are unpacked into registers and stored once, after
    /// those layers, instead of stored, loaded and stored again. One pass
    /// per field position: a pass reads each chunk once and shifts by a
    /// constant.
    pub const fn z_ntt(&mut self, a: &[u8; POLYZ_PACKEDBYTES], bound: i64) -> bool {
        /// Field `R` of a chunk as a coefficient of `−z`. Fields 0 and 1 are cut
        /// from the chunk's first eight bytes and 2 and 3 from its last
        /// eight, where field 3 is the top 18 bits.
        #[inline(always)]
        const fn coefficient<const R: usize>(chunk: &[u8; 9]) -> i64 {
            let [first @ .., _] = chunk;
            let [_, last @ ..] = chunk;
            let field = match R {
                0 => u64::from_le_bytes(*first) & 0x3FFFF,
                1 => (u64::from_le_bytes(*first) >> 18) & 0x3FFFF,
                2 => (u64::from_le_bytes(*last) >> 28) & 0x3FFFF,
                _ => u64::from_le_bytes(*last) >> 46,
            };
            field as i64 - GAMMA1
        }
        /// Coefficients `4i + R + {0, 64, 128, 192}` through [`ntt::top`];
        /// false if one is out of bound.
        #[inline(always)]
        const fn group<const R: usize>(
            c: &mut [i64; N],
            chunks: &[[u8; 9]],
            i: usize,
            bound: i64,
        ) -> bool {
            let x0 = coefficient::<R>(&chunks[i]);
            if norm_at_least(x0, bound) {
                return false;
            }
            let x1 = coefficient::<R>(&chunks[i + 16]);
            if norm_at_least(x1, bound) {
                return false;
            }
            let x2 = coefficient::<R>(&chunks[i + 32]);
            if norm_at_least(x2, bound) {
                return false;
            }
            let x3 = coefficient::<R>(&chunks[i + 48]);
            if norm_at_least(x3, bound) {
                return false;
            }
            let j = 4 * i + R;
            [c[j], c[j + 64], c[j + 128], c[j + 192]] = ntt::top([x0, x1, x2, x3]);
            true
        }
        #[inline(always)]
        const fn pass<const R: usize>(c: &mut [i64; N], chunks: &[[u8; 9]], bound: i64) -> bool {
            let mut i = 0;
            while i < N / 16 {
                if !(group::<R>(c, chunks, i, bound) && group::<R>(c, chunks, i + 1, bound)) {
                    return false;
                }
                i += 2;
            }
            true
        }
        let (chunks, _) = a.as_chunks::<9>();
        let good = pass::<0>(&mut self.c, chunks, bound)
            && pass::<1>(&mut self.c, chunks, bound)
            && pass::<2>(&mut self.c, chunks, bound)
            && pass::<3>(&mut self.c, chunks, bound);
        if good {
            ntt::after_top(&mut self.c);
        }
        !good
    }

    /// Standard representatives of `c[k] · m`, written into a prepared
    /// polynomial; `m_plantard` is [`plantard_constant`]`(m)`. A
    /// Plantard product with canonical output ([`plantard_canonical`])
    /// rather than a `mod Q` of a 128-bit product: on SBPF a 128-bit
    /// division is a software routine, and registration does this 5,120
    /// times. Inputs are the sampled matrix entries in `[0, Q)` or
    /// `NTT(t1 · 2^d)` outputs below `2^26`, within its `2^31`.
    pub const fn freeze_scaled_into(&self, m_plantard: u64, out: &mut PreparedPoly) {
        let mut k = 0;
        while k < N {
            out.0[k] = plantard_canonical(self.c[k], m_plantard) as u32;
            k += 1;
        }
    }

    /// One row of `Â∘ẑ − ĉ∘t̂1` from its prepared row and `z = NTT(−z_j)`
    /// ([`Poly::z_ntt`]), as the inverse transform's input: `self[k]` is the
    /// phase of `−(Σ_j row[j][k]·z[j][k] + c[k]·row[4][k]) · (−2^-64)`.
    ///
    /// The reference reduces each product; reduction is linear modulo Q, so
    /// the sum's phase is congruent up to a constant factor the prepared
    /// tables absorb, and it is one multiplication. `z` and `c` are
    /// transform outputs below 2^27, so for any 32-bit words in the row the
    /// sum is below 2^62 and the phase error below 2^39, which the inverse
    /// transform is pinned to recover from: words above Q act as their
    /// residues.
    pub const fn row_lazy(&mut self, row: &[PreparedPoly; 5], z: [&Poly; 4], c: &Poly) {
        #[inline(always)]
        const fn at(row: &[PreparedPoly; 5], z: [&Poly; 4], c: &Poly, k: usize) -> i64 {
            let acc = row[0].0[k] as i64 * z[0].c[k]
                + row[1].0[k] as i64 * z[1].c[k]
                + row[2].0[k] as i64 * z[2].c[k]
                + row[3].0[k] as i64 * z[3].c[k]
                + c.c[k] * row[4].0[k] as i64;
            phase(acc, QINV64.wrapping_neg())
        }
        let mut k = 0;
        while k < N {
            self.c[k] = at(row, z, c, k);
            self.c[k + 1] = at(row, z, c, k + 1);
            self.c[k + 2] = at(row, z, c, k + 2);
            self.c[k + 3] = at(row, z, c, k + 3);
            self.c[k + 4] = at(row, z, c, k + 4);
            self.c[k + 5] = at(row, z, c, k + 5);
            self.c[k + 6] = at(row, z, c, k + 6);
            self.c[k + 7] = at(row, z, c, k + 7);
            self.c[k + 8] = at(row, z, c, k + 8);
            self.c[k + 9] = at(row, z, c, k + 9);
            self.c[k + 10] = at(row, z, c, k + 10);
            self.c[k + 11] = at(row, z, c, k + 11);
            self.c[k + 12] = at(row, z, c, k + 12);
            self.c[k + 13] = at(row, z, c, k + 13);
            self.c[k + 14] = at(row, z, c, k + 14);
            self.c[k + 15] = at(row, z, c, k + 15);
            k += 16;
        }
    }

    /// `self[k] += a[k] · b[k]` in 64 bits, no reduction: one term of a
    /// row, for the raw-key path that expands `Â` one polynomial at a time.
    /// Either a sampled polynomial in `[0, Q)` times `NTT(−z_j)`, or
    /// `NTT(t1 · 2^d)` times `ĉ`, transform outputs below 2^27 in absolute
    /// value: the five terms of a row stay below 2^53.
    pub const fn add_products(&mut self, a: &Poly, b: &Poly) {
        let mut k = 0;
        while k < N {
            self.c[k] += a.c[k] * b.c[k];
            k += 1;
        }
    }

    /// Turn an accumulated row into the inverse transform's input, with
    /// the factor the prepared tables carry applied here instead:
    /// `self[k] ← phase(plantard(self[k], QINV64), m_plantard)`, the phase
    /// of `self[k] · (−2^-64) · m`. The accumulator is the row negated, so
    /// with `m = f` this is the residue the prepared-key row holds
    /// (`PreparedVerifyingKey`).
    pub const fn reduce_row(&mut self, m_plantard: u64) {
        let mut k = 0;
        while k < N {
            self.c[k] = phase(plantard(self.c[k], QINV64), m_plantard);
            k += 1;
        }
    }

    /// `w1Encode(UseHint(h, w))` for one row. The coefficients are the
    /// inverse transform's phases, whose high bits need no residue
    /// ([`w1_of_phase`]), and `hints` are the row's hint indices, strictly
    /// increasing. At most `ω` indices occur in a signature, so every
    /// coefficient is first encoded as if it had no hint, and each hinted
    /// one then flips its field by the difference the hint makes, from its
    /// standard representative: the common case costs the high bits alone.
    pub const fn finish_row(&self, hints: &[u8], out: &mut [u8; POLYW1_PACKEDBYTES]) {
        // Eight 6-bit fields are six bytes, written as one 64-bit word whose
        // top two bytes the next group overwrites; the last group is
        // written to its length.
        #[inline(always)]
        const fn fields(c: &[i64; N], k: usize) -> u64 {
            (w1_of_phase(c[k])
                | w1_of_phase(c[k + 1]) << 6
                | w1_of_phase(c[k + 2]) << 12
                | w1_of_phase(c[k + 3]) << 18
                | w1_of_phase(c[k + 4]) << 24
                | w1_of_phase(c[k + 5]) << 30
                | w1_of_phase(c[k + 6]) << 36
                | w1_of_phase(c[k + 7]) << 42) as u64
        }
        let mut i = 0;
        while i < N / 8 - 1 {
            let (_, tail) = out.split_at_mut(6 * i);
            *tail.first_chunk_mut::<8>().unwrap() = fields(&self.c, 8 * i).to_le_bytes();
            i += 1;
        }
        let [b0, b1, b2, b3, b4, b5, _, _] = fields(&self.c, 8 * i).to_le_bytes();
        *out.last_chunk_mut::<6>().unwrap() = [b0, b1, b2, b3, b4, b5];
        let mut h = 0;
        while h < hints.len() {
            let k = hints[h] as usize;
            let a = canonical(self.c[k]);
            // Field `k % 4` of the three bytes that hold coefficients `4i..4i + 4`.
            let delta =
                ((w1_coefficient(a, true) ^ w1_coefficient(a, false)) as u32) << (6 * (k % 4));
            out[3 * (k / 4)] ^= delta as u8;
            out[3 * (k / 4) + 1] ^= (delta >> 8) as u8;
            out[3 * (k / 4) + 2] ^= (delta >> 16) as u8;
            h += 1;
        }
    }
}
