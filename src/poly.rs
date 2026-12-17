//! Polynomials in `Z_Q[x]/(x^256 + 1)`, the routines verification and key
//! preparation need, after PQClean `poly.c`. Every routine is a `const fn`
//! writing in place, so preparation runs at compile time and no polynomial
//! is returned by value into a frame. A polynomial is 2 KB.

use crate::ntt;
use crate::params::{D, N, POLYT1_PACKEDBYTES, Q};
use crate::reduce::{QINV64, caddq, plantard, reduce32};
use crate::rounding::w1_coefficient;
use crate::scheme::{MAX_L, MAX_W1_BYTES, Scheme, w1_bits, z_bits};
use crate::verify::PreparedPoly;
use solana_shake::Shake as Keccak;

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
        let mut s = Keccak::<128, TURBO>::new();
        s.absorb(seed);
        s.absorb(&nonce.to_le_bytes());
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut ctr = 0;
        loop {
            let lanes = s.rate_lanes();
            let mut g = 0;
            while g < Keccak::<128, TURBO>::RATE / 24 {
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
    /// rest zero, from `SHAKE256(c̃)` over all of `c̃`.
    pub const fn challenge<S: Scheme, const TURBO: bool>(&mut self, seed: &[u8]) {
        let mut s = Keccak::<256, TURBO>::new();
        s.absorb(seed);
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut signs = s.rate_lanes()[0];
        let mut pos = 8;
        *self = Poly::ZERO;
        let mut i = N - S::TAU;
        while i < N {
            let b = loop {
                if pos >= Keccak::<256, TURBO>::RATE {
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

    /// `z` from its `1 + bitlen(γ1 − 1)`-bit little-endian fields, mapped to
    /// `γ1 − field`; returns true if some coefficient has absolute value
    /// `≥ γ1 − β` (the reference's `chknorm`). `a` is the polynomial's
    /// `32 · bits` bytes. The bound is a compile-time constant, so the check
    /// folds into one compare against an immediate per coefficient.
    #[inline(always)]
    pub const fn z_unpack<S: Scheme>(&mut self, a: &[u8]) -> bool {
        // Fixed-length arrays from here on: the loops then carry no bounds
        // checks, which on SBPF cost a compare and branch per access.
        const { assert!(matches!(z_bits::<S>(), 18 | 20)) };
        if const { z_bits::<S>() == 18 } {
            let Some(a) = a.first_chunk() else { panic!() };
            self.z_unpack_18::<S>(a)
        } else {
            let Some(a) = a.first_chunk() else { panic!() };
            self.z_unpack_20::<S>(a)
        }
    }

    /// `γ1 = 2^17`: four fields per nine bytes, at bit offsets 0, 18, 36, 54.
    const fn z_unpack_18<S: Scheme>(&mut self, a: &[u8; 576]) -> bool {
        let (gamma1, bound) = const { (S::GAMMA1, S::GAMMA1 - S::BETA) };
        let (fields, _) = a.as_chunks::<9>();
        let mut bad = false;
        let mut i = 0;
        while i < N / 4 {
            let [lo @ .., hi] = &fields[i];
            let lo = u64::from_le_bytes(*lo);
            let hi = *hi as u64;
            let c0 = gamma1 - (lo & 0x3FFFF) as i64;
            let c1 = gamma1 - ((lo >> 18) & 0x3FFFF) as i64;
            let c2 = gamma1 - ((lo >> 36) & 0x3FFFF) as i64;
            let c3 = gamma1 - (((lo >> 54) | (hi << 10)) & 0x3FFFF) as i64;
            bad |= self.set4(i, [c0, c1, c2, c3], bound);
            i += 1;
        }
        bad
    }

    /// `γ1 = 2^19`: four fields per ten bytes, at bit offsets 0, 20, 40, 60.
    const fn z_unpack_20<S: Scheme>(&mut self, a: &[u8; 640]) -> bool {
        let (gamma1, bound) = const { (S::GAMMA1, S::GAMMA1 - S::BETA) };
        let (fields, _) = a.as_chunks::<10>();
        let mut bad = false;
        let mut i = 0;
        while i < N / 4 {
            let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9] = fields[i];
            let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            let hi = u16::from_le_bytes([b8, b9]) as u64;
            let c0 = gamma1 - (lo & 0xFFFFF) as i64;
            let c1 = gamma1 - ((lo >> 20) & 0xFFFFF) as i64;
            let c2 = gamma1 - ((lo >> 40) & 0xFFFFF) as i64;
            let c3 = gamma1 - (((lo >> 60) | (hi << 4)) & 0xFFFFF) as i64;
            bad |= self.set4(i, [c0, c1, c2, c3], bound);
            i += 1;
        }
        bad
    }

    /// Stores coefficients `4i..4i + 4`; true if one is out of norm.
    #[inline(always)]
    const fn set4(&mut self, i: usize, c: [i64; 4], bound: i64) -> bool {
        self.c[4 * i] = c[0];
        self.c[4 * i + 1] = c[1];
        self.c[4 * i + 2] = c[2];
        self.c[4 * i + 3] = c[3];
        norm_at_least(c[0], bound)
            || norm_at_least(c[1], bound)
            || norm_at_least(c[2], bound)
            || norm_at_least(c[3], bound)
    }

    /// Standard representatives of `c[k] · m`, written into a prepared
    /// polynomial; `m_plantard` is [`plantard_constant`]`(m)`. A
    /// Plantard product rather than a `mod Q` of a 128-bit product: on
    /// SBPF a 128-bit division is a software routine, and registration
    /// does this 5,120 times. Inputs are the sampled matrix entries in
    /// `[0, Q)` or `NTT(t1 · 2^d)` outputs below `2^26`, within Plantard's
    /// `Q · 2^8`.
    pub const fn freeze_scaled_into(&self, m_plantard: u64, out: &mut PreparedPoly) {
        let mut k = 0;
        while k < N {
            out.0[k] = caddq(plantard(self.c[k], m_plantard)) as u32;
            k += 1;
        }
    }

    /// One row of `Â∘ẑ − ĉ∘t̂1` from its prepared row of `ℓ + 1`
    /// polynomials, reduced once: `self[k] ≡ (Σ_j row[j][k]·z[j][k] −
    /// c[k]·row[ℓ][k]) · (−2^-64)`, in `[−(Q+1)/2, Q/2)`.
    ///
    /// The reference reduces each product; reduction is linear modulo Q, so
    /// reducing the sum is congruent up to a constant factor the prepared
    /// tables absorb. The bound `tests.rs` proves for every set: words of
    /// any 32-bit value times `ℓ ≤ 7` transform outputs of any encodable
    /// `z`, and the `c` term, stay within the reduction's `Q^2 · 2^16`.
    ///
    /// Out of line, with the sum as one expression: inlined into the frame
    /// that owns `self`, or summed in a loop, it leaves SBPF's ten registers
    /// one base pointer short, measured at +390 to +770 CU per row.
    #[inline(never)]
    pub const fn row_lazy<S: Scheme>(&mut self, row: &[PreparedPoly], z: [&Poly; MAX_L], c: &Poly) {
        #[inline(always)]
        const fn at<S: Scheme>(row: &[PreparedPoly], z: [&Poly; MAX_L], c: &Poly, k: usize) -> i64 {
            #[inline(always)]
            const fn term(row: &[PreparedPoly], z: [&Poly; MAX_L], j: usize, k: usize) -> i64 {
                row[j].0[k] as i64 * z[j].c[k]
            }
            let acc = term(row, z, 0, k)
                + term(row, z, 1, k)
                + term(row, z, 2, k)
                + term(row, z, 3, k)
                + if S::L > 4 { term(row, z, 4, k) } else { 0 }
                + if S::L > 5 { term(row, z, 5, k) } else { 0 }
                + if S::L > 6 { term(row, z, 6, k) } else { 0 }
                - c.c[k] * row[S::L].0[k] as i64;
            plantard(acc, QINV64)
        }
        let (row, _) = row.split_at(S::L + 1);
        let mut k = 0;
        while k < N {
            self.c[k] = at::<S>(row, z, c, k);
            self.c[k + 1] = at::<S>(row, z, c, k + 1);
            self.c[k + 2] = at::<S>(row, z, c, k + 2);
            self.c[k + 3] = at::<S>(row, z, c, k + 3);
            k += 4;
        }
    }

    /// `self[k] += a[k] · z[k]` in 64 bits, no reduction: one matrix
    /// polynomial's contribution to a row, for the raw-key path that expands
    /// `Â` one polynomial at a time. `a` is a sampled polynomial in `[0, Q)`,
    /// `z` a transform output below 2^26 in absolute value; seven such terms
    /// and the `t1` term stay below 2^53.
    pub const fn add_products(&mut self, a: &Poly, z: &Poly) {
        let mut k = 0;
        while k < N {
            self.c[k] += a.c[k] * z.c[k];
            k += 1;
        }
    }

    /// `self[k] -= c[k] · t[k]` in 64 bits: the `ĉ ∘ t̂1` term of a row.
    pub const fn sub_products(&mut self, c: &Poly, t: &Poly) {
        let mut k = 0;
        while k < N {
            self.c[k] -= c.c[k] * t.c[k];
            k += 1;
        }
    }

    /// Reduce an accumulated row into the inverse transform's input, with
    /// the factor the prepared tables carry applied here instead:
    /// `self[k] ← plantard(plantard(self[k], QINV64), m_plantard)`, i.e.
    /// `self[k] · (−2^-64) · m`. With `m = −f` this is congruent to the
    /// prepared-key row (`PreparedVerifyingKey`), in `[−(Q+1)/2, Q/2)`.
    pub const fn reduce_row(&mut self, m_plantard: u64) {
        let mut k = 0;
        while k < N {
            self.c[k] = plantard(plantard(self.c[k], QINV64), m_plantard);
            k += 1;
        }
    }

    /// `w1Encode(UseHint(h, w))` for one row in one pass, into the first
    /// `32 · bitlen((q − 1)/(2γ2) − 1)` bytes of `out`; `reduce32` then
    /// `caddq` make each inverse-transform output a standard representative
    /// first. The reference runs these as separate passes; the values are
    /// the same. Out of line so `out` is a pointer argument rather than an
    /// address rebuilt from the caller's frame on every store.
    #[inline(never)]
    pub const fn finish_row<S: Scheme>(&self, bits: &[u64; 4], out: &mut [u8; MAX_W1_BYTES]) {
        const { assert!(matches!(w1_bits::<S>(), 6 | 4)) };
        let mut i = 0;
        while i < N / 4 {
            let k = 4 * i;
            let word = bits[k / 64] >> (k % 64);
            let w0 = w1_coefficient::<S>(caddq(reduce32(self.c[k])), word & 1 == 1);
            let w1 = w1_coefficient::<S>(caddq(reduce32(self.c[k + 1])), (word >> 1) & 1 == 1);
            let w2 = w1_coefficient::<S>(caddq(reduce32(self.c[k + 2])), (word >> 2) & 1 == 1);
            let w3 = w1_coefficient::<S>(caddq(reduce32(self.c[k + 3])), (word >> 3) & 1 == 1);
            if const { w1_bits::<S>() == 6 } {
                out[3 * i] = w0 as u8 | (w1 << 6) as u8;
                out[3 * i + 1] = (w1 >> 2) as u8 | (w2 << 4) as u8;
                out[3 * i + 2] = (w2 >> 4) as u8 | (w3 << 2) as u8;
            } else {
                out[2 * i] = w0 as u8 | (w1 << 4) as u8;
                out[2 * i + 1] = w2 as u8 | (w3 << 4) as u8;
            }
            i += 1;
        }
    }
}
