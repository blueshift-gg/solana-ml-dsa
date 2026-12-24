//! Polynomials in `Z_Q[x]/(x^256 + 1)`, the routines verification and key
//! preparation need. Every routine writes in place, so no polynomial is
//! returned by value into a frame: a polynomial is 2 KB. The `const` ones are
//! those key preparation runs at compile time.

use crate::Error;
use crate::ml_dsa_44::PreparedPoly;
use crate::ntt;
use crate::params::{
    CTILDEBYTES, D, GAMMA1, L, N, POLYT1_PACKEDBYTES, POLYW1_PACKEDBYTES, POLYZ_PACKEDBYTES, Q,
    SEEDBYTES, SHAKE_DOMAIN, TAU,
};
use crate::reduce::{PlantardConst, caddq, canonicalize_invntt, plantard_reduce};
use crate::rounding::w1_coefficient;
use solana_shake::Shake;

/// 256 coefficients.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Poly {
    /// Coefficients, in the range the producing routine documents.
    pub coeffs: [i64; N],
}

/// `|a| ≥ bound` for `|a| < 2^62`, as one unsigned compare: `a + bound − 1`
/// lies in `[0, 2·bound − 1)` exactly when `−bound < a < bound`, and wraps
/// below zero otherwise. Pinned against `|a| ≥ bound` in `tests.rs`.
#[inline(always)]
pub(crate) fn norm_at_least(a: i64, bound: i64) -> bool {
    debug_assert!(bound > 0 && bound < 1 << 62);
    (a + bound - 1) as u64 >= (2 * bound - 1) as u64
}

/// Byte `i` of a little-endian lane view, FIPS 202 byte order.
#[inline(always)]
fn byte(lanes: &[u64], i: usize) -> u8 {
    (lanes[i / 8] >> (8 * (i % 8))) as u8
}

impl Poly {
    /// All coefficients zero.
    pub const ZERO: Poly = Poly { coeffs: [0; N] };

    pub const fn ntt(&mut self) {
        ntt::ntt(&mut self.coeffs);
    }

    pub fn invntt(&mut self) {
        ntt::invntt(&mut self.coeffs);
    }

    /// `RejNTTPoly` (FIPS 204 Algorithm 30): uniform coefficients in
    /// `[0, Q)` from `SHAKE128(ρ ‖ col ‖ row)` (Algorithm 32), 23-bit candidates from
    /// consecutive 3-byte groups of the output. A 168-byte block is 21 lanes,
    /// i.e. seven groups of three lanes holding eight candidates each; the
    /// candidates are cut out of the lanes with constant shifts, in the
    /// same order as the byte stream.
    pub const fn uniform<const TURBO: bool>(
        &mut self,
        rho: &[u8; SEEDBYTES],
        row: usize,
        col: usize,
    ) {
        const MASK: u64 = 0x7F_FFFF;
        let mut s = Shake::<128, TURBO>::new();
        s.absorb(rho);
        s.absorb(&[col as u8, row as u8]);
        let mut s = s.finalize_with_domain::<SHAKE_DOMAIN>();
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
                            self.coeffs[ctr] = t as i64;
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
    pub fn challenge<const TURBO: bool>(&mut self, seed: &[u8; CTILDEBYTES]) {
        let mut s = Shake::<256, TURBO>::new();
        s.absorb(seed);
        let mut s = s.finalize_with_domain::<SHAKE_DOMAIN>();
        // One sign bit per nonzero coefficient, all from the first lane.
        const _: () = assert!(TAU <= 64);
        let mut signs = s.rate_lanes()[0];
        let mut pos = 8;
        *self = Poly::ZERO;
        for i in N - TAU..N {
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
            self.coeffs[i] = self.coeffs[b];
            self.coeffs[b] = 1 - 2 * (signs & 1) as i64;
            signs >>= 1;
        }
    }

    /// `t1 · 2^d` from 10-bit fields (the shift folded into the unpack).
    pub const fn t1_unpack_shifted(&mut self, a: &[u8; POLYT1_PACKEDBYTES]) {
        let (fields, _) = a.as_chunks::<5>();
        let mut i = 0;
        while i < N / 4 {
            let [b0, b1, b2, b3, b4] = fields[i];
            let f0 = (b0 as u32 | (b1 as u32) << 8) & 0x3FF;
            let f1 = ((b1 as u32) >> 2 | (b2 as u32) << 6) & 0x3FF;
            let f2 = ((b2 as u32) >> 4 | (b3 as u32) << 4) & 0x3FF;
            let f3 = ((b3 as u32) >> 6 | (b4 as u32) << 2) & 0x3FF;
            self.coeffs[4 * i] = (f0 as i64) << D;
            self.coeffs[4 * i + 1] = (f1 as i64) << D;
            self.coeffs[4 * i + 2] = (f2 as i64) << D;
            self.coeffs[4 * i + 3] = (f3 as i64) << D;
            i += 1;
        }
    }

    /// `z` from 18-bit little-endian fields (four per nine bytes, at bit
    /// offsets 0, 18, 36, 54), mapped to `γ1 − field`. Fails if some
    /// coefficient has absolute value `≥ BOUND`; that is collected rather
    /// than returned at once because it is cheaper on valid signatures, not
    /// because `z` is secret.
    pub fn z_unpack<const BOUND: i64>(&mut self, a: &[u8; POLYZ_PACKEDBYTES]) -> Result<(), Error> {
        let mut bad = false;
        let (fields, _) = a.as_chunks::<9>();
        for (i, [lo @ .., hi]) in fields.iter().enumerate() {
            let lo = u64::from_le_bytes(*lo);
            let hi = *hi as u64;
            let c0 = GAMMA1 - (lo & 0x3FFFF) as i64;
            let c1 = GAMMA1 - ((lo >> 18) & 0x3FFFF) as i64;
            let c2 = GAMMA1 - ((lo >> 36) & 0x3FFFF) as i64;
            let c3 = GAMMA1 - (((lo >> 54) | (hi << 10)) & 0x3FFFF) as i64;
            self.coeffs[4 * i] = c0;
            self.coeffs[4 * i + 1] = c1;
            self.coeffs[4 * i + 2] = c2;
            self.coeffs[4 * i + 3] = c3;
            bad |= norm_at_least(c0, BOUND)
                || norm_at_least(c1, BOUND)
                || norm_at_least(c2, BOUND)
                || norm_at_least(c3, BOUND);
        }
        if bad {
            Err(Error::InvalidSignature)
        } else {
            Ok(())
        }
    }

    /// Standard representatives of `coeffs[k] · factor`, written into a
    /// prepared polynomial. A Plantard product rather than a `mod Q` of a
    /// 128-bit product: on SBPF a 128-bit division is a software routine, and
    /// preparation does this 5,120 times. Inputs are the sampled matrix
    /// entries in `[0, Q)` or `NTT(t1 · 2^d)` outputs below `2^26`, within
    /// Plantard's `Q · 2^8`.
    pub const fn freeze_scaled_into(&self, factor: PlantardConst, out: &mut PreparedPoly) {
        let mut k = 0;
        while k < N {
            out.set_coefficient(k, caddq(factor.mul(self.coeffs[k])) as u32);
            k += 1;
        }
    }

    /// One row of `Â∘ẑ − ĉ∘t̂1` from its prepared row, reduced once:
    /// `self[k] ≡ (Σ_j row[j][k]·z[j][k] − c[k]·row[L][k]) · (−2^-64)`, in
    /// `[−(Q+1)/2, Q/2)`.
    ///
    /// The reference reduces each product; reduction is linear modulo Q, so
    /// reducing the sum is congruent up to a constant factor the prepared
    /// tables absorb. `|ẑ| < 2^26` and `|ĉ| < 2^25`. Preparation
    /// writes standard representatives, plus a tag in each first word, but any
    /// `u32` words, as `ref_from_bytes` admits, keep the sum below the
    /// reduction's `Q^2 · 2^16`.
    pub fn row_lazy(&mut self, row: &[PreparedPoly; L + 1], z: &[&Poly; L], c: &Poly) {
        let at = |k: usize| {
            plantard_reduce(
                row[0]
                    .coefficient(k)
                    .wrapping_mul(z[0].coeffs[k])
                    .wrapping_add(row[1].coefficient(k).wrapping_mul(z[1].coeffs[k]))
                    .wrapping_add(row[2].coefficient(k).wrapping_mul(z[2].coeffs[k]))
                    .wrapping_add(row[3].coefficient(k).wrapping_mul(z[3].coeffs[k]))
                    .wrapping_sub(c.coeffs[k].wrapping_mul(row[L].coefficient(k))),
            )
        };
        // Four per iteration, and `while` rather than a range: 12.5K and 1.8K
        // CU less per verification.
        let mut k = 0;
        while k < N {
            self.coeffs[k] = at(k);
            self.coeffs[k + 1] = at(k + 1);
            self.coeffs[k + 2] = at(k + 2);
            self.coeffs[k + 3] = at(k + 3);
            k += 4;
        }
    }

    /// `self[k] += a[k] · z[k]` in 64 bits, no reduction: one matrix
    /// polynomial's contribution to a row, for the raw-key path that expands
    /// `Â` one polynomial at a time. `a` is a sampled polynomial in `[0, Q)`
    /// and `|ẑ| < 2^26`; four such terms and the `t1` term, with
    /// `|ĉ| < 2^25` and `|t̂1| < 2^26`, stay below `2^52`.
    pub fn add_products(&mut self, a: &Poly, z: &Poly) {
        for k in 0..N {
            self.coeffs[k] = self.coeffs[k].wrapping_add(a.coeffs[k].wrapping_mul(z.coeffs[k]));
        }
    }

    /// `self[k] -= c[k] · t[k]` in 64 bits: the `ĉ ∘ t̂1` term of a row.
    pub fn sub_products(&mut self, c: &Poly, t: &Poly) {
        for k in 0..N {
            self.coeffs[k] = self.coeffs[k].wrapping_sub(c.coeffs[k].wrapping_mul(t.coeffs[k]));
        }
    }

    /// Reduce an accumulated row into the inverse transform's input, with
    /// the factor the prepared tables carry applied here instead:
    /// `self[k] · (−2^-64) · factor`. With `factor = −f` this is congruent to
    /// the prepared-key row (`PreparedVerifyingKey`), in `[−(Q+1)/2, Q/2)`.
    pub fn reduce_row(&mut self, factor: PlantardConst) {
        for c in &mut self.coeffs {
            *c = factor.mul(plantard_reduce(*c));
        }
    }

    /// `w1Encode(UseHint(h, w))` for one row in one pass, from
    /// inverse-transform outputs. The reference runs these as separate
    /// passes; the values are the same.
    pub fn finish_row(&self, bits: &[u64; 4], out: &mut [u8; POLYW1_PACKEDBYTES]) {
        // Indexed rather than over `as_chunks`: 260 CU less per verification,
        // and 6.9K less when the consuming program enables overflow checks.
        let mut k = 0;
        while k < N {
            let c = [
                self.coeffs[k],
                self.coeffs[k + 1],
                self.coeffs[k + 2],
                self.coeffs[k + 3],
            ];
            let hints = bits[k / 64] >> (k % 64);
            let w0 = w1_coefficient(canonicalize_invntt(c[0]), hints & 1 == 1);
            let w1 = w1_coefficient(canonicalize_invntt(c[1]), (hints >> 1) & 1 == 1);
            let w2 = w1_coefficient(canonicalize_invntt(c[2]), (hints >> 2) & 1 == 1);
            let w3 = w1_coefficient(canonicalize_invntt(c[3]), (hints >> 3) & 1 == 1);
            let b = k / 4 * 3;
            out[b] = (w0 | w1 << 6) as u8;
            out[b + 1] = (w1 >> 2 | w2 << 4) as u8;
            out[b + 2] = (w2 >> 4 | w3 << 2) as u8;
            k += 4;
        }
    }
}
