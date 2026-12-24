//! ML-DSA-44 (FIPS 204): 1,312-byte public keys and 2,420-byte signatures.
//! Other parameter sets are not accepted by these types.
//! `TURBO = true` replaces SHAKE128/256 with TurboSHAKE128/256, domain `0x1f`.
//! That variant requires matching key generation and signing; it is not FIPS 204.

pub use crate::Error;
use crate::bytes;
use crate::hints::ValidatedHints;
use crate::params::{
    BETA, CTILDEBYTES, GAMMA1, K, L, MU_LEN, N, POLYT1_PACKEDBYTES, POLYVECH_PACKEDBYTES,
    POLYW1_PACKEDBYTES, POLYZ_PACKEDBYTES, PURE_DOMAIN_TAG, Q, SEEDBYTES, SHAKE_DOMAIN, TRBYTES,
};
pub use crate::params::{CONTEXT_MAX_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::poly::Poly;
use crate::reduce::PlantardConst;
use solana_shake::Shake;

/// `f = 2^56 mod Q`. Table entries carry `−f`, which cancels both the `1/256`
/// that `invntt` skips and the `−2^-64` of the row's Plantard reduction:
/// `−2^56 · (−2^-64) = 2^-8`.
pub(crate) const INVNTT_SCALE: i64 = (1i64 << 56) % Q;
/// The factor `−f`.
const NEG_F: PlantardConst = PlantardConst::for_factor(-INVNTT_SCALE);

/// `ρ ‖ t1`, 1,312 bytes. On SBPF, use [`Self::ref_from_bytes`] to avoid
/// putting owned copies (`from_bytes`, `try_from`, `clone`) on the 4 KiB stack frame.
///
/// `TURBO` selects SHAKE (`false`, the default) or TurboSHAKE (`true`).
/// The protocol must bind the variant to the key because the encoding omits it.
///
/// # Account initialization
///
/// Any 1,312 bytes decode, as FIPS 204 specifies, and some of them accept a
/// signature that anyone can compute from the key and the message. These are
/// the keys whose `t1` coefficients are all zero or close to either end of
/// their range, 0 or 1023, including a never-written account and any buffer
/// filled with `0x00` or `0xff`. Comparing the key with zero does not find the
/// others. Verification accepts them, as the standard requires, so never take
/// a key from account data the program has not initialized: use
/// program-controlled state to confirm registration of a properly generated key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VerifyingKey<const TURBO: bool = false> {
    rho: [u8; SEEDBYTES],
    t1: [[u8; POLYT1_PACKEDBYTES]; K],
}

/// `c̃ ‖ z ‖ h`, 2,420 bytes. On SBPF, use [`Self::ref_from_bytes`].
/// Owned copies (`from_bytes`, `try_from`, `clone`) can overflow a 4 KiB
/// stack frame, especially when returning a signature from a helper.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Signature {
    c_tilde: [u8; CTILDEBYTES],
    z: [[u8; POLYZ_PACKEDBYTES]; L],
    hints: [u8; POLYVECH_PACKEDBYTES],
}

/// What verification needs from a public key, computed once: `Â =
/// ExpandA(ρ)` and `NTT(t1 · 2^d)` scaled by `−f`, and `tr = H(pk, 64)`.
/// 20,544 bytes, 4-byte aligned, no padding; an account holds these bytes.
/// `TURBO` must match the key that produced the cache; the tags below check it.
///
/// The scaling: this verifier reduces a row's sum by Plantard, which
/// multiplies by `−2^-64`, and skips the inverse transform's final `× 1/256`.
/// With `f = 2^56`, `−f · (−2^-64) = 1/256`, and the transform is linear, so
/// the row is FIPS 204's `w` modulo Q.
///
/// The 20 polynomials are stored one after another, row by row, `(Â_i0, …,
/// Â_i3, t̂1_i)` for each row `i`, then `tr`; so the key can be built, and
/// copied, a polynomial at a time ([`VerifyingKey::prepare_poly_into`]).
///
/// The first word of each polynomial also carries a tag for its position, the
/// variant and the layout, as a multiple of `Q` added to the coefficient: the
/// residue is the same, so the arithmetic does not see it. Decoding and
/// verification return [`Error::InvalidTag`] unless all 20 tags are right, so a
/// buffer that was never written, was filled with one byte value, or is
/// missing a polynomial or has one in another's place verifies nothing.
///
/// The tags are not authentication. Polynomials someone else chose can accept
/// forged signatures, even if every coefficient is in range. Prepare all 20 and
/// `tr` from the same registered compact key, and check imported bytes with
/// [`Self::ref_from_bytes_checked`] against the compact key bound to the
/// account before using them for authorization.
///
/// Neither these bytes nor [`Self::public_key_hash`] identify a key: many
/// encodings verify as the same key, and the stored hash is not checked
/// against the polynomials. Identify a key by its compact form.
#[repr(C)]
pub struct PreparedVerifyingKey<const TURBO: bool = false> {
    /// `−f · (Â_i0, Â_i1, Â_i2, Â_i3, NTT(t1_i · 2^d))`, standard
    /// representatives.
    rows: [[PreparedPoly; L + 1]; K],
    tr: [u8; TRBYTES],
}

/// One prepared polynomial, stored as 256 little-endian 32-bit words.
#[repr(transparent)]
pub struct PreparedPoly([u32; N]);

impl PreparedPoly {
    /// The all-zero value to [`VerifyingKey::prepare_poly_into`].
    pub const ZERO: Self = Self([0; N]);

    pub(crate) const fn set_coefficient(&mut self, k: usize, value: u32) {
        self.0[k] = value.to_le();
    }

    // Keep each prepared-row load a single instruction on SBPF.
    #[inline(always)]
    pub(crate) const fn coefficient(&self, k: usize) -> i64 {
        u32::from_le(self.0[k]) as i64
    }

    /// The polynomial as a prepared key stores it.
    pub const fn as_bytes(&self) -> &[u8; size_of::<PreparedPoly>()] {
        bytes::as_bytes(self)
    }
}

const PREPARED_KEY_LEN: usize = size_of::<PreparedVerifyingKey>();

/// What the first word of polynomial `index` carries on top of its coefficient:
/// a multiple of `Q`, never zero, different for every position, variant and
/// layout. A 32-bit word has room for multiples up to 511.
const fn tag<const TURBO: bool>(index: usize) -> u32 {
    /// Add one when the stored form changes.
    const LAYOUT: usize = 0;
    const POLYS: usize = K * (L + 1);
    const { assert!((LAYOUT + 1) * 2 * POLYS <= 511) };
    let multiple = 1 + index + POLYS * (TURBO as usize + 2 * LAYOUT);
    multiple as u32 * Q as u32
}

impl<const TURBO: bool> PreparedVerifyingKey<TURBO> {
    fn check_tags(&self) -> Result<(), Error> {
        for (index, poly) in self.rows.as_flattened().iter().enumerate() {
            let coefficient = poly.coefficient(0) - tag::<TURBO>(index) as i64;
            if !(0..Q).contains(&coefficient) {
                return Err(Error::InvalidTag);
            }
        }
        Ok(())
    }

    /// Decode an owned cache on a host, checking the tags and that every coefficient is below `Q`.
    /// A cache can pass this check and accept another signer's signature.
    /// For untrusted input, use [`Self::ref_from_bytes_checked`] with the expected
    /// compact key, or prepare the cache directly from that key.
    ///
    /// Untagged words at or above `Q` are rejected because preparation never
    /// writes one. [`ref_from_bytes`](Self::ref_from_bytes) accepts them: the
    /// arithmetic is sound for any `u32`, and the scan would cost every
    /// on-chain verification.
    #[cfg(not(target_os = "solana"))]
    pub fn from_bytes(bytes: &[u8; PREPARED_KEY_LEN]) -> Result<Self, Error> {
        let mut out = Self::ZERO;
        let (words, tr) = bytes.split_at(Self::PUBLIC_KEY_HASH_OFFSET);
        let polys = out.rows.as_flattened_mut().iter_mut();
        for (value, bytes) in polys
            .flat_map(|poly| &mut poly.0)
            .zip(words.as_chunks::<4>().0)
        {
            *value = u32::from_ne_bytes(*bytes);
        }
        out.tr.copy_from_slice(tr);
        // A right tag leaves a first word one encoding; the rest carry none.
        out.check_tags()?;
        for poly in out.rows.as_flattened() {
            if (1..N).any(|k| poly.coefficient(k) >= Q) {
                return Err(Error::InvalidEncoding);
            }
        }
        Ok(out)
    }

    /// Byte length of the prepared form, excluding any caller-owned account header.
    pub const BYTE_LEN: usize = PREPARED_KEY_LEN;

    /// All bytes zero: a buffer for [`VerifyingKey::prepare_into`] to write. It
    /// verifies nothing.
    pub const ZERO: Self = Self {
        rows: [const { [PreparedPoly::ZERO; L + 1] }; K],
        tr: [0; TRBYTES],
    };

    /// Byte offset of the public-key hash (`tr`), after the 20 prepared
    /// polynomials.
    pub const PUBLIC_KEY_HASH_OFFSET: usize = PREPARED_KEY_LEN - TRBYTES;

    /// Borrows a prepared key from account data. Returns an error if the length is
    /// not [`BYTE_LEN`](Self::BYTE_LEN), the start is not 4-byte aligned, or a
    /// polynomial is missing, misplaced, or of another variant or layout.
    ///
    /// This checks nothing else. Different words can represent
    /// the same residue modulo `Q`. A caller-supplied cache can accept another
    /// signer's signature. Only borrow unchanged bytes the program prepared
    /// or checked with [`Self::ref_from_bytes_checked`] for the account's
    /// compact key and `TURBO` choice.
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&PreparedVerifyingKey<TURBO>, Error> {
        let key: &Self = bytes::ref_from_bytes(bytes)?;
        key.check_tags()?;
        Ok(key)
    }

    /// Borrow an imported cache only if every byte matches the preparation
    /// of the expected public key with this `TURBO` choice and layout.
    /// Returns [`Error::InvalidTag`] for another variant or layout and
    /// [`Error::InvalidEncoding`] for any other mismatch. Use once at registration
    /// since this recomputes all 20 polynomials, one at a time.
    pub fn ref_from_bytes_checked<'a>(
        bytes: &'a [u8],
        key: &VerifyingKey<TURBO>,
    ) -> Result<&'a Self, Error> {
        let prepared = Self::ref_from_bytes(bytes)?;
        if prepared.tr != key.public_key_hash() {
            return Err(Error::InvalidEncoding);
        }
        let mut expected = PreparedPoly::ZERO;
        for (i, stored) in prepared.rows.as_flattened().iter().enumerate() {
            key.prepare_poly_into(i, &mut expected)?;
            if stored.as_bytes() != expected.as_bytes() {
                return Err(Error::InvalidEncoding);
            }
        }
        Ok(prepared)
    }

    /// Mutable form of [`ref_from_bytes`](Self::ref_from_bytes), for
    /// [`VerifyingKey::prepare_into`] to write: the tags are not checked here,
    /// but verification checks them.
    pub fn mut_from_bytes(bytes: &mut [u8]) -> Result<&mut PreparedVerifyingKey<TURBO>, Error> {
        bytes::mut_from_bytes(bytes)
    }

    /// The prepared key as bytes, e.g. to write into an account.
    pub const fn as_bytes(&self) -> &[u8; PREPARED_KEY_LEN] {
        bytes::as_bytes(self)
    }

    /// Borrow the cached `tr = H(pk, 64)`. This reads the stored bytes without checking
    /// that they correspond to the polynomials or the expected public key.
    pub fn public_key_hash(&self) -> &[u8; TRBYTES] {
        &self.tr
    }

    /// Verify a message with an empty FIPS 204 context, using the cached key.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_with_context(message, &[], signature)
    }

    /// Verify with the algorithm's native context (at most 255 bytes), using
    /// the cached key.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        let mu = mu_with_context::<TURBO>(&self.tr, context, message)?;
        self.verify_mu(&mu, signature)
    }

    /// Verify caller-formatted `M′` (FIPS 204 Algorithm 8).
    /// The caller supplies all domain-separation framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_mu(
            &shake256_hash::<TURBO, TRBYTES>(&self.tr, &[message]),
            signature,
        )
    }

    /// ExternalMu-ML-DSA verification; the caller correctly binds `μ` to the key and message.
    pub fn verify_mu(&self, mu: &[u8; MU_LEN], signature: &Signature) -> Result<(), Error> {
        // Every entry point ends here, including on keys that did not come
        // from `ref_from_bytes`.
        self.check_tags()?;
        verify_mu(self, mu, signature)
    }
}

/// `H(head ‖ rest, 64)`, the form of both `tr` and `μ`. `head` is apart from
/// `rest` for its length: SBPF absorbs a fixed-size array for less than a
/// slice.
const fn shake256_hash<const TURBO: bool, const HEAD: usize>(
    head: &[u8; HEAD],
    rest: &[&[u8]],
) -> [u8; 64] {
    let mut s = Shake::<256, TURBO>::new();
    s.absorb(head);
    let mut i = 0;
    while i < rest.len() {
        s.absorb(rest[i]);
        i += 1;
    }
    squeeze(&mut s)
}

/// The first `LEN` output bytes of what `s` absorbed.
const fn squeeze<const TURBO: bool, const LEN: usize>(s: &mut Shake<256, TURBO>) -> [u8; LEN] {
    let mut out = [0; LEN];
    s.finalize_with_domain::<SHAKE_DOMAIN>().squeeze(&mut out);
    out
}

/// `μ = H(tr ‖ M′, 64)` with the `M′` of FIPS 204 Algorithm 3:
/// `0x00 ‖ |ctx| ‖ ctx ‖ msg`.
fn mu_with_context<const TURBO: bool>(
    tr: &[u8; TRBYTES],
    context: &[u8],
    message: &[u8],
) -> Result<[u8; MU_LEN], Error> {
    if context.len() > CONTEXT_MAX_LEN {
        return Err(Error::ContextTooLong);
    }
    let prefix = [PURE_DOMAIN_TAG, context.len() as u8];
    Ok(shake256_hash::<TURBO, TRBYTES>(
        tr,
        &[&prefix, context, message],
    ))
}

/// A key in either form: how it yields row `i` of `Â∘ẑ − ĉ∘t̂1`, scaled by
/// `−f` and reduced once, the inverse transform's input.
trait Key<const TURBO: bool> {
    fn row(&self, w: &mut Poly, i: usize, z: &[&Poly; L], c_hat: &Poly);
}

impl<const TURBO: bool> Key<TURBO> for PreparedVerifyingKey<TURBO> {
    fn row(&self, w: &mut Poly, i: usize, z: &[&Poly; L], c_hat: &Poly) {
        w.row_lazy(&self.rows[i], z, c_hat);
    }
}

/// The public key itself, with no prepared key: `ExpandA` runs during
/// verification, one matrix polynomial at a time, so no frame holds more
/// than one polynomial. With SHAKE, about 1.3M CU on SBPF, of which the
/// standard's 90 Keccak permutations (`ExpandA` and `tr`) are 890K. Sending
/// both the key and signature requires a V1 transaction; the caller must also
/// budget for its accounts and message.
impl<const TURBO: bool> Key<TURBO> for VerifyingKey<TURBO> {
    fn row(&self, w: &mut Poly, i: usize, z: &[&Poly; L], c_hat: &Poly) {
        for (j, zj) in z.iter().enumerate() {
            matrix_term::<TURBO>(w, &self.rho, i, j, zj);
        }
        t1_term(w, &self.t1[i], c_hat);
        w.reduce_row(NEG_F);
    }
}

/// `w += ExpandA(ρ)_{row, col} ∘ z`, the matrix polynomial living only in this
/// frame.
#[inline(never)]
fn matrix_term<const TURBO: bool>(
    w: &mut Poly,
    rho: &[u8; SEEDBYTES],
    row: usize,
    col: usize,
    z: &Poly,
) {
    let mut a = Poly::ZERO;
    a.uniform::<TURBO>(rho, row, col);
    w.add_products(&a, z);
}

/// `w −= ĉ ∘ NTT(t1_i · 2^d)`, the `t1` polynomial living only in this frame.
#[inline(never)]
fn t1_term(w: &mut Poly, t1: &[u8; POLYT1_PACKEDBYTES], c_hat: &Poly) {
    let mut t = Poly::ZERO;
    t.t1_unpack_shifted(t1);
    t.ntt();
    w.sub_products(c_hat, &t);
}

impl<const TURBO: bool> VerifyingKey<TURBO> {
    /// Verify a message with an empty FIPS 204 context.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_with_context(message, &[], signature)
    }

    /// Verify a message with the algorithm's native context (at most 255 bytes).
    /// Compact SHAKE verification used 1.33M CU on SBPF v3 for a 32-byte message
    /// and 13-byte context. Budget for your full transaction and maximum message
    /// length, or use a [prepared key](PreparedVerifyingKey) to avoid expanding the matrix.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        let mu = mu_with_context::<TURBO>(&self.public_key_hash(), context, message)?;
        self.verify_mu(&mu, signature)
    }

    /// Verify caller-formatted `M′` (FIPS 204 Algorithm 8).
    /// The caller is responsible for domain separation and context framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_mu(
            &shake256_hash::<TURBO, TRBYTES>(&self.public_key_hash(), &[message]),
            signature,
        )
    }

    /// ExternalMu-ML-DSA verification. The caller must correctly bind `μ` to this key and message.
    pub fn verify_mu(&self, mu: &[u8; MU_LEN], signature: &Signature) -> Result<(), Error> {
        verify_mu(self, mu, signature)
    }

    /// Prepare by value on a host: a 20 KB return value does not fit an SBPF
    /// frame. On Solana, use a `static` or an account with
    /// [`Self::prepare_into`].
    #[cfg(not(target_os = "solana"))]
    pub const fn prepare(&self) -> PreparedVerifyingKey<TURBO> {
        let mut out = PreparedVerifyingKey::ZERO;
        self.prepare_into(&mut out);
        out
    }

    /// Prepares the key in place (FIPS 204 `ExpandA`, `NTT(t1 · 2^d)`, `tr`)
    /// without a large return value or heap allocation, e.g. into an account
    /// borrowed with [`PreparedVerifyingKey::mut_from_bytes`].
    pub const fn prepare_into(&self, out: &mut PreparedVerifyingKey<TURBO>) {
        let mut row = 0;
        while row < K {
            let mut col = 0;
            while col <= L {
                self.prepare_poly_at(row, col, &mut out.rows[row][col]);
                col += 1;
            }
            row += 1;
        }
        out.tr = self.public_key_hash();
    }

    /// Prepares polynomial `index` of the 20, in the order they are stored:
    /// `5i + j` is `Â_ij` from `ExpandA(ρ)` for `j < 4` and `NTT(t1_i · 2^d)`
    /// for `j = 4`, scaled by `−f`. A key can be built 1,024 bytes at a time
    /// this way, but verifies nothing until all 20 are in place, and rejects its
    /// owner's signatures until [`Self::public_key_hash`] is too: see
    /// [`PreparedVerifyingKey`]. An invalid index leaves the output unchanged.
    pub const fn prepare_poly_into(
        &self,
        index: usize,
        out: &mut PreparedPoly,
    ) -> Result<(), Error> {
        if index >= K * (L + 1) {
            return Err(Error::InvalidIndex);
        }
        self.prepare_poly_at(index / (L + 1), index % (L + 1), out);
        Ok(())
    }

    /// Polynomial `col` of stored row `row`. One polynomial lives in this
    /// frame; `#[inline(never)]` keeps it out of a caller's frame that holds
    /// the output.
    #[inline(never)]
    const fn prepare_poly_at(&self, row: usize, col: usize, out: &mut PreparedPoly) {
        let mut p = Poly::ZERO;
        if col < L {
            p.uniform::<TURBO>(&self.rho, row, col);
        } else {
            p.t1_unpack_shifted(&self.t1[row]);
            p.ntt();
        }
        p.freeze_scaled_into(NEG_F, out);
        let tag = tag::<TURBO>((L + 1) * row + col);
        out.set_coefficient(0, out.coefficient(0) as u32 + tag);
    }

    /// Compute the 64-byte public-key hash (`tr = H(pk, 64)`, FIPS 204 Algorithm 6 line 9).
    pub const fn public_key_hash(&self) -> [u8; TRBYTES] {
        shake256_hash::<TURBO, PUBLIC_KEY_LEN>(self.as_bytes(), &[])
    }

    /// Encoded byte length.
    pub const BYTE_LEN: usize = PUBLIC_KEY_LEN;

    /// Copy a fixed-size encoding. Prefer [`Self::ref_from_bytes`] on SBPF.
    /// Any bytes of this length decode, including a never-written account, for
    /// which anyone can compute a valid signature. Check
    /// [account initialization](VerifyingKey#account-initialization) before use.
    pub const fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        bytes::from_bytes(bytes)
    }

    /// Borrow a key after checking only its length.
    /// Any bytes of this length decode, including a never-written account, for
    /// which anyone can compute a valid signature. Check
    /// [account initialization](VerifyingKey#account-initialization) before use.
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        bytes::ref_from_bytes(bytes)
    }

    /// Borrow the encoding without copying.
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        bytes::as_bytes(self)
    }
}

impl<const TURBO: bool> TryFrom<&[u8]> for VerifyingKey<TURBO> {
    type Error = Error;

    /// Copy the encoding. Prefer [`Self::ref_from_bytes`] on SBPF.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(bytes))
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = Error;

    /// Copy the encoding. Prefer [`Self::ref_from_bytes`] on SBPF.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_bytes(bytes))
    }
}

impl Signature {
    /// Encoded byte length.
    pub const BYTE_LEN: usize = SIGNATURE_LEN;

    /// Copy a fixed-size encoding. Prefer [`Self::ref_from_bytes`] on SBPF.
    pub const fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        bytes::from_bytes(bytes)
    }

    /// Borrow encoded bytes without copying. Verification checks cryptographic validity.
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        bytes::ref_from_bytes(bytes)
    }

    /// Borrow the encoding without copying.
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        bytes::as_bytes(self)
    }
}

/// ExternalMu-ML-DSA: FIPS 204 Algorithm 8 from `μ = H(tr ‖ M′, 64)` on, with
/// the key in either form.
fn verify_mu<const TURBO: bool>(
    key: &impl Key<TURBO>,
    mu: &[u8; MU_LEN],
    signature: &Signature,
) -> Result<(), Error> {
    let hints = ValidatedHints::new(&signature.hints)?;
    Verification {
        key,
        mu,
        signature,
        hints,
    }
    .with_z0()
}

/// What every step of one verification reads, behind one pointer: SBPF passes
/// five arguments in registers.
///
/// One polynomial per SBPF frame: each `with_z*` level owns `NTT(z_j)`, `rows`
/// owns `NTT(c)`, each `row` owns its `w`. `#[inline(never)]` keeps the frames
/// apart under LTO.
struct Verification<'a, P, const TURBO: bool> {
    key: &'a P,
    mu: &'a [u8; MU_LEN],
    signature: &'a Signature,
    hints: ValidatedHints<'a>,
}

impl<P: Key<TURBO>, const TURBO: bool> Verification<'_, P, TURBO> {
    /// `NTT(z_j)` into `out`, after the norm check `‖z_j‖∞ < γ1 − β`.
    fn z_hat(&self, j: usize, out: &mut Poly) -> Result<(), Error> {
        out.z_unpack::<{ GAMMA1 - BETA }>(&self.signature.z[j])?;
        out.ntt();
        Ok(())
    }

    #[inline(never)]
    fn with_z0(&self) -> Result<(), Error> {
        let mut z0 = Poly::ZERO;
        self.z_hat(0, &mut z0)?;
        self.with_z1(&z0)
    }

    #[inline(never)]
    fn with_z1(&self, z0: &Poly) -> Result<(), Error> {
        let mut z1 = Poly::ZERO;
        self.z_hat(1, &mut z1)?;
        self.with_z2(z0, &z1)
    }

    #[inline(never)]
    fn with_z2(&self, z0: &Poly, z1: &Poly) -> Result<(), Error> {
        let mut z2 = Poly::ZERO;
        self.z_hat(2, &mut z2)?;
        self.with_z3(z0, z1, &z2)
    }

    #[inline(never)]
    fn with_z3(&self, z0: &Poly, z1: &Poly, z2: &Poly) -> Result<(), Error> {
        let mut z3 = Poly::ZERO;
        self.z_hat(3, &mut z3)?;
        self.rows(&[z0, z1, z2, &z3])
    }

    /// `c̃ = H(μ ‖ w1Encode(w1))`, row by row.
    #[inline(never)]
    fn rows(&self, z: &[&Poly; L]) -> Result<(), Error> {
        let mut c_hat = Poly::ZERO;
        c_hat.challenge::<TURBO>(&self.signature.c_tilde);
        c_hat.ntt();

        let mut s = Shake::<256, TURBO>::new();
        s.absorb(self.mu);
        for i in 0..K {
            self.row(i, z, &c_hat, &mut s);
        }
        let c_tilde: [u8; CTILDEBYTES] = squeeze(&mut s);
        if c_tilde == self.signature.c_tilde {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// Row `i` of `w1 = UseHint(h, INTT(Â∘ẑ − ĉ∘t̂1))`, absorbed into the
    /// running `H(μ ‖ w1Encode(w1))`.
    #[inline(never)]
    fn row(&self, i: usize, z: &[&Poly; L], c_hat: &Poly, s: &mut Shake<256, TURBO>) {
        let mut w = Poly::ZERO;
        self.key.row(&mut w, i, z, c_hat);
        w.invntt();
        let mut packed = [0u8; POLYW1_PACKEDBYTES];
        w.finish_row(&self.hints.bitmap(i), &mut packed);
        s.absorb(&packed);
    }
}

impl<const TURBO: bool> AsRef<[u8]> for VerifyingKey<TURBO> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
#[cfg(not(target_os = "solana"))]
impl<const TURBO: bool> TryFrom<&[u8]> for PreparedVerifyingKey<TURBO> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes.try_into().map_err(|_| Error::InvalidLength)?)
    }
}
