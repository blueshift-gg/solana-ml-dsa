//! ML-DSA-44 (FIPS 204): 1,312-byte public keys and 2,420-byte signatures.
//! Other parameter sets are not accepted by these types.
//! `TURBO = true` replaces SHAKE128/256 with TurboSHAKE128/256, domain `0x1f`.
//! That variant requires matching key generation and signing; it is not FIPS 204.

pub use crate::Error;
use crate::params::{
    BETA, CRHBYTES, CTILDEBYTES, GAMMA1, K, L, N, POLYT1_PACKEDBYTES, POLYVECH_PACKEDBYTES,
    POLYW1_PACKEDBYTES, POLYZ_PACKEDBYTES, Q, SEEDBYTES, TRBYTES,
};
pub use crate::params::{CONTEXT_MAX_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::poly::Poly;
use crate::{codec, reduce};
use solana_shake::Shake;

/// `f = 2^64 / 256 mod Q`, the reference's final inverse-NTT multiplier
/// (`mont^2 / 256` in PQClean); the prepared tables carry `−f`.
pub(crate) const INVNTT_SCALE: i64 = 41978;
/// Plantard constant for scaling a table entry by `−f`.
const NEG_F_PLANTARD: u64 = reduce::plantard_constant(-INVNTT_SCALE);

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

// Byte arrays only, so the fields are the encoding: no padding, any address.
// `TURBO` is in no field, so one check covers both key types.
const _: () =
    assert!(size_of::<VerifyingKey>() == PUBLIC_KEY_LEN && align_of::<VerifyingKey>() == 1);
const _: () = assert!(size_of::<Signature>() == SIGNATURE_LEN && align_of::<Signature>() == 1);

/// What verification needs from a public key, computed once: `Â =
/// ExpandA(ρ)` and `NTT(t1 · 2^d)` scaled by `−f`, and `tr = H(pk, 64)`.
/// 20,544 bytes, 4-byte aligned, no padding; an account holds these bytes.
/// `TURBO` must match the key that produced the cache; the tags below check it.
///
/// The scaling: the reference reduces each row product by Montgomery
/// (`× 2^-32`) and ends its inverse transform with `× f · 2^-32`; this
/// verifier reduces the row sum by Plantard (`× −2^-64`) and skips the
/// final pass. `−f · (−2^-64) = 2^-32 · f · 2^-32`, and the transform is
/// linear, so the row is the reference's `w` modulo Q.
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
    #[allow(unsafe_code)]
    pub const fn as_bytes(&self) -> &[u8; size_of::<PreparedPoly>()] {
        // SAFETY: `repr(transparent)` over `[u32; N]`: that many initialized
        // bytes, no padding, and a byte array has no alignment to meet.
        unsafe { &*(self as *const Self as *const [u8; size_of::<PreparedPoly>()]) }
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

    /// The all-zero value to [`VerifyingKey::prepare_into`]. It verifies nothing.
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
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&PreparedVerifyingKey<TURBO>, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(4) {
            return Err(Error::InvalidAlignment);
        }
        // SAFETY: length and alignment checked; every bit pattern is a
        // valid `PreparedVerifyingKey` (only `u32` and `u8` fields, no padding).
        let key = unsafe { &*(bytes.as_ptr() as *const Self) };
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
    #[allow(unsafe_code)]
    pub fn mut_from_bytes(bytes: &mut [u8]) -> Result<&mut PreparedVerifyingKey<TURBO>, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(4) {
            return Err(Error::InvalidAlignment);
        }
        // SAFETY: as in `ref_from_bytes`; the borrow is exclusive.
        Ok(unsafe { &mut *(bytes.as_mut_ptr() as *mut Self) })
    }

    /// The prepared key as bytes, e.g. to write into an account.
    #[allow(unsafe_code)]
    pub const fn as_bytes(&self) -> &[u8; PREPARED_KEY_LEN] {
        // SAFETY: `repr(C)` with no padding; every byte is initialised.
        unsafe { &*(self as *const Self as *const [u8; PREPARED_KEY_LEN]) }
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
        if context.len() > CONTEXT_MAX_LEN {
            return Err(Error::ContextTooLong);
        }
        let m_prime = [&[0, context.len() as u8], context, message];
        self.verify_mu(&mu::<TURBO>(&self.tr, &m_prime), signature)
    }

    /// Verify caller-formatted `M′` (FIPS 204 Algorithm 8).
    /// The caller supplies all domain-separation framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_mu(&mu::<TURBO>(&self.tr, &[message]), signature)
    }

    /// ExternalMu-ML-DSA verification; the caller correctly binds `μ` to the key and message.
    pub fn verify_mu(&self, mu: &[u8; CRHBYTES], signature: &Signature) -> Result<(), Error> {
        // Every entry point ends here, including on keys that did not come
        // from `ref_from_bytes`.
        self.check_tags()?;
        signature.verify_mu(self, mu)
    }
}

/// `μ = H(tr ‖ M′, 64)`, with `M′` in parts: `0x00 ‖ |ctx| ‖ ctx ‖ msg` for
/// FIPS 204 Algorithm 3, the caller's own for Algorithm 8.
fn mu<const TURBO: bool>(tr: &[u8; TRBYTES], m_prime: &[&[u8]]) -> [u8; CRHBYTES] {
    let mut s = Shake::<256, TURBO>::new();
    s.absorb(tr);
    for part in m_prime {
        s.absorb(part);
    }
    let mut s = s.finalize_with_domain::<0x1f>();
    let mut mu = [0; CRHBYTES];
    s.squeeze(&mut mu);
    mu
}

/// A key in either form: how it yields row `i` of `Â∘ẑ − ĉ∘t̂1`, scaled by
/// `−f` and reduced once, the inverse transform's input.
trait Key<const TURBO: bool> {
    fn row(&self, w: &mut Poly, i: usize, z: [&Poly; L], c_hat: &Poly);
}

impl<const TURBO: bool> Key<TURBO> for PreparedVerifyingKey<TURBO> {
    fn row(&self, w: &mut Poly, i: usize, z: [&Poly; L], c_hat: &Poly) {
        w.row_lazy(&self.rows[i], z, c_hat);
    }
}

/// The public key itself, with no prepared key: `ExpandA` runs during
/// verification, one matrix polynomial at a time, so no frame holds more
/// than one polynomial. About 1.3M CU on SBPF, of which the standard's 90
/// Keccak permutations (`ExpandA` and `tr`) are 890K.
impl<const TURBO: bool> Key<TURBO> for VerifyingKey<TURBO> {
    fn row(&self, w: &mut Poly, i: usize, z: [&Poly; L], c_hat: &Poly) {
        for (j, zj) in z.iter().enumerate() {
            matrix_term::<TURBO>(w, &self.rho, ((i << 8) + j) as u16, zj);
        }
        t1_term(w, &self.t1[i], c_hat);
        w.reduce_row(NEG_F_PLANTARD);
    }
}

/// `w += ExpandA(ρ)_{nonce} ∘ z`, the matrix polynomial living only in this
/// frame.
#[inline(never)]
fn matrix_term<const TURBO: bool>(w: &mut Poly, rho: &[u8], nonce: u16, z: &Poly) {
    let mut a = Poly::ZERO;
    a.uniform::<TURBO>(rho, nonce);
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
        if context.len() > CONTEXT_MAX_LEN {
            return Err(Error::ContextTooLong);
        }
        let m_prime = [&[0, context.len() as u8], context, message];
        self.verify_mu(&mu::<TURBO>(&self.public_key_hash(), &m_prime), signature)
    }

    /// Verify caller-formatted `M′` (FIPS 204 Algorithm 8).
    /// The caller is responsible for domain separation and context framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_mu(&mu::<TURBO>(&self.public_key_hash(), &[message]), signature)
    }

    /// ExternalMu-ML-DSA verification. The caller must correctly bind `μ` to this key and message.
    pub fn verify_mu(&self, mu: &[u8; CRHBYTES], signature: &Signature) -> Result<(), Error> {
        signature.verify_mu(self, mu)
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
        let polys = out.rows.as_flattened_mut();
        let mut index = 0;
        while index < polys.len() {
            // Every stored polynomial has a valid index.
            let _ = self.prepare_poly_into(index, &mut polys[index]);
            index += 1;
        }
        out.tr = self.public_key_hash();
    }

    /// Prepares polynomial `index` of the 20, in the order they are stored:
    /// `5i + j` is `Â_ij` from `ExpandA(ρ)` for `j < 4` and `NTT(t1_i · 2^d)`
    /// for `j = 4`, scaled by `−f`. One polynomial lives in this frame, so a
    /// key can be built 1,024 bytes at a time: `#[inline(never)]` keeps it
    /// out of a caller's frame that holds the output. An invalid index
    /// leaves the output unchanged. A key built this way verifies nothing
    /// until all 20 are in place, and rejects its owner's signatures until
    /// [`Self::public_key_hash`] is too: see [`PreparedVerifyingKey`].
    #[inline(never)]
    pub const fn prepare_poly_into(
        &self,
        index: usize,
        out: &mut PreparedPoly,
    ) -> Result<(), Error> {
        if index >= K * (L + 1) {
            return Err(Error::InvalidIndex);
        }
        let (i, j) = (index / (L + 1), index % (L + 1));
        let mut p = Poly::ZERO;
        if j < L {
            p.uniform::<TURBO>(&self.rho, ((i << 8) + j) as u16);
        } else {
            p.t1_unpack_shifted(&self.t1[i]);
            p.ntt();
        }
        p.freeze_scaled_into(NEG_F_PLANTARD, out);
        out.set_coefficient(0, out.coefficient(0) as u32 + tag::<TURBO>(index));
        Ok(())
    }

    /// Compute the 64-byte public-key hash (`tr = H(pk, 64)`, FIPS 204 Algorithm 6 line 9).
    pub const fn public_key_hash(&self) -> [u8; TRBYTES] {
        let mut s = Shake::<256, TURBO>::new();
        s.absorb(self.as_bytes());
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut tr = [0u8; TRBYTES];
        s.squeeze(&mut tr);
        tr
    }

    /// Encoded byte length.
    pub const BYTE_LEN: usize = PUBLIC_KEY_LEN;

    /// Copy a fixed-size encoding. Prefer [`Self::ref_from_bytes`] on SBPF.
    /// Any bytes of this length decode, including a never-written account, for
    /// which anyone can compute a valid signature. Check
    /// [account initialization](VerifyingKey#account-initialization) before use.
    #[allow(unsafe_code)]
    pub const fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        // SAFETY: the same size, and every byte pattern is a key encoding.
        unsafe { core::mem::transmute(*bytes) }
    }

    /// Borrow a key after checking only its length.
    /// Any bytes of this length decode, including a never-written account, for
    /// which anyone can compute a valid signature. Check
    /// [account initialization](VerifyingKey#account-initialization) before use.
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        let bytes: &[u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        // SAFETY: `repr(C)` byte arrays filling the checked length, at
        // alignment 1; every byte pattern is a key encoding.
        Ok(unsafe { &*(bytes as *const [u8; PUBLIC_KEY_LEN] as *const Self) })
    }

    /// Borrow the encoding without copying.
    #[allow(unsafe_code)]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        // SAFETY: `repr(C)` byte arrays with no padding: that many
        // initialized bytes.
        unsafe { &*(self as *const Self as *const [u8; PUBLIC_KEY_LEN]) }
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
    #[allow(unsafe_code)]
    pub const fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        // SAFETY: the same size, and every byte pattern is a signature encoding.
        unsafe { core::mem::transmute(*bytes) }
    }

    /// Borrow encoded bytes without copying. Verification checks cryptographic validity.
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        let bytes: &[u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        // SAFETY: `repr(C)` byte arrays filling the checked length, at
        // alignment 1; every byte pattern is a signature encoding.
        Ok(unsafe { &*(bytes as *const [u8; SIGNATURE_LEN] as *const Self) })
    }

    /// Borrow the encoding without copying.
    #[allow(unsafe_code)]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        // SAFETY: `repr(C)` byte arrays with no padding: that many
        // initialized bytes.
        unsafe { &*(self as *const Self as *const [u8; SIGNATURE_LEN]) }
    }

    /// `NTT(z_j)` into `out`, after the norm check `‖z_j‖∞ < γ1 − β`.
    fn z_hat(&self, j: usize, out: &mut Poly) -> Result<(), Error> {
        if out.z_unpack(&self.z[j], GAMMA1 - BETA) {
            return Err(Error::InvalidSignature);
        }
        out.ntt();
        Ok(())
    }

    // One polynomial per SBPF frame: `verify_mu` owns `NTT(z_0)`,
    // each `with_z*` level owns `NTT(z_j)`,
    // `rows` owns `NTT(c)`, each `row` owns its `w`. `#[inline(never)]`
    // keeps the frames apart under LTO.

    /// ExternalMu-ML-DSA: FIPS 204 Algorithm 8 from `μ = H(tr ‖ M′, 64)` on,
    /// with the key in either form.
    #[inline(never)]
    fn verify_mu<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        mu: &[u8; CRHBYTES],
    ) -> Result<(), Error> {
        let counts = codec::hint_counts(&self.hints).ok_or(Error::InvalidSignature)?;
        let mut z0 = Poly::ZERO;
        self.z_hat(0, &mut z0)?;
        self.with_z1(key, mu, &counts, &z0)
    }

    #[inline(never)]
    fn with_z1<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; K],
        z0: &Poly,
    ) -> Result<(), Error> {
        let mut z1 = Poly::ZERO;
        self.z_hat(1, &mut z1)?;
        self.with_z2(key, mu, counts, z0, &z1)
    }

    #[inline(never)]
    fn with_z2<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; K],
        z0: &Poly,
        z1: &Poly,
    ) -> Result<(), Error> {
        let mut z2 = Poly::ZERO;
        self.z_hat(2, &mut z2)?;
        self.with_z3(key, mu, counts, z0, z1, &z2)
    }

    #[inline(never)]
    fn with_z3<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; K],
        z0: &Poly,
        z1: &Poly,
        z2: &Poly,
    ) -> Result<(), Error> {
        let mut z3 = Poly::ZERO;
        self.z_hat(3, &mut z3)?;
        self.rows(key, mu, counts, [z0, z1, z2, &z3])
    }

    /// Row `i` of `w1 = UseHint(h, INTT(Â∘ẑ − ĉ∘t̂1))`, absorbed into the
    /// running `H(μ ‖ w1Encode(w1))`.
    #[inline(never)]
    fn row<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        counts: &[u8; K],
        z: [&Poly; L],
        c_hat: &Poly,
        i: usize,
        s: &mut Shake<256, TURBO>,
    ) {
        let mut w = Poly::ZERO;
        key.row(&mut w, i, z, c_hat);
        w.invntt();
        let mut packed = [0u8; POLYW1_PACKEDBYTES];
        w.finish_row(&codec::hint_bitmap(&self.hints, counts, i), &mut packed);
        s.absorb(&packed);
    }

    /// `c̃ = H(μ ‖ w1Encode(w1))`, row by row.
    #[inline(never)]
    fn rows<const TURBO: bool>(
        &self,
        key: &impl Key<TURBO>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; K],
        z: [&Poly; L],
    ) -> Result<(), Error> {
        let mut c_hat = Poly::ZERO;
        c_hat.challenge::<TURBO>(&self.c_tilde);
        c_hat.ntt();

        let mut s = Shake::<256, TURBO>::new();
        s.absorb(mu);
        for i in 0..K {
            self.row(key, counts, z, &c_hat, i, &mut s);
        }
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut c2 = [0u8; CTILDEBYTES];
        s.squeeze(&mut c2);
        if c2 == self.c_tilde {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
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
