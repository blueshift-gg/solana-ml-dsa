//! Keys, signatures and verification (FIPS 204 Algorithms 3 and 8), for
//! every [`Scheme`]. The hash is chosen once per call, here, so the
//! arithmetic below stays generic over a plain `TURBO` flag.

use crate::Error;
use crate::params::{CONTEXT_MAX_LEN, CRHBYTES, N, POLYT1_PACKEDBYTES, SEEDBYTES, TRBYTES};
use crate::poly::Poly;
use crate::scheme::{
    MAX_K, MAX_L, MAX_W1_BYTES, Scheme, SealedHash, SealedScheme, hint_bytes, w1_bytes, z_bytes,
};
use crate::{codec, reduce};
use core::fmt;
use solana_shake::Shake as Keccak;

/// `f = 2^64 / 256 mod Q`, the reference's final inverse-NTT multiplier
/// (`mont^2 / 256` in PQClean); the prepared tables carry `−f`.
pub(crate) const INVNTT_SCALE: i64 = 41978;
/// Plantard constant for scaling a table entry by `−f`.
const NEG_F_PLANTARD: u64 = reduce::plantard_constant(-INVNTT_SCALE);

/// Whether `S` runs on TurboSHAKE.
const fn turbo<S: Scheme>() -> bool {
    <S::Hash as SealedHash>::TURBO
}

/// The bytes of `value`.
///
/// # Safety
///
/// `T` is initialized plain data without padding: a scheme's byte arrays,
/// or a [`PreparedVerifyingKey`].
#[allow(unsafe_code)]
const unsafe fn bytes_of<T>(value: &T) -> &[u8] {
    // SAFETY: the caller's `T` has `size_of::<T>()` initialized bytes.
    unsafe { core::slice::from_raw_parts(value as *const T as *const u8, size_of::<T>()) }
}

/// `ρ ‖ t1`: 1,312, 1,952 or 2,592 bytes.
///
/// The encoding does not identify the [`Hash`](crate::Hash); the protocol must bind it to
/// the key.
#[repr(transparent)]
pub struct VerifyingKey<S: Scheme>(S::PublicKey);

/// `c̃ ‖ z ‖ h`: 2,420, 3,309 or 4,627 bytes.
#[repr(transparent)]
pub struct Signature<S: Scheme>(S::Signature);

/// What verification needs from a public key, computed once: `Â =
/// ExpandA(ρ)` and `NTT(t1 · 2^d)` scaled by `−f`, and `tr = H(pk, 64)`.
/// `k(ℓ + 1)` polynomials of 1,024 bytes and the 64-byte `tr`: 20,544,
/// 36,928 or 65,600 bytes, 4-byte aligned, no padding; an account holds
/// these bytes. The [`Hash`](crate::Hash) must match the key that produced them and is not
/// encoded in them.
///
/// The scaling: the reference reduces each row product by Montgomery
/// (`× 2^-32`) and ends its inverse transform with `× f · 2^-32`; this
/// verifier reduces the row sum by Plantard (`× −2^-64`) and skips the
/// final pass. `−f · (−2^-64) = 2^-32 · f · 2^-32`, and the transform is
/// linear, so the row is the reference's `w` modulo Q.
///
/// The polynomials are stored one after another, row by row, `(Â_i0, …,
/// Â_i(ℓ−1), t̂1_i)` for each row `i`, then `tr`; so the key can be built,
/// and copied, a polynomial at a time ([`VerifyingKey::prepare_poly_into`]).
///
/// A key built that way is a key only once all `k(ℓ + 1)` polynomials and
/// `tr` are written, and the caller must keep it from verifying anything
/// until then. Unwritten polynomials read as zero, and with every `t̂1` zero
/// the signature with `z = 0` and no hints verifies for any message: `w` is
/// zero, so `c̃` depends on the message alone. The same holds for any
/// polynomial the caller lets someone else choose: bind every written byte
/// to the public key it was prepared from.
#[repr(C)]
pub struct PreparedVerifyingKey<S: Scheme> {
    /// `−f · (Â_i0, …, Â_i(ℓ−1), NTT(t1_i · 2^d))` for each row `i`,
    /// standard representatives.
    rows: <S as SealedScheme>::Rows,
    tr: [u8; TRBYTES],
}

/// One polynomial of a prepared key: 256 coefficients, 1,024 bytes.
#[repr(transparent)]
pub struct PreparedPoly(pub(crate) [u32; N]);

impl PreparedPoly {
    /// The all-zero value to [`VerifyingKey::prepare_poly_into`].
    pub const ZERO: Self = Self([0; N]);

    /// The polynomial as a prepared key stores it.
    #[allow(unsafe_code)]
    pub const fn as_bytes(&self) -> &[u8; size_of::<PreparedPoly>()] {
        // SAFETY: `repr(transparent)` over `[u32; N]`: that many initialized
        // bytes, no padding, and a byte array has no alignment to meet.
        unsafe { &*(self as *const Self as *const [u8; size_of::<PreparedPoly>()]) }
    }
}

impl<S: Scheme> PreparedVerifyingKey<S> {
    /// Byte length of the prepared form, excluding any caller-owned account header.
    pub const BYTE_LEN: usize = size_of::<Self>();

    /// Byte offset of the public-key hash (`tr`), after the polynomials.
    pub const PUBLIC_KEY_HASH_OFFSET: usize = Self::BYTE_LEN - TRBYTES;

    /// The all-zero value to [`VerifyingKey::prepare_into`].
    #[allow(unsafe_code)]
    pub const ZERO: Self = Self {
        // SAFETY: `Rows` is an array of `PreparedPoly`, `u32`s, for which
        // all-zero bytes are a value.
        rows: unsafe { core::mem::zeroed() },
        tr: [0; TRBYTES],
    };

    /// Borrows a prepared key from account data. Returns an error if the length is
    /// not [`BYTE_LEN`](Self::BYTE_LEN) or the start is not 4-byte aligned.
    ///
    /// Any bytes of that shape are a key: a word at or above `Q` acts as its
    /// residue and stays within the arithmetic's range. Which key they are is
    /// the caller's to bind, as with a public key: the bytes
    /// [`VerifyingKey::prepare_into`] wrote, for the same [`Scheme`], in an
    /// account only the caller's program writes. Bytes anyone else chose are
    /// unsafe to verify against: an all-zero key accepts a forgery for any
    /// message.
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(4) {
            return Err(Error::InvalidAlignment);
        }
        // SAFETY: length and alignment checked; every bit pattern is a
        // valid `PreparedVerifyingKey` (only `u32` and `u8` fields, no padding).
        Ok(unsafe { &*(bytes.as_ptr() as *const Self) })
    }

    /// Mutable form of [`ref_from_bytes`](Self::ref_from_bytes), for
    /// [`VerifyingKey::prepare_into`].
    #[allow(unsafe_code)]
    pub fn mut_from_bytes(bytes: &mut [u8]) -> Result<&mut Self, Error> {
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
    pub const fn as_bytes(&self) -> &[u8] {
        // SAFETY: `repr(C)` with no padding; every byte is initialised.
        unsafe { bytes_of(self) }
    }

    /// Borrow the 64-byte public-key hash (`tr = H(pk, 64)` in FIPS 204).
    pub fn public_key_hash(&self) -> &[u8; TRBYTES] {
        &self.tr
    }

    /// Verify a message under an empty FIPS 204 context (Algorithm 3).
    pub fn verify(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.verify_with_context(message, &[], signature)
    }

    /// Verify a message under a FIPS 204 context of at most 255 bytes
    /// (Algorithm 3).
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature<S>,
    ) -> Result<(), Error> {
        self.verify_mu(&message_mu::<S>(&self.tr, context, message)?, signature)
    }

    /// Verify a caller-framed `M′` (FIPS 204 Algorithm 8): the caller owns
    /// domain separation and context framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.verify_mu(&mu::<S>(&self.tr, &[message]), signature)
    }

    /// ExternalMu-ML-DSA: verify from `μ = H(tr ‖ M′, 64)`. The caller must
    /// bind `μ` to this key and message.
    pub fn verify_mu(&self, mu: &[u8; CRHBYTES], signature: &Signature<S>) -> Result<(), Error> {
        signature.verify_mu(self, mu)
    }

    /// The `k(ℓ + 1)` polynomials.
    #[allow(unsafe_code)]
    const fn polys(&self) -> &[PreparedPoly] {
        // SAFETY: `Rows` is an array of `PreparedPoly`.
        unsafe {
            core::slice::from_raw_parts(
                &self.rows as *const <S as SealedScheme>::Rows as *const PreparedPoly,
                size_of::<<S as SealedScheme>::Rows>() / size_of::<PreparedPoly>(),
            )
        }
    }

    #[allow(unsafe_code)]
    const fn polys_mut(&mut self) -> &mut [PreparedPoly] {
        // SAFETY: as in `polys`; the borrow is exclusive.
        unsafe {
            core::slice::from_raw_parts_mut(
                &mut self.rows as *mut <S as SealedScheme>::Rows as *mut PreparedPoly,
                size_of::<<S as SealedScheme>::Rows>() / size_of::<PreparedPoly>(),
            )
        }
    }
}

/// `μ` for FIPS 204 Algorithm 3: `M′ = 0x00 ‖ |ctx| ‖ ctx ‖ msg`.
fn message_mu<S: Scheme>(
    tr: &[u8; TRBYTES],
    context: &[u8],
    message: &[u8],
) -> Result<[u8; CRHBYTES], Error> {
    if context.len() > CONTEXT_MAX_LEN {
        return Err(Error::ContextTooLong);
    }
    Ok(mu::<S>(tr, &[&[0, context.len() as u8], context, message]))
}

/// `μ = H(tr ‖ M′, 64)`, with `M′` in parts.
fn mu<S: Scheme>(tr: &[u8; TRBYTES], m_prime: &[&[u8]]) -> [u8; CRHBYTES] {
    fn hash<const TURBO: bool>(tr: &[u8; TRBYTES], m_prime: &[&[u8]]) -> [u8; CRHBYTES] {
        let mut s = Keccak::<256, TURBO>::new();
        s.absorb(tr);
        for part in m_prime {
            s.absorb(part);
        }
        let mut s = s.finalize_with_domain::<0x1f>();
        let mut mu = [0; CRHBYTES];
        s.squeeze(&mut mu);
        mu
    }
    if const { turbo::<S>() } {
        hash::<true>(tr, m_prime)
    } else {
        hash::<false>(tr, m_prime)
    }
}

/// A key in either form: how it yields row `i` of `Â∘ẑ − ĉ∘t̂1`, scaled by
/// `−f` and reduced once, the inverse transform's input.
trait Key<S: Scheme> {
    fn row<const TURBO: bool>(&self, w: &mut Poly, i: usize, z: &[&Poly; MAX_L], c_hat: &Poly);
}

impl<S: Scheme> Key<S> for PreparedVerifyingKey<S> {
    fn row<const TURBO: bool>(&self, w: &mut Poly, i: usize, z: &[&Poly; MAX_L], c_hat: &Poly) {
        let width = S::L + 1;
        w.row_lazy::<S>(&self.polys()[i * width..(i + 1) * width], *z, c_hat);
    }
}

/// The public key itself, with no prepared key: `ExpandA` runs during
/// verification, one matrix polynomial at a time, so no frame holds more
/// than one polynomial. About 1.3M CU for ML-DSA-44 on SBPF, of which the
/// standard's 90 Keccak permutations (`ExpandA` and `tr`) are 890K; the
/// larger sets exceed a transaction's 1.4M (measured in `tests/sbpf.rs`) and
/// need a prepared key there.
impl<S: Scheme> Key<S> for VerifyingKey<S> {
    fn row<const TURBO: bool>(&self, w: &mut Poly, i: usize, z: &[&Poly; MAX_L], c_hat: &Poly) {
        let (rho, t1) = self.split();
        for (j, zj) in z[..S::L].iter().enumerate() {
            matrix_term::<TURBO>(w, rho, ((i << 8) + j) as u16, zj);
        }
        t1_term(w, &t1[i], c_hat);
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

impl<S: Scheme> VerifyingKey<S> {
    /// Encoded byte length.
    pub const BYTE_LEN: usize = size_of::<S::PublicKey>();

    /// Verify a message under an empty FIPS 204 context (Algorithm 3).
    pub fn verify(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.verify_with_context(message, &[], signature)
    }

    /// Verify a message under a FIPS 204 context of at most 255 bytes
    /// (Algorithm 3).
    ///
    /// Expands the matrix during verification; prepare the key for repeated
    /// checks.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature<S>,
    ) -> Result<(), Error> {
        let tr = self.compute_public_key_hash();
        self.verify_mu(&message_mu::<S>(&tr, context, message)?, signature)
    }

    /// Verify a caller-framed `M′` (FIPS 204 Algorithm 8): the caller owns
    /// domain separation and context framing.
    pub fn verify_internal(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.verify_mu(
            &mu::<S>(&self.compute_public_key_hash(), &[message]),
            signature,
        )
    }

    /// ExternalMu-ML-DSA: verify from `μ = H(tr ‖ M′, 64)`. The caller must
    /// bind `μ` to this key and message.
    pub fn verify_mu(&self, mu: &[u8; CRHBYTES], signature: &Signature<S>) -> Result<(), Error> {
        signature.verify_mu(self, mu)
    }

    /// Prepare by value on a host: a prepared key does not fit an SBPF
    /// frame. On Solana, use a `static` or an account with
    /// [`Self::prepare_into`].
    #[cfg(not(target_os = "solana"))]
    pub const fn prepare(&self) -> PreparedVerifyingKey<S> {
        let mut out = PreparedVerifyingKey::ZERO;
        self.prepare_into(&mut out);
        out
    }

    /// Prepares the key in place (FIPS 204 `ExpandA`, `NTT(t1 · 2^d)`, `tr`)
    /// without a large return value or heap allocation, e.g. into an account
    /// borrowed with [`PreparedVerifyingKey::mut_from_bytes`].
    pub const fn prepare_into(&self, out: &mut PreparedVerifyingKey<S>) {
        let polys = out.polys_mut();
        let mut index = 0;
        while index < polys.len() {
            // Every stored polynomial has a valid index.
            let _ = self.prepare_poly_into(index, &mut polys[index]);
            index += 1;
        }
        out.tr = self.compute_public_key_hash();
    }

    /// Emit one chunk after `offset` prepared bytes. At completion the callback
    /// is skipped. Append only at chunk boundaries, always for the same key
    /// and scheme. See [`PreparedVerifyingKey`] for storage requirements.
    pub fn prepare_next(&self, offset: usize, emit: impl FnOnce(&[u8])) -> Result<(), Error> {
        let hash = PreparedVerifyingKey::<S>::PUBLIC_KEY_HASH_OFFSET;
        let size = size_of::<PreparedPoly>();
        if offset < hash && offset.is_multiple_of(size) {
            let mut poly = PreparedPoly::ZERO;
            self.prepare_poly_into(offset / size, &mut poly)?;
            emit(poly.as_bytes());
        } else if offset == hash {
            emit(&self.compute_public_key_hash());
        } else if offset != PreparedVerifyingKey::<S>::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }

    /// Prepares polynomial `index` of the `k(ℓ + 1)`, in the order they are
    /// stored: `(ℓ + 1)i + j` is `Â_ij` from `ExpandA(ρ)` for `j < ℓ` and
    /// `NTT(t1_i · 2^d)` for `j = ℓ`, scaled by `−f`. One polynomial lives in
    /// this frame, so a key can be built 1,024 bytes at a time:
    /// `#[inline(never)]` keeps it out of a caller's frame that holds the
    /// output. An invalid index leaves the output unchanged. A key built
    /// this way verifies nothing until it is whole: see
    /// [`PreparedVerifyingKey`].
    #[inline(never)]
    pub const fn prepare_poly_into(
        &self,
        index: usize,
        out: &mut PreparedPoly,
    ) -> Result<(), Error> {
        if index >= S::K * (S::L + 1) {
            return Err(Error::InvalidIndex);
        }
        let (i, j) = (index / (S::L + 1), index % (S::L + 1));
        let (rho, t1) = self.split();
        let mut p = Poly::ZERO;
        if j < S::L {
            let nonce = ((i << 8) + j) as u16;
            if const { turbo::<S>() } {
                p.uniform::<true>(rho, nonce);
            } else {
                p.uniform::<false>(rho, nonce);
            }
        } else {
            p.t1_unpack_shifted(&t1[i]);
            p.ntt();
        }
        p.freeze_scaled_into(NEG_F_PLANTARD, out);
        Ok(())
    }

    /// Compute the 64-byte public-key hash (`tr = H(pk, 64)`, FIPS 204
    /// Algorithm 6 line 9): one hash of the key. A prepared key caches it as
    /// [`PreparedVerifyingKey::public_key_hash`].
    pub const fn compute_public_key_hash(&self) -> [u8; TRBYTES] {
        const fn hash<const TURBO: bool>(pk: &[u8]) -> [u8; TRBYTES] {
            let mut s = Keccak::<256, TURBO>::new();
            s.absorb(pk);
            let mut s = s.finalize_with_domain::<0x1f>();
            let mut tr = [0u8; TRBYTES];
            s.squeeze(&mut tr);
            tr
        }
        if const { turbo::<S>() } {
            hash::<true>(self.encoded())
        } else {
            hash::<false>(self.encoded())
        }
    }

    /// Copy a fixed-size encoding. This does not authenticate the key.
    pub const fn from_bytes(bytes: &S::PublicKey) -> Self {
        Self(*bytes)
    }

    /// Borrow encoded bytes without copying. Verification checks cryptographic validity.
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        // SAFETY: `repr(transparent)` over a byte array of the checked
        // length, at alignment 1; every byte pattern is a key encoding.
        Ok(unsafe { &*(bytes.as_ptr() as *const Self) })
    }

    /// Borrow the encoding without copying.
    pub const fn as_bytes(&self) -> &S::PublicKey {
        &self.0
    }

    #[allow(unsafe_code)]
    const fn encoded(&self) -> &[u8] {
        // SAFETY: `PublicKey` is a byte array.
        unsafe { bytes_of(&self.0) }
    }

    /// `ρ` and the `k` packed `t1` polynomials.
    const fn split(&self) -> (&[u8], &[[u8; POLYT1_PACKEDBYTES]]) {
        let (rho, t1) = self.encoded().split_at(SEEDBYTES);
        (rho, t1.as_chunks().0)
    }
}

impl<S: Scheme> Signature<S> {
    /// Encoded byte length.
    pub const BYTE_LEN: usize = size_of::<S::Signature>();

    /// Copy a fixed-size encoding. This does not authenticate the signature.
    pub const fn from_bytes(bytes: &S::Signature) -> Self {
        Self(*bytes)
    }

    /// Borrow encoded bytes without copying. Verification checks cryptographic validity.
    #[allow(unsafe_code)]
    pub fn ref_from_bytes(bytes: &[u8]) -> Result<&Self, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        // SAFETY: `repr(transparent)` over a byte array of the checked
        // length, at alignment 1; every byte pattern is a signature encoding.
        Ok(unsafe { &*(bytes.as_ptr() as *const Self) })
    }

    /// Borrow the encoding without copying.
    pub const fn as_bytes(&self) -> &S::Signature {
        &self.0
    }

    #[allow(unsafe_code)]
    const fn encoded(&self) -> &[u8] {
        // SAFETY: `Signature` is a byte array.
        unsafe { bytes_of(&self.0) }
    }

    fn c_tilde(&self) -> &[u8] {
        &self.encoded()[..S::C_TILDE_BYTES]
    }

    fn z(&self, j: usize) -> &[u8] {
        let start = S::C_TILDE_BYTES + j * z_bytes::<S>();
        &self.encoded()[start..start + z_bytes::<S>()]
    }

    fn hints(&self) -> &[u8] {
        &self.encoded()[Self::BYTE_LEN - hint_bytes::<S>()..]
    }

    /// `NTT(z_j)` into `out`, after the norm check `‖z_j‖∞ < γ1 − β`. Out of
    /// line so `out` is a pointer argument, as in `Poly::finish_row`.
    #[inline(never)]
    fn z_hat(&self, j: usize, out: &mut Poly) -> Result<(), Error> {
        if out.z_unpack::<S>(self.z(j)) {
            return Err(Error::InvalidSignature);
        }
        out.ntt();
        Ok(())
    }

    // One polynomial per SBPF frame: each `with_z` level owns `NTT(z_j)`,
    // `rows` owns `NTT(c)`, each `row` owns its `w`. `#[inline(never)]`
    // keeps the frames apart under LTO.

    /// ExternalMu-ML-DSA: FIPS 204 Algorithm 8 from `μ = H(tr ‖ M′, 64)` on,
    /// with the key in either form.
    fn verify_mu(&self, key: &impl Key<S>, mu: &[u8; CRHBYTES]) -> Result<(), Error> {
        let counts = codec::hint_counts::<S>(self.hints()).ok_or(Error::InvalidSignature)?;
        let z = [&Poly::ZERO; MAX_L];
        if const { turbo::<S>() } {
            self.with_z::<true>(key, mu, &counts, z, 0)
        } else {
            self.with_z::<false>(key, mu, &counts, z, 0)
        }
    }

    /// `NTT(z_j)` in this frame, then the next level; after `z_(ℓ−1)`, the
    /// rows.
    #[inline(never)]
    fn with_z<const TURBO: bool>(
        &self,
        key: &impl Key<S>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; MAX_K],
        z: [&Poly; MAX_L],
        j: usize,
    ) -> Result<(), Error> {
        if j == S::L {
            return self.rows::<TURBO>(key, mu, counts, &z);
        }
        let mut zj = Poly::ZERO;
        self.z_hat(j, &mut zj)?;
        let mut z: [&Poly; MAX_L] = z;
        z[j] = &zj;
        self.with_z::<TURBO>(key, mu, counts, z, j + 1)
    }

    /// Row `i` of `w1 = UseHint(h, INTT(Â∘ẑ − ĉ∘t̂1))`, absorbed into the
    /// running `H(μ ‖ w1Encode(w1))`.
    #[inline(never)]
    fn row<const TURBO: bool>(
        &self,
        key: &impl Key<S>,
        counts: &[u8; MAX_K],
        z: &[&Poly; MAX_L],
        c_hat: &Poly,
        i: usize,
        s: &mut Keccak<256, TURBO>,
    ) {
        let mut w = Poly::ZERO;
        key.row::<TURBO>(&mut w, i, z, c_hat);
        w.invntt();
        let mut packed = [0u8; MAX_W1_BYTES];
        w.finish_row::<S>(&codec::hint_bitmap(self.hints(), counts, i), &mut packed);
        s.absorb(&packed[..w1_bytes::<S>()]);
    }

    /// `c̃ = H(μ ‖ w1Encode(w1))`, row by row.
    #[inline(never)]
    fn rows<const TURBO: bool>(
        &self,
        key: &impl Key<S>,
        mu: &[u8; CRHBYTES],
        counts: &[u8; MAX_K],
        z: &[&Poly; MAX_L],
    ) -> Result<(), Error> {
        let mut c_hat = Poly::ZERO;
        c_hat.challenge::<S, TURBO>(self.c_tilde());
        c_hat.ntt();

        let mut s = Keccak::<256, TURBO>::new();
        s.absorb(mu);
        for i in 0..S::K {
            self.row::<TURBO>(key, counts, z, &c_hat, i, &mut s);
        }
        // The output's first block is the sponge's rate lanes, and c̃ is a
        // whole number of them: compare lanes, no squeeze.
        let s = s.finalize_with_domain::<0x1f>();
        let (c_tilde, _) = self.c_tilde().as_chunks::<8>();
        let mut equal = true;
        for (lane, bytes) in s.rate_lanes().iter().zip(c_tilde) {
            equal &= *lane == u64::from_le_bytes(*bytes);
        }
        if equal {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl<S: Scheme> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}
impl<S: Scheme> PartialEq for VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<S: Scheme> Eq for VerifyingKey<S> {}
impl<S: Scheme> fmt::Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.0).finish()
    }
}
impl<S: Scheme> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}
impl<S: Scheme> PartialEq for Signature<S> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<S: Scheme> Eq for Signature<S> {}
impl<S: Scheme> fmt::Debug for Signature<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Signature").field(&self.0).finish()
    }
}

impl<S: Scheme> TryFrom<&[u8]> for VerifyingKey<S> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::ref_from_bytes(bytes).cloned()
    }
}
impl<S: Scheme> TryFrom<&[u8]> for Signature<S> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::ref_from_bytes(bytes).cloned()
    }
}
/// Decodes an owned copy on a host, from bytes at any alignment; any bytes
/// of the length are a key, as for [`PreparedVerifyingKey::ref_from_bytes`].
/// On chain, borrow with that instead.
#[cfg(not(target_os = "solana"))]
impl<S: Scheme> TryFrom<&[u8]> for PreparedVerifyingKey<S> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(Error::InvalidLength);
        }
        let mut out = Self::ZERO;
        for (value, bytes) in out
            .polys_mut()
            .iter_mut()
            .flat_map(|poly| &mut poly.0)
            .zip(bytes[..Self::PUBLIC_KEY_HASH_OFFSET].as_chunks::<4>().0)
        {
            *value = u32::from_le_bytes(*bytes);
        }
        out.tr
            .copy_from_slice(&bytes[Self::PUBLIC_KEY_HASH_OFFSET..]);
        Ok(out)
    }
}
impl<S: Scheme> AsRef<[u8]> for VerifyingKey<S> {
    fn as_ref(&self) -> &[u8] {
        self.encoded()
    }
}
impl<S: Scheme> AsRef<[u8]> for Signature<S> {
    fn as_ref(&self) -> &[u8] {
        self.encoded()
    }
}
impl<S: Scheme> AsRef<[u8]> for PreparedVerifyingKey<S> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
