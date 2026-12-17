//! The parameter sets of FIPS 204 Table 1, each with the hash it runs on. The values are PQClean's `params.h` for each
//! set, and `tests.rs` pins every one by its defining property and against
//! the `fips204` crate's sizes.

use crate::verify::PreparedPoly;
use core::fmt::Debug;
use core::marker::PhantomData;

// What the public traits do not show: how the hash runs and how a prepared
// key is laid out. `pub` in this private module: nameable here, not outside,
// so no other crate can implement `Hash` or `Scheme`.

/// TurboSHAKE's 12 Keccak rounds instead of SHAKE's 24.
pub trait SealedHash {
    const TURBO: bool;
}

/// The prepared matrix: `[PreparedPoly; k(ℓ + 1)]`.
pub trait SealedScheme {
    type Rows;
}

/// The hash behind FIPS 204's `H` (SHAKE256) and `G` (SHAKE128): [`Shake`]
/// or [`TurboShake`].
///
/// Sealed: verification runs on [`solana_shake`]'s Keccak, reading
/// `ExpandA`'s samples straight from the sponge's lanes and preparing keys in
/// `const fn`s.
pub trait Hash: SealedHash {}

/// SHAKE128/256: FIPS 204 as published.
pub struct Shake;

/// TurboSHAKE128/256 with domain `0x1f`: half the Keccak rounds, so cheaper
/// on SBPF. Not FIPS 204: keys and signatures must come from a signer that
/// makes the same substitution, such as the
/// [TypeScript package](https://github.com/blueshift-gg/solana-ml-dsa/tree/main/packages/ml-dsa).
pub struct TurboShake;

impl SealedHash for Shake {
    const TURBO: bool = false;
}
impl SealedHash for TurboShake {
    const TURBO: bool = true;
}
impl Hash for Shake {}
impl Hash for TurboShake {}

/// An ML-DSA parameter set and the [`Hash`] it runs on.
///
/// Sealed: the key and signature types view these byte arrays in place.
pub trait Scheme: SealedScheme {
    /// The hash.
    type Hash: Hash;
    /// Rows `k` of `A`.
    const K: usize;
    /// Columns `ℓ` of `A`.
    const L: usize;
    /// Nonzero coefficients `τ` of the challenge `c`.
    const TAU: usize;
    /// `β = τ · η`.
    const BETA: i64;
    /// `γ1`, the range of `y`'s coefficients.
    const GAMMA1: i64;
    /// `γ2`, the low-order rounding range.
    const GAMMA2: i64;
    /// Maximum number of hint ones `ω`.
    const OMEGA: usize;
    /// Length of the commitment hash `c̃`, `λ/4` bytes.
    const C_TILDE_BYTES: usize;
    /// `ρ ‖ t1`: `[u8; 32 + 320k]`.
    type PublicKey: Copy + Debug + Eq;
    /// `c̃ ‖ z ‖ h`: `[u8; λ/4 + 32ℓ(1 + bitlen(γ1 − 1)) + ω + k]`.
    type Signature: Copy + Debug + Eq;
}

/// ML-DSA-44: NIST security category 2.
pub struct MlDsa44<H = Shake>(PhantomData<H>);

/// ML-DSA-65: NIST security category 3.
pub struct MlDsa65<H = Shake>(PhantomData<H>);

/// ML-DSA-87: NIST security category 5.
pub struct MlDsa87<H = Shake>(PhantomData<H>);

/// ML-DSA-44 with TurboSHAKE.
pub type TurboMlDsa44 = MlDsa44<TurboShake>;
/// ML-DSA-65 with TurboSHAKE.
pub type TurboMlDsa65 = MlDsa65<TurboShake>;
/// ML-DSA-87 with TurboSHAKE.
pub type TurboMlDsa87 = MlDsa87<TurboShake>;

const Q: i64 = crate::params::Q;

impl<H: Hash> SealedScheme for MlDsa44<H> {
    type Rows = [PreparedPoly; 20];
}

impl<H: Hash> Scheme for MlDsa44<H> {
    type Hash = H;
    const K: usize = 4;
    const L: usize = 4;
    const TAU: usize = 39;
    const BETA: i64 = 78;
    const GAMMA1: i64 = 1 << 17;
    const GAMMA2: i64 = (Q - 1) / 88;
    const OMEGA: usize = 80;
    const C_TILDE_BYTES: usize = 32;
    type PublicKey = [u8; 1312];
    type Signature = [u8; 2420];
}

impl<H: Hash> SealedScheme for MlDsa65<H> {
    type Rows = [PreparedPoly; 36];
}

impl<H: Hash> Scheme for MlDsa65<H> {
    type Hash = H;
    const K: usize = 6;
    const L: usize = 5;
    const TAU: usize = 49;
    const BETA: i64 = 196;
    const GAMMA1: i64 = 1 << 19;
    const GAMMA2: i64 = (Q - 1) / 32;
    const OMEGA: usize = 55;
    const C_TILDE_BYTES: usize = 48;
    type PublicKey = [u8; 1952];
    type Signature = [u8; 3309];
}

impl<H: Hash> SealedScheme for MlDsa87<H> {
    type Rows = [PreparedPoly; 64];
}

impl<H: Hash> Scheme for MlDsa87<H> {
    type Hash = H;
    const K: usize = 8;
    const L: usize = 7;
    const TAU: usize = 60;
    const BETA: i64 = 120;
    const GAMMA1: i64 = 1 << 19;
    const GAMMA2: i64 = (Q - 1) / 32;
    const OMEGA: usize = 75;
    const C_TILDE_BYTES: usize = 64;
    type PublicKey = [u8; 2592];
    type Signature = [u8; 4627];
}

/// The largest `k` and `ℓ` of the sets: buffers sized for every set.
pub(crate) const MAX_K: usize = 8;
pub(crate) const MAX_L: usize = 7;
/// The longest packed `w1` row (6 bits per coefficient).
pub(crate) const MAX_W1_BYTES: usize = 192;

/// What the parameters determine: FIPS 204 §7.2's packed lengths.
pub(crate) const fn z_bits<S: Scheme>() -> usize {
    // 1 + bitlen(γ1 − 1): 18 or 20.
    1 + (S::GAMMA1 - 1).ilog2() as usize + 1
}
pub(crate) const fn z_bytes<S: Scheme>() -> usize {
    32 * z_bits::<S>()
}
pub(crate) const fn w1_bits<S: Scheme>() -> usize {
    // bitlen((q − 1)/(2γ2) − 1): 6 or 4.
    ((Q - 1) / (2 * S::GAMMA2) - 1).ilog2() as usize + 1
}
pub(crate) const fn w1_bytes<S: Scheme>() -> usize {
    32 * w1_bits::<S>()
}
pub(crate) const fn hint_bytes<S: Scheme>() -> usize {
    S::OMEGA + S::K
}

// Each set's array types are its §7.2 lengths, and byte arrays: the key and
// signature types view them in place at alignment 1, and the prepared key
// is its `k(ℓ + 1)` polynomials with no padding.
const _: () = {
    const fn lengths<S: Scheme>() {
        assert!(size_of::<S::PublicKey>() == 32 + 320 * S::K);
        assert!(
            size_of::<S::Signature>()
                == S::C_TILDE_BYTES + S::L * z_bytes::<S>() + hint_bytes::<S>()
        );
        assert!(align_of::<S::PublicKey>() == 1 && align_of::<S::Signature>() == 1);
        assert!(size_of::<S::Rows>() == S::K * (S::L + 1) * size_of::<PreparedPoly>());
    }

    lengths::<MlDsa44>();
    lengths::<MlDsa65>();
    lengths::<MlDsa87>();
};
