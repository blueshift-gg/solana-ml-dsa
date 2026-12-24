//! Every `unsafe` in the crate: casts between the encoded types and their
//! bytes. The layout each cast relies on is asserted at compile time.
#![allow(unsafe_code)]

use crate::Error;
use crate::ml_dsa_44::{PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey};
use crate::params::{K, L, N, PUBLIC_KEY_LEN, SIGNATURE_LEN, TRBYTES};

/// A type that is its bytes.
///
/// # Safety
/// No padding, and every bit pattern is a value.
pub unsafe trait Encoded: Sized {}

// `TURBO` is in no field, so one check covers both variants.
const _: () = {
    assert!(size_of::<VerifyingKey>() == PUBLIC_KEY_LEN && align_of::<VerifyingKey>() == 1);
    assert!(size_of::<Signature>() == SIGNATURE_LEN && align_of::<Signature>() == 1);
    assert!(size_of::<PreparedPoly>() == N * 4 && align_of::<PreparedPoly>() == 4);
    assert!(
        size_of::<PreparedVerifyingKey>() == K * (L + 1) * size_of::<PreparedPoly>() + TRBYTES
            && align_of::<PreparedVerifyingKey>() == 4
    );
};

// SAFETY: `repr(C)` byte arrays that fill the size asserted above.
unsafe impl<const TURBO: bool> Encoded for VerifyingKey<TURBO> {}
// SAFETY: as for `VerifyingKey`.
unsafe impl Encoded for Signature {}
// SAFETY: `repr(transparent)` over `[u32; N]`.
unsafe impl Encoded for PreparedPoly {}
// SAFETY: `repr(C)`, only `u32` and `u8` arrays, which fill the size asserted
// above.
unsafe impl<const TURBO: bool> Encoded for PreparedVerifyingKey<TURBO> {}

/// The value as its bytes.
pub const fn as_bytes<T: Encoded, const LEN: usize>(value: &T) -> &[u8; LEN] {
    const { assert!(size_of::<T>() == LEN) };
    // SAFETY: `LEN` initialized bytes without padding; a byte array has
    // alignment 1.
    unsafe { &*core::ptr::from_ref(value).cast() }
}

/// A copy of the value `bytes` encode.
pub const fn from_bytes<T: Encoded, const LEN: usize>(bytes: &[u8; LEN]) -> T {
    const { assert!(size_of::<T>() == LEN) };
    // SAFETY: the same size, every bit pattern is a value, and the read
    // needs no alignment.
    unsafe { bytes.as_ptr().cast::<T>().read_unaligned() }
}

/// Borrows the value `bytes` encode, after checking length and alignment.
pub fn ref_from_bytes<T: Encoded>(bytes: &[u8]) -> Result<&T, Error> {
    check::<T>(bytes)?;
    // SAFETY: length and alignment checked; every bit pattern is a value.
    Ok(unsafe { &*bytes.as_ptr().cast() })
}

/// Mutable form of [`ref_from_bytes`].
pub fn mut_from_bytes<T: Encoded>(bytes: &mut [u8]) -> Result<&mut T, Error> {
    check::<T>(bytes)?;
    // SAFETY: as in `ref_from_bytes`; the borrow is exclusive, and any value
    // written through it leaves initialized bytes.
    Ok(unsafe { &mut *bytes.as_mut_ptr().cast() })
}

fn check<T>(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() != size_of::<T>() {
        return Err(Error::InvalidLength);
    }
    if !bytes.as_ptr().cast::<T>().is_aligned() {
        return Err(Error::InvalidAlignment);
    }
    Ok(())
}
