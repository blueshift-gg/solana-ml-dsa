#![doc = include_str!("../README.md")]
#![no_std]
#![deny(missing_docs, unsafe_code)]

mod codec;
mod ntt;
mod params;
mod poly;
mod reduce;
mod rounding;
mod scheme;
#[cfg(test)]
mod tests;
mod verify;

pub use params::CONTEXT_MAX_LEN;
pub use scheme::{
    Hash, MlDsa44, MlDsa65, MlDsa87, Scheme, Shake, TurboMlDsa44, TurboMlDsa65, TurboMlDsa87,
    TurboShake,
};
pub use verify::{PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey};

/// Signature verification failure.
///
/// Every outcome that depends on a signature's or key's content is
/// [`InvalidSignature`](Self::InvalidSignature); the other variants describe
/// only the shape of the caller's inputs (lengths, alignment, indices,
/// context length), so an error says nothing about why a forgery failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The context string exceeds 255 bytes (FIPS 204 Algorithm 3).
    ContextTooLong,
    /// An encoded value or output buffer has the wrong length.
    InvalidLength,
    /// Prepared storage must be aligned to four bytes.
    InvalidAlignment,
    /// A prepared polynomial index must be below `k(ℓ + 1)`.
    InvalidIndex,
    /// The signature does not verify under the key, or is malformed.
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ContextTooLong => "context exceeds 255 bytes",
            Self::InvalidLength => "invalid byte length",
            Self::InvalidAlignment => "prepared storage must be four-byte aligned",
            Self::InvalidIndex => "prepared polynomial index out of range",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl core::error::Error for Error {}
