#![doc = include_str!("../README.md")]
#![no_std]
#![deny(missing_docs, unsafe_code, clippy::undocumented_unsafe_blocks)]

mod bytes;
mod hints;
mod ntt;
mod params;
mod poly;
mod reduce;
mod rounding;
#[cfg(test)]
mod tests;

/// ML-DSA-44 (FIPS 204) parameter set and its verification types.
pub mod ml_dsa_44;

/// Signature verification failure.
///
/// Every variant has a nonzero discriminant, so casting an error to `u64`
/// never returns Solana's success code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The context string exceeds 255 bytes (FIPS 204 Algorithm 3).
    ContextTooLong = 1,
    /// An encoded value or output buffer has the wrong length.
    InvalidLength,
    /// The prepared encoding is noncanonical or differs from the expected key.
    InvalidEncoding,
    /// Prepared storage must be aligned to four bytes.
    InvalidAlignment,
    /// A prepared polynomial index must be in `0..20`.
    InvalidIndex,
    /// The signature does not verify under the key, or is malformed.
    InvalidSignature,
    /// A polynomial of the prepared key is missing, in the wrong place, or was
    /// prepared for another variant or layout.
    InvalidTag,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ContextTooLong => "context exceeds 255 bytes",
            Self::InvalidLength => "invalid byte length",
            Self::InvalidEncoding => "invalid prepared key encoding",
            Self::InvalidAlignment => "prepared storage must be four-byte aligned",
            Self::InvalidIndex => "prepared polynomial index out of range",
            Self::InvalidTag => "prepared key incomplete, or of another variant or layout",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl core::error::Error for Error {}
