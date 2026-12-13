//! The constants every parameter set shares, FIPS 204 Table 1 and §7.2 as
//! PQClean `params.h` writes them; the per-set values are in `scheme.rs`.
//! Each value is pinned by a defining property in `tests.rs`, so a
//! transcription slip fails a test rather than a signature.

/// Seed length `ρ`, and `SHAKE128` seed of `ExpandA`.
pub const SEEDBYTES: usize = 32;
/// `μ`, the message representative, 512 bits.
pub const CRHBYTES: usize = 64;
/// `tr = H(pk)`, 512 bits.
pub const TRBYTES: usize = 64;
/// Ring degree.
pub const N: usize = 256;
/// `q = 2^23 − 2^13 + 1`.
pub const Q: i64 = 8_380_417;
/// Dropped bits of `t`.
pub const D: u32 = 13;
/// `ζ`, a 512th root of unity modulo `q`.
#[cfg(test)]
pub const ROOT_OF_UNITY: i64 = 1753;

/// `t1` polynomial, 10 bits per coefficient.
pub const POLYT1_PACKEDBYTES: usize = 320;
/// FIPS 204 Algorithm 2/3: the context string is at most 255 bytes.
pub const CONTEXT_MAX_LEN: usize = 255;

/// `2^32 mod q`, centred (PQClean `reduce.h`).
#[cfg(test)]
pub const MONT: i64 = -4_186_625;
/// `q^-1 mod 2^32` (PQClean `reduce.h`).
pub const QINV: i64 = 58_728_449;
