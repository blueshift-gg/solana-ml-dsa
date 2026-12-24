//! ML-DSA-44 parameters, FIPS 204 Table 1 and the packed sizes of §7.2. Each
//! value is pinned by a defining
//! property in `tests.rs`, so a transcription slip fails a test rather than
//! a signature.

/// Seed length `ρ`, and `SHAKE128` seed of `ExpandA`.
pub const SEEDBYTES: usize = 32;
/// `μ`, the message representative, 512 bits.
pub const MU_LEN: usize = 64;
/// `tr = H(pk)`, 512 bits.
pub const TRBYTES: usize = 64;
/// Ring degree.
pub const N: usize = 256;
/// `q = 2^23 − 2^13 + 1`.
pub const Q: i64 = 8_380_417;
/// Dropped bits of `t`.
pub const D: u32 = 13;
/// `ζ`, a 512th root of unity modulo `q`.
pub const ROOT_OF_UNITY: i64 = 1753;

/// Rows of `A`.
pub const K: usize = 4;
/// Columns of `A`.
pub const L: usize = 4;
/// Secret coefficient bound `η`.
pub const ETA: i64 = 2;
/// Nonzero coefficients of the challenge `c`.
pub const TAU: usize = 39;
/// `β = τ · η`.
pub const BETA: i64 = TAU as i64 * ETA;
/// `γ1`, the `y` coefficient range.
pub const GAMMA1: i64 = 1 << 17;
/// `γ2`, the low-order rounding range.
pub const GAMMA2: i64 = (Q - 1) / 88;
/// Maximum number of hint ones.
pub const OMEGA: usize = 80;
/// `c̃`, `2λ` bits.
pub const CTILDEBYTES: usize = 32;

/// `t1` polynomial, 10 bits per coefficient.
pub const POLYT1_PACKEDBYTES: usize = N * 10 / 8;
/// `z` polynomial, 18 bits per coefficient.
pub const POLYZ_PACKEDBYTES: usize = N * 18 / 8;
/// `w1` polynomial, 6 bits per coefficient.
pub const POLYW1_PACKEDBYTES: usize = N * 6 / 8;
/// Hint vector: `ω` indices and `k` counts.
pub const POLYVECH_PACKEDBYTES: usize = OMEGA + K;

/// `ρ ‖ t1`: 1312 bytes.
pub const PUBLIC_KEY_LEN: usize = SEEDBYTES + K * POLYT1_PACKEDBYTES;
/// `c̃ ‖ z ‖ h`: 2420 bytes.
pub const SIGNATURE_LEN: usize = CTILDEBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES;
/// FIPS 204 Algorithm 2/3: the context string is at most 255 bytes.
pub const CONTEXT_MAX_LEN: usize = 255;

/// The domain byte of SHAKE (FIPS 202: suffix `1111`, then the first padding
/// bit). TurboSHAKE is used with the same byte.
pub const SHAKE_DOMAIN: u8 = 0x1f;
/// First byte of `M′` for pure ML-DSA, as opposed to HashML-DSA (FIPS 204
/// Algorithm 3).
pub const PURE_DOMAIN_TAG: u8 = 0;
