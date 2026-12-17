//! Hint decoding (FIPS 204 Algorithm 21, as PQClean `unpack_sig`): the
//! checks that make the encoding unique, then a bitmap per polynomial, so
//! hints never become polynomials.

use crate::scheme::{MAX_K, Scheme};

/// Validates the `ω + k`-byte hint block and returns the cumulative index
/// counts per polynomial, or `None` for a malformed encoding.
pub fn hint_counts<S: Scheme>(hints: &[u8]) -> Option<[u8; MAX_K]> {
    let (indices, ends) = hints.split_at(S::OMEGA);
    let mut counts = [0u8; MAX_K];
    let mut k = 0usize;
    for i in 0..S::K {
        let end = ends[i] as usize;
        if end < k || end > S::OMEGA {
            return None;
        }
        // Coefficients are ordered for strong unforgeability.
        if !indices[k..end].is_sorted_by(|a, b| a < b) {
            return None;
        }
        counts[i] = end as u8;
        k = end;
    }
    // Extra indices are zero for strong unforgeability.
    if indices[k..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(counts)
}

/// The hint bits of polynomial `i` as a 256-bit map.
pub fn hint_bitmap(hints: &[u8], counts: &[u8; MAX_K], i: usize) -> [u64; 4] {
    let start = if i == 0 { 0 } else { counts[i - 1] as usize };
    let mut bits = [0u64; 4];
    for &idx in &hints[start..counts[i] as usize] {
        bits[idx as usize / 64] |= 1 << (idx % 64);
    }
    bits
}
