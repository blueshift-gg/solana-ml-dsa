//! Hint decoding, FIPS 204 Algorithm 21 (`HintBitUnpack`): the checks that
//! make the encoding unique, then a bitmap per polynomial, so hints never
//! become polynomials.

use crate::Error;
use crate::params::{OMEGA, POLYVECH_PACKEDBYTES};

/// A hint block `y` that passed every check of Algorithm 21: `ω` index bytes,
/// then for each polynomial the end of its indices.
pub struct ValidatedHints<'a>(&'a [u8; POLYVECH_PACKEDBYTES]);

impl<'a> ValidatedHints<'a> {
    pub fn new(block: &'a [u8; POLYVECH_PACKEDBYTES]) -> Result<Self, Error> {
        let (indices, ends) = block.split_at(OMEGA);
        let mut start = 0;
        for &end in ends {
            let end = end as usize;
            if end < start || end > OMEGA {
                return Err(Error::InvalidSignature);
            }
            // Each polynomial's indices are strictly increasing.
            if !indices[start..end].is_sorted_by(|a, b| a < b) {
                return Err(Error::InvalidSignature);
            }
            start = end;
        }
        // The index bytes left over are zero.
        if indices[start..].iter().any(|&b| b != 0) {
            return Err(Error::InvalidSignature);
        }
        Ok(Self(block))
    }

    /// The hint bits of polynomial `i` as a 256-bit map.
    pub fn bitmap(&self, i: usize) -> [u64; 4] {
        let (indices, ends) = self.0.split_at(OMEGA);
        let start = if i == 0 { 0 } else { ends[i - 1] as usize };
        let mut bits = [0u64; 4];
        for &idx in &indices[start..ends[i] as usize] {
            bits[idx as usize / 64] |= 1 << (idx % 64);
        }
        bits
    }
}
