//! Helpers the integration tests share. Each test binary uses a subset.
#![allow(dead_code)]

use rand_core::{CryptoRng, RngCore};
use solana_ml_dsa::ml_dsa_44::SIGNATURE_LEN;

/// `ω`, the most hints a signature carries (FIPS 204 Table 1).
pub const OMEGA: usize = 80;
/// Length of the hint block: `ω` indices, then one count per row.
pub const HINT_LEN: usize = OMEGA + 4;
/// Offset of the hint block, which ends the signature.
pub const HINT_OFFSET: usize = SIGNATURE_LEN - HINT_LEN;

/// Deterministic xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.fill_bytes(&mut out);
        out
    }
}

impl RngCore for Rng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u64() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Not a secure generator: it only has to be deterministic for the fixture.
impl CryptoRng for Rng {}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The hint block with the given per-polynomial index lists, exactly as
/// FIPS 204 Algorithm 20 packs a valid one; the lists need not be valid.
pub fn hint_block(lists: &[Vec<u8>; 4]) -> [u8; HINT_LEN] {
    let mut h = [0u8; HINT_LEN];
    let mut k = 0;
    for (i, list) in lists.iter().enumerate() {
        for &idx in list {
            h[k] = idx;
            k += 1;
        }
        h[OMEGA + i] = k as u8;
    }
    h
}

/// The per-polynomial index lists of a valid signature.
pub fn hint_lists(signature: &[u8; SIGNATURE_LEN]) -> [Vec<u8>; 4] {
    let (indices, counts) = signature[HINT_OFFSET..].split_at(OMEGA);
    core::array::from_fn(|i| {
        let start = if i == 0 { 0 } else { counts[i - 1] as usize };
        indices[start..counts[i] as usize].to_vec()
    })
}
