//! What the differential suites share: a deterministic generator and the
//! two independent FIPS 204 implementations, `fips204` (Rust) and PQClean
//! through `pqcrypto-mldsa` (C), per parameter set, over plain bytes.
#![allow(dead_code)]

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use solana_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Scheme};

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// A parameter set's reference implementations. Keys and signatures are
/// the FIPS 204 encodings.
pub trait Reference: Scheme {
    /// `fips204` `ML-DSA.KeyGen_internal(ξ)`: `(pk, sk)`.
    fn keygen(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>);
    /// `fips204` hedged `ML-DSA.Sign`.
    fn sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8>;
    /// `fips204` `ML-DSA.Verify`.
    fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool;
    /// PQClean key generation: `(pk, sk)`.
    fn c_keygen() -> (Vec<u8>, Vec<u8>);
    /// PQClean `crypto_sign_signature_ctx`.
    fn c_sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8>;
    /// PQClean `crypto_sign_verify_ctx`.
    fn c_verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

macro_rules! reference {
    ($set:ident, $rust:ident, $c:ident) => {
        impl Reference for $set {
            fn keygen(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
                let (pk, sk) = fips204::$rust::KG::keygen_from_seed(&seed);
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            fn sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
                let sk = fips204::$rust::PrivateKey::try_from_bytes(sk.try_into().unwrap());
                sk.unwrap().try_sign(msg, ctx).unwrap().to_vec()
            }
            fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                match fips204::$rust::PublicKey::try_from_bytes(pk.try_into().unwrap()) {
                    Ok(pk) => pk.verify(msg, sig.try_into().unwrap(), ctx),
                    Err(_) => false,
                }
            }
            fn c_keygen() -> (Vec<u8>, Vec<u8>) {
                let (pk, sk) = pqcrypto_mldsa::$c::keypair();
                (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            fn c_sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
                let sk = pqcrypto_mldsa::$c::SecretKey::from_bytes(sk).unwrap();
                pqcrypto_mldsa::$c::detached_sign_ctx(msg, ctx, &sk)
                    .as_bytes()
                    .to_vec()
            }
            fn c_verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                use pqcrypto_mldsa::$c::{DetachedSignature, PublicKey};
                pqcrypto_mldsa::$c::verify_detached_signature_ctx(
                    &DetachedSignature::from_bytes(sig).unwrap(),
                    msg,
                    ctx,
                    &PublicKey::from_bytes(pk).unwrap(),
                )
                .is_ok()
            }
        }
    };
}

reference!(MlDsa44, ml_dsa_44, mldsa44);
reference!(MlDsa65, ml_dsa_65, mldsa65);
reference!(MlDsa87, ml_dsa_87, mldsa87);

/// Byte offset of the hint block `h`, which is the last `ω + k` bytes.
pub fn hint_offset<S: Scheme>() -> usize {
    solana_ml_dsa::Signature::<S>::BYTE_LEN - S::OMEGA - S::K
}

/// FIPS 204 Algorithm 20's hint packing, from per-polynomial index lists.
pub fn hint_block<S: Scheme>(lists: &[Vec<u8>]) -> Vec<u8> {
    let mut h = vec![0u8; S::OMEGA + S::K];
    let mut k = 0;
    for (i, list) in lists.iter().enumerate() {
        for &idx in list {
            h[k] = idx;
            k += 1;
        }
        h[S::OMEGA + i] = k as u8;
    }
    h
}

/// The per-polynomial index lists of a well-formed hint block.
pub fn hint_lists<S: Scheme>(h: &[u8]) -> Vec<Vec<u8>> {
    let mut start = 0;
    (0..S::K)
        .map(|i| {
            let end = h[S::OMEGA + i] as usize;
            let list = h[start..end].to_vec();
            start = end;
            list
        })
        .collect()
}
