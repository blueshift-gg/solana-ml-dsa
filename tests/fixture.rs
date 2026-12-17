//! Regenerates the SBPF measurement fixtures: per parameter set, a fips204
//! key pair and a signature over a 32-byte message digest under a short
//! context, the shape an on-chain verification has. Deterministic (a fixed xorshift seed drives
//! fips204's key generation and signing) so the CU numbers in the README
//! are reproducible.
//!
//! ```sh
//! cargo test --release --test fixture -- --ignored
//! ```

use fips204::traits::{KeyGen, SerDes, Signer};
use rand_core::{CryptoRng, RngCore};

struct Xorshift(u64);

impl RngCore for Xorshift {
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
impl CryptoRng for Xorshift {}

const SEED: u64 = 0x5eed_4d4c_4453_4144;
const CONTEXT: &[u8] = b"solana-ml-dsa";

/// One set's key, digest and signature, all drawn from `SEED`'s stream.
fn fixture<K: KeyGen>(suffix: &str) -> [u8; 32]
where
    K::PublicKey: SerDes<ByteArray: AsRef<[u8]>>,
    K::PrivateKey: Signer<Signature: AsRef<[u8]>>,
{
    let mut rng = Xorshift(SEED);
    let (pk, sk) = K::try_keygen_with_rng(&mut rng).unwrap();
    // A 32-byte digest, as a program would hash its authorised payload.
    let mut message = [0u8; 32];
    rng.fill_bytes(&mut message);
    let signature = sk.try_sign_with_rng(&mut rng, &message, CONTEXT).unwrap();
    let base = format!("tests/fixtures/campaign{suffix}");
    std::fs::write(format!("{base}.pk"), pk.into_bytes().as_ref()).unwrap();
    std::fs::write(format!("{base}.sig"), signature.as_ref()).unwrap();
    message
}

#[test]
#[ignore]
fn regenerate_sbpf_fixture() {
    let message = fixture::<fips204::ml_dsa_44::KG>("");
    assert_eq!(fixture::<fips204::ml_dsa_65::KG>("65"), message);
    assert_eq!(fixture::<fips204::ml_dsa_87::KG>("87"), message);
    std::fs::write("tests/fixtures/campaign.msg", message).unwrap();
}
