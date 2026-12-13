//! Differential safety campaign. Every verdict the verifier gives is
//! compared with two independent implementations of FIPS 204, `fips204`
//! (Rust) and PQClean through `pqcrypto-mldsa` (C), on inputs chosen to be
//! hostile rather than random: every single-bit flip of a signature and of a
//! public key, hint encodings mutated while staying well formed, garbage
//! keys and signatures, and context and message lengths at every SHAKE
//! block boundary. The heavy runs are ignored by default:
//!
//! ```sh
//! cargo test --release --test campaign -- --ignored --nocapture
//! ```

mod common;

use common::{Reference, Rng, hint_block, hint_lists, hint_offset};
use solana_ml_dsa::{
    Error, MlDsa44, MlDsa65, MlDsa87, PreparedVerifyingKey, Signature, VerifyingKey,
};

/// Lengths at and around the SHAKE256 block boundary, for `μ = H(tr ‖ 0 ‖
/// |ctx| ‖ ctx ‖ msg)`: `tr` is 64 bytes, so the first block holds 70 more.
const LENGTHS: [usize; 12] = [0, 1, 31, 32, 33, 69, 70, 71, 135, 136, 137, 1000];

struct Key<S: Reference> {
    pk: Vec<u8>,
    raw: VerifyingKey<S>,
    prepared: PreparedVerifyingKey<S>,
}

impl<S: Reference> Key<S> {
    fn from_bytes(pk: Vec<u8>) -> Self {
        let raw = VerifyingKey::try_from(&pk[..]).unwrap();
        Key {
            prepared: raw.prepare(),
            raw,
            pk,
        }
    }

    /// The four verdicts on one input; asserts they agree and returns ours.
    fn agree(&self, ctx: &[u8], msg: &[u8], sig: &[u8], what: &str) -> bool {
        let signature = Signature::ref_from_bytes(sig).unwrap();
        let ours = self
            .prepared
            .verify_with_context(msg, ctx, signature)
            .is_ok();
        let raw = self.raw.verify_with_context(msg, ctx, signature).is_ok();
        assert_eq!(ours, raw, "{what}: prepared vs raw key");
        assert_eq!(
            ours,
            S::verify(&self.pk, ctx, msg, sig),
            "{what}: ours vs fips204"
        );
        assert_eq!(
            ours,
            S::c_verify(&self.pk, ctx, msg, sig),
            "{what}: ours vs PQClean"
        );
        ours
    }
}

fn rust_keypair<S: Reference>(rng: &mut Rng) -> (Key<S>, Vec<u8>) {
    let (pk, sk) = S::keygen(rng.bytes(32).try_into().unwrap());
    (Key::from_bytes(pk), sk)
}

fn c_keypair<S: Reference>() -> (Key<S>, Vec<u8>) {
    let (pk, sk) = S::c_keygen();
    (Key::from_bytes(pk), sk)
}

/// A key prepared at compile time is byte for byte the key prepared at
/// run time.
static COMPILE_TIME_KEY: PreparedVerifyingKey<MlDsa44> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(include_bytes!("fixtures/campaign.pk")).prepare_into(&mut key);
    key
};

#[test]
fn compile_time_preparation_equals_run_time_preparation() {
    let pk = VerifyingKey::<MlDsa44>::from_bytes(include_bytes!("fixtures/campaign.pk"));
    assert_eq!(COMPILE_TIME_KEY.as_bytes(), pk.prepare().as_bytes());
}

fn boundary_lengths<S: Reference>() {
    let (key, sk) = rust_keypair::<S>(&mut Rng(1));
    for &ctx_len in &[0usize, 1, 69, 70, 71, 135, 254, 255] {
        for &msg_len in &LENGTHS {
            let ctx = vec![0xA5u8; ctx_len];
            let msg = vec![0x5Au8; msg_len];
            let sig = S::sign(&sk, &ctx, &msg);
            assert!(key.agree(&ctx, &msg, &sig, &format!("ctx {ctx_len} msg {msg_len}")));
        }
    }
    // A context above 255 bytes is an error, not a signature failure.
    let sig = S::sign(&sk, b"", b"");
    assert_eq!(
        key.prepared.verify_with_context(
            b"",
            &[0u8; 256],
            Signature::ref_from_bytes(&sig).unwrap()
        ),
        Err(Error::ContextTooLong)
    );
}

#[test]
fn boundary_lengths_verify_and_agree() {
    boundary_lengths::<MlDsa44>();
    boundary_lengths::<MlDsa65>();
    boundary_lengths::<MlDsa87>();
}

fn both_references<S: Reference>(signatures: usize) {
    let mut rng = Rng(0x0102_0304_0506_0708);
    let (rust_key, rust_sk) = rust_keypair::<S>(&mut rng);
    let (c_key, c_sk) = c_keypair::<S>();
    for i in 0..signatures {
        let ctx_len = if i % 7 == 0 {
            LENGTHS[i % LENGTHS.len()].min(255)
        } else {
            rng.below(256)
        };
        let msg_len = if i % 5 == 0 {
            LENGTHS[i % LENGTHS.len()]
        } else {
            rng.below(700)
        };
        let ctx = rng.bytes(ctx_len);
        let msg = rng.bytes(msg_len);
        let sig = S::sign(&rust_sk, &ctx, &msg);
        assert!(rust_key.agree(&ctx, &msg, &sig, &format!("fips204 signature {i}")));
        let sig = S::c_sign(&c_sk, &ctx, &msg);
        assert!(c_key.agree(&ctx, &msg, &sig, &format!("PQClean signature {i}")));
        // Cross-signer: a signature under one key never verifies under the other.
        assert!(!rust_key.agree(&ctx, &msg, &sig, &format!("cross {i}")));
    }
}

#[test]
fn signatures_from_both_references_verify() {
    both_references::<MlDsa44>(20);
    both_references::<MlDsa65>(20);
    both_references::<MlDsa87>(20);
}

#[test]
#[ignore]
fn signatures_from_both_references_verify_heavy() {
    both_references::<MlDsa44>(5000);
    both_references::<MlDsa65>(5000);
    both_references::<MlDsa87>(5000);
}

fn signature_bit_flips<S: Reference>() {
    let mut rng = Rng(0x1112_1314_1516_1718);
    let (key, sk) = rust_keypair::<S>(&mut rng);
    for s in 0..3 {
        let ctx_len = rng.below(40);
        let ctx = rng.bytes(ctx_len);
        let msg_len = rng.below(200);
        let msg = rng.bytes(msg_len);
        let sig = S::sign(&sk, &ctx, &msg);
        assert!(key.agree(&ctx, &msg, &sig, "unmodified"));
        for byte in 0..sig.len() {
            for bit in 0..8 {
                let mut flipped = sig.clone();
                flipped[byte] ^= 1 << bit;
                let what = format!("sig {s} byte {byte} bit {bit}");
                assert!(!key.agree(&ctx, &msg, &flipped, &what));
            }
        }
    }
}

#[test]
#[ignore]
fn every_single_bit_flip_of_a_signature_is_rejected_by_all() {
    signature_bit_flips::<MlDsa44>();
    signature_bit_flips::<MlDsa65>();
    signature_bit_flips::<MlDsa87>();
}

fn public_key_bit_flips<S: Reference>() {
    let mut rng = Rng(0x2122_2324_2526_2728);
    let (key, sk) = rust_keypair::<S>(&mut rng);
    let ctx = rng.bytes(20);
    let msg = rng.bytes(100);
    let sig = S::sign(&sk, &ctx, &msg);
    assert!(key.agree(&ctx, &msg, &sig, "unmodified"));
    for byte in 0..key.pk.len() {
        for bit in 0..8 {
            let mut pk = key.pk.clone();
            pk[byte] ^= 1 << bit;
            let flipped = Key::<S>::from_bytes(pk);
            assert!(!flipped.agree(&ctx, &msg, &sig, &format!("pk byte {byte} bit {bit}")));
        }
    }
}

#[test]
#[ignore]
fn every_single_bit_flip_of_a_public_key_is_rejected_by_all() {
    public_key_bit_flips::<MlDsa44>();
    public_key_bit_flips::<MlDsa65>();
    public_key_bit_flips::<MlDsa87>();
}

/// Well-formed hint blocks that differ from the signature's: an index
/// dropped, an index added, an index moved by one, an index shifted between
/// neighbouring polynomials. All must be rejected, and all three verifiers
/// must say so.
fn hint_mutations<S: Reference>() -> usize {
    let mut rng = Rng(0x3132_3334_3536_3738);
    let (key, sk) = rust_keypair::<S>(&mut rng);
    let at = hint_offset::<S>();
    let mut mutations = 0;
    for s in 0..300 {
        let ctx = rng.bytes(8);
        let msg = rng.bytes(64);
        let sig = S::sign(&sk, &ctx, &msg);
        let lists = hint_lists::<S>(&sig[at..]);
        let total: usize = lists.iter().map(Vec::len).sum();
        let with = |lists: &[Vec<u8>]| -> Vec<u8> {
            let mut out = sig.clone();
            out[at..].copy_from_slice(&hint_block::<S>(lists));
            out
        };
        assert_eq!(with(&lists), sig, "repacking is the identity");
        let mut reject = |l: &[Vec<u8>], what: String| {
            assert!(!key.agree(&ctx, &msg, &with(l), &what));
            mutations += 1;
        };
        for i in 0..S::K {
            // Drop each index.
            for j in 0..lists[i].len() {
                let mut l = lists.clone();
                l[i].remove(j);
                reject(&l, format!("sig {s} drop {i}/{j}"));
            }
            // Move each index by ±1 where the order stays strict.
            for j in 0..lists[i].len() {
                for delta in [-1i16, 1] {
                    let v = lists[i][j] as i16 + delta;
                    if !(0..256).contains(&v) {
                        continue;
                    }
                    let mut l = lists.clone();
                    l[i][j] = v as u8;
                    if l[i].windows(2).all(|w| w[0] < w[1]) {
                        reject(&l, format!("sig {s} move {i}/{j}"));
                    }
                }
            }
            // Add an index in the first gap, if ω allows.
            if total < S::OMEGA {
                let mut l = lists.clone();
                let free = (0..=255u8).find(|v| !l[i].contains(v)).unwrap();
                l[i].push(free);
                l[i].sort_unstable();
                reject(&l, format!("sig {s} add {i}"));
            }
            // Shift the last index of polynomial i to the front of i + 1.
            if i + 1 < S::K
                && let Some(&last) = lists[i].last()
                && lists[i + 1].first().is_none_or(|&f| f > last)
            {
                let mut l = lists.clone();
                l[i].pop();
                l[i + 1].insert(0, last);
                reject(&l, format!("sig {s} shift {i}"));
            }
        }
    }
    mutations
}

#[test]
#[ignore]
fn well_formed_hint_mutations_are_rejected_by_all() {
    for mutations in [
        hint_mutations::<MlDsa44>(),
        hint_mutations::<MlDsa65>(),
        hint_mutations::<MlDsa87>(),
    ] {
        println!("hint mutations checked: {mutations}");
        assert!(mutations > 10_000);
    }
}

fn garbage<S: Reference>() {
    let mut rng = Rng(0x4142_4344_4546_4748);
    let (real, sk) = rust_keypair::<S>(&mut rng);
    let sig_len = Signature::<S>::BYTE_LEN;
    let c = S::C_TILDE_BYTES;
    let at = hint_offset::<S>();
    for i in 0..3000 {
        let ctx_len = rng.below(16);
        let ctx = rng.bytes(ctx_len);
        let msg_len = rng.below(64);
        let msg = rng.bytes(msg_len);
        // Garbage signature under a real key.
        let garbage = rng.bytes(sig_len);
        assert!(!real.agree(&ctx, &msg, &garbage, &format!("garbage sig {i}")));
        // Real signature under a garbage key, and garbage under garbage.
        let junk = Key::<S>::from_bytes(rng.bytes(real.pk.len()));
        let sig = S::sign(&sk, &ctx, &msg);
        assert!(!junk.agree(&ctx, &msg, &sig, &format!("real sig, garbage key {i}")));
        assert!(!junk.agree(&ctx, &msg, &garbage, &format!("garbage on garbage {i}")));
        // Structured garbage: a valid signature with its z region randomised,
        // its hint region zeroed, or its commitment randomised.
        let mut z_random = sig.clone();
        z_random[c..at].copy_from_slice(&rng.bytes(at - c));
        assert!(!real.agree(&ctx, &msg, &z_random, &format!("random z {i}")));
        let mut no_hints = sig.clone();
        no_hints[at..].fill(0);
        assert!(!real.agree(&ctx, &msg, &no_hints, &format!("zero hints {i}")));
        let mut c_random = sig.clone();
        c_random[..c].copy_from_slice(&rng.bytes(c));
        assert!(!real.agree(&ctx, &msg, &c_random, &format!("random commitment {i}")));
    }
}

#[test]
#[ignore]
fn garbage_keys_and_signatures_never_panic_and_agree() {
    garbage::<MlDsa44>();
    garbage::<MlDsa65>();
    garbage::<MlDsa87>();
}
