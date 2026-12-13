//! Differential tests against the `fips204` crate (an independent, ACVP-
//! tested FIPS 204 implementation), for every parameter set: fresh keys,
//! random messages and context strings, and bit flips in every part of the
//! signature, message and context. Also the hint-encoding rejections (FIPS
//! 204 Algorithm 21) that ACVP does not isolate: repeated indices,
//! decreasing indices, a hint count above ω, nonzero padding, and an index
//! count that goes backwards.

mod common;

use common::{Reference, Rng, hint_block, hint_lists, hint_offset};
use solana_ml_dsa::{
    Error, MlDsa44, MlDsa65, MlDsa87, PreparedVerifyingKey, Signature, VerifyingKey,
};

fn keypair<S: Reference>(rng: &mut Rng) -> (VerifyingKey<S>, Vec<u8>) {
    let (pk, sk) = S::keygen(rng.bytes(32).try_into().unwrap());
    (VerifyingKey::try_from(&pk[..]).unwrap(), sk)
}

fn sign<S: Reference>(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Signature<S> {
    Signature::try_from(&S::sign(sk, ctx, msg)[..]).unwrap()
}

fn m_prime(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = vec![0, ctx.len() as u8];
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

fn accepts_fips204_signatures<S: Reference>() {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    for round in 0..4 {
        let (pk, sk) = keypair::<S>(&mut rng);
        let key = pk.prepare();
        for _ in 0..4 {
            let ctx_len = rng.below(256);
            let ctx = rng.bytes(ctx_len);
            let msg_len = rng.below(600);
            let msg = rng.bytes(msg_len);
            let sig = sign::<S>(&sk, &ctx, &msg);
            assert_eq!(
                key.verify_with_context(&msg, &ctx, &sig),
                Ok(()),
                "round {round}"
            );
            assert_eq!(pk.verify_with_context(&msg, &ctx, &sig), Ok(()));
            assert_eq!(key.verify_internal(&m_prime(&ctx, &msg), &sig), Ok(()));
            // The empty message and the empty context are valid inputs.
            let sig = sign::<S>(&sk, &[], &[]);
            assert_eq!(key.verify(&[], &sig), Ok(()));
        }
    }
}

#[test]
fn accepts_fips204_signatures_on_all_interfaces() {
    accepts_fips204_signatures::<MlDsa44>();
    accepts_fips204_signatures::<MlDsa65>();
    accepts_fips204_signatures::<MlDsa87>();
}

fn rejects_long_context<S: Reference>() {
    let (pk, sk) = keypair::<S>(&mut Rng(1));
    let sig = sign::<S>(&sk, b"ctx", b"msg");
    assert_eq!(
        pk.prepare().verify_with_context(b"msg", &[0u8; 256], &sig),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        pk.verify_with_context(b"msg", &[0u8; 256], &sig),
        Err(Error::ContextTooLong)
    );
}

#[test]
fn rejects_a_context_longer_than_255_bytes() {
    rejects_long_context::<MlDsa44>();
    rejects_long_context::<MlDsa65>();
    rejects_long_context::<MlDsa87>();
}

fn rejects_bit_flips<S: Reference>() {
    let mut rng = Rng(0x1319_8a2e_0370_7344);
    let (pk, sk) = keypair::<S>(&mut rng);
    let ctx = b"solana-ml-dsa oracle".to_vec();
    let msg = rng.bytes(200);
    let sig = sign::<S>(&sk, &ctx, &msg);
    let key = pk.prepare();
    let len = Signature::<S>::BYTE_LEN;

    // Signature: one flip in each region (c̃, each z polynomial, hint
    // indices, hint counts) plus random positions.
    let c = S::C_TILDE_BYTES;
    let z_len = (hint_offset::<S>() - c) / S::L;
    let mut positions = vec![0, c - 1, hint_offset::<S>(), len - S::K, len - 1];
    positions.extend((0..S::L).map(|j| c + j * z_len));
    positions.extend((0..40).map(|_| rng.below(len)));
    for pos in positions {
        let mut bytes = sig.as_ref().to_vec();
        bytes[pos] ^= 1 << rng.below(8);
        let ours = key
            .verify_with_context(&msg, &ctx, Signature::ref_from_bytes(&bytes).unwrap())
            .is_ok();
        let theirs = S::verify(pk.as_ref(), &ctx, &msg, &bytes);
        assert_eq!(ours, theirs, "signature byte {pos}");
        assert!(!ours, "signature byte {pos}: flip accepted");
    }
    for pos in [0, 100, 199] {
        let mut m = msg.clone();
        m[pos] ^= 0x80;
        assert_eq!(
            key.verify_with_context(&m, &ctx, &sig),
            Err(Error::InvalidSignature),
            "message byte {pos}"
        );
        assert!(!S::verify(pk.as_ref(), &ctx, &m, sig.as_ref()));
    }
    let mut c = ctx.clone();
    c[3] ^= 1;
    assert_eq!(
        key.verify_with_context(&msg, &c, &sig),
        Err(Error::InvalidSignature)
    );
    assert!(
        key.verify_with_context(&msg, &ctx[..ctx.len() - 1], &sig)
            .is_err()
    );
    // A key with one flipped bit is a different key.
    let mut k = pk.as_ref().to_vec();
    k[40] ^= 1;
    let flipped = VerifyingKey::<S>::try_from(&k[..]).unwrap();
    assert_eq!(
        flipped.prepare().verify_with_context(&msg, &ctx, &sig),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn rejects_every_single_bit_flip_the_reference_rejects() {
    rejects_bit_flips::<MlDsa44>();
    rejects_bit_flips::<MlDsa65>();
    rejects_bit_flips::<MlDsa87>();
}

fn rejects_malformed_hints<S: Reference>() {
    // Find a signature with at least two hints in polynomial 0 and room
    // under ω, so the malformations below are reachable.
    let (pk, sk) = keypair::<S>(&mut Rng(2));
    let key = pk.prepare();
    let ctx = b"hints";
    let msg = b"hint encoding rules";
    let at = hint_offset::<S>();
    let (sig, hints) = loop {
        let sig = sign::<S>(&sk, ctx, msg);
        let hints = sig.as_ref()[at..].to_vec();
        if hints[S::OMEGA] >= 2 && (hints[S::OMEGA + S::K - 1] as usize) < S::OMEGA {
            break (sig, hints);
        }
    };
    assert_eq!(key.verify_with_context(msg, ctx, &sig), Ok(()));
    let lists = hint_lists::<S>(&hints);
    assert_eq!(
        hint_block::<S>(&lists),
        hints,
        "repacking a valid hint block is the identity"
    );

    let with_hints = |h: Vec<u8>| {
        let mut bytes = sig.as_ref().to_vec();
        bytes[at..].copy_from_slice(&h);
        key.verify_with_context(msg, ctx, Signature::ref_from_bytes(&bytes).unwrap())
    };
    let last_count = S::OMEGA + S::K - 1;

    // Repeated index (CVE-2026-24850 in ml-dsa < 0.1.1).
    let mut l = lists.clone();
    let first = l[0][0];
    l[0].insert(1, first);
    assert_eq!(
        with_hints(hint_block::<S>(&l)),
        Err(Error::InvalidSignature),
        "repeated index"
    );
    // Decreasing index.
    let mut l = lists.clone();
    l[0].swap(0, 1);
    assert_eq!(
        with_hints(hint_block::<S>(&l)),
        Err(Error::InvalidSignature),
        "decreasing index"
    );
    // Count going backwards between polynomials.
    let mut h = hints.clone();
    h[S::OMEGA + 1] = h[S::OMEGA].saturating_sub(1);
    assert_eq!(
        with_hints(h),
        Err(Error::InvalidSignature),
        "count decreases"
    );
    // Count above ω.
    let mut h = hints.clone();
    h[last_count] = S::OMEGA as u8 + 1;
    assert_eq!(
        with_hints(h),
        Err(Error::InvalidSignature),
        "count above omega"
    );
    // Nonzero padding after the last index.
    let mut h = hints.clone();
    h[hints[last_count] as usize] = 1;
    assert_eq!(
        with_hints(h),
        Err(Error::InvalidSignature),
        "nonzero padding"
    );
    // A moved hint (same count, different index) changes w1 and fails.
    let mut l = lists.clone();
    let last = l[0].len() - 1;
    l[0][last] = l[0][last].wrapping_add(1);
    if l[0][last] > l[0][last - 1] {
        assert_eq!(
            with_hints(hint_block::<S>(&l)),
            Err(Error::InvalidSignature),
            "moved hint"
        );
    }
}

#[test]
fn rejects_malformed_hint_encodings() {
    rejects_malformed_hints::<MlDsa44>();
    rejects_malformed_hints::<MlDsa65>();
    rejects_malformed_hints::<MlDsa87>();
}

fn account_form<S: Reference>() {
    let (pk, sk) = keypair::<S>(&mut Rng(3));
    let sig = sign::<S>(&sk, b"account", b"prepared in place");
    let direct = pk.prepare();
    let len = PreparedVerifyingKey::<S>::BYTE_LEN;
    // A 4-byte aligned buffer, as account data is on chain.
    let mut words = vec![0u32; len / 4 + 1];
    let bytes: &mut [u8] =
        unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, len + 4) };
    let in_place = PreparedVerifyingKey::<S>::mut_from_bytes(&mut bytes[..len]).unwrap();
    pk.prepare_into(in_place);
    assert_eq!(in_place.as_bytes(), direct.as_bytes());
    let borrowed = PreparedVerifyingKey::<S>::ref_from_bytes(&bytes[..len]).unwrap();
    assert_eq!(
        borrowed.verify_with_context(b"prepared in place", b"account", &sig),
        Ok(())
    );
    assert_eq!(
        PreparedVerifyingKey::<S>::ref_from_bytes(&bytes[..len - 1]).err(),
        Some(Error::InvalidLength)
    );
    assert_eq!(
        PreparedVerifyingKey::<S>::ref_from_bytes(&bytes[2..len + 2]).err(),
        Some(Error::InvalidAlignment)
    );
    // Preparing a polynomial at a time builds the same key; the index after
    // the last is refused.
    let polys = len / 1024;
    let mut poly = solana_ml_dsa::PreparedPoly::ZERO;
    for index in 0..polys {
        pk.prepare_poly_into(index, &mut poly).unwrap();
        assert_eq!(
            poly.as_bytes()[..],
            direct.as_bytes()[index * 1024..(index + 1) * 1024]
        );
    }
    assert_eq!(
        pk.prepare_poly_into(polys, &mut poly),
        Err(Error::InvalidIndex)
    );
}

#[test]
fn account_form_round_trips_and_verifies() {
    account_form::<MlDsa44>();
    account_form::<MlDsa65>();
    account_form::<MlDsa87>();
}
