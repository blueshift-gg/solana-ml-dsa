//! TurboSHAKE mode against fixtures from an independent signer: Noble's
//! ML-DSA with every SHAKE call patched to TurboSHAKE (`fixtures/turbo.mjs`).

mod common;

use common::Reference;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use solana_ml_dsa::{
    Error, MlDsa44, MlDsa65, MlDsa87, PreparedPoly, PreparedVerifyingKey, Scheme, Signature,
    TurboMlDsa44, TurboMlDsa65, TurboMlDsa87, TurboShake, VerifyingKey,
};

const MESSAGE: &[u8; 32] = &[7; 32];
const CONTEXT: &[u8] = b"solana-ml-dsa";

/// Prepared at compile time, as a program's `static` would be.
static PREPARED_44: PreparedVerifyingKey<TurboMlDsa44> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(include_bytes!("fixtures/turbo44.pk")).prepare_into(&mut key);
    key
};
static PREPARED_65: PreparedVerifyingKey<TurboMlDsa65> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(include_bytes!("fixtures/turbo65.pk")).prepare_into(&mut key);
    key
};
static PREPARED_87: PreparedVerifyingKey<TurboMlDsa87> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(include_bytes!("fixtures/turbo87.pk")).prepare_into(&mut key);
    key
};

fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = sha3::TurboShake256::from_core(sha3::TurboShake256Core::new(0x1f));
    for part in parts {
        hash.update(part);
    }
    let mut output = [0; 64];
    hash.finalize_xof().read(&mut output);
    output
}

fn verifies_through_every_key_path<S: Scheme<Hash = TurboShake>>(
    pk: &[u8],
    sig: &[u8],
    compile_time: &PreparedVerifyingKey<S>,
) {
    let key = VerifyingKey::<S>::try_from(pk).unwrap();
    let signature = Signature::<S>::try_from(sig).unwrap();
    let prepared = key.prepare();
    assert_eq!(prepared.as_bytes(), compile_time.as_bytes());
    assert_eq!(key.compute_public_key_hash(), hash(&[pk]));
    let m_prime = [b"\x00\x0d", CONTEXT, MESSAGE].concat();
    let mu = hash(&[&key.compute_public_key_hash(), &m_prime]);
    assert_eq!(
        key.verify_with_context(MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    assert_eq!(key.verify_internal(&m_prime, &signature), Ok(()));
    assert_eq!(key.verify_mu(&mu, &signature), Ok(()));
    assert_eq!(
        prepared.verify_with_context(MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    assert_eq!(prepared.verify_internal(&m_prime, &signature), Ok(()));
    assert_eq!(prepared.verify_mu(&mu, &signature), Ok(()));

    let decoded = PreparedVerifyingKey::<S>::try_from(prepared.as_bytes()).unwrap();
    let borrowed = PreparedVerifyingKey::<S>::ref_from_bytes(prepared.as_bytes()).unwrap();
    assert_eq!(decoded.as_bytes(), borrowed.as_bytes());
    assert_eq!(
        borrowed.verify_with_context(MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    let mut poly = PreparedPoly::ZERO;
    let polys = PreparedVerifyingKey::<S>::PUBLIC_KEY_HASH_OFFSET / 1024;
    for (index, expected) in prepared.as_bytes().chunks(1024).take(polys).enumerate() {
        key.prepare_poly_into(index, &mut poly).unwrap();
        assert_eq!(poly.as_bytes().as_slice(), expected);
    }
}

#[test]
fn noble_signature_verifies_through_every_key_path() {
    verifies_through_every_key_path(
        include_bytes!("fixtures/turbo44.pk"),
        include_bytes!("fixtures/turbo44.sig"),
        &PREPARED_44,
    );
    verifies_through_every_key_path(
        include_bytes!("fixtures/turbo65.pk"),
        include_bytes!("fixtures/turbo65.sig"),
        &PREPARED_65,
    );
    verifies_through_every_key_path(
        include_bytes!("fixtures/turbo87.pk"),
        include_bytes!("fixtures/turbo87.sig"),
        &PREPARED_87,
    );
}

/// `T` is `S` with TurboSHAKE: each must refuse the other's signatures.
fn rejects_the_wrong_mode<S: Reference, T: Scheme<Hash = TurboShake>>(pk: &[u8], sig: &[u8]) {
    let invalid = Err(Error::InvalidSignature);
    // A FIPS 204 signature under the TurboSHAKE reading of its key.
    let (fips_pk, sk) = S::keygen([42; 32]);
    let fips_sig = S::sign(&sk, CONTEXT, MESSAGE);
    let key = VerifyingKey::<T>::try_from(&fips_pk[..]).unwrap();
    let signature = Signature::<T>::try_from(&fips_sig[..]).unwrap();
    assert_eq!(
        key.verify_with_context(MESSAGE, CONTEXT, &signature),
        invalid
    );
    assert_eq!(
        key.prepare()
            .verify_with_context(MESSAGE, CONTEXT, &signature),
        invalid
    );

    // The Noble TurboSHAKE signature under the FIPS 204 reading.
    let standard = VerifyingKey::<S>::try_from(pk).unwrap();
    let signature = Signature::<S>::try_from(sig).unwrap();
    assert_eq!(
        standard.verify_with_context(MESSAGE, CONTEXT, &signature),
        invalid
    );
    assert_eq!(
        standard
            .prepare()
            .verify_with_context(MESSAGE, CONTEXT, &signature),
        invalid
    );

    // The wrong transcript or a flipped byte under the right mode.
    let key = VerifyingKey::<T>::try_from(pk).unwrap();
    let prepared = key.prepare();
    let signature = Signature::<T>::try_from(sig).unwrap();
    for (message, context) in [
        (&[8; 32][..], CONTEXT),
        (&MESSAGE[..], b"wrong"),
        (&MESSAGE[..], b""),
    ] {
        assert_eq!(
            key.verify_with_context(message, context, &signature),
            invalid
        );
        assert_eq!(
            prepared.verify_with_context(message, context, &signature),
            invalid
        );
    }
    for index in [0, S::C_TILDE_BYTES, sig.len() - 1] {
        let mut bytes = sig.to_vec();
        bytes[index] ^= 1;
        let signature = Signature::<T>::try_from(&bytes[..]).unwrap();
        assert_eq!(
            key.verify_with_context(MESSAGE, CONTEXT, &signature),
            invalid
        );
        assert_eq!(
            prepared.verify_with_context(MESSAGE, CONTEXT, &signature),
            invalid
        );
    }
}

#[test]
fn rejects_the_wrong_mode_or_transcript() {
    rejects_the_wrong_mode::<MlDsa44, TurboMlDsa44>(
        include_bytes!("fixtures/turbo44.pk"),
        include_bytes!("fixtures/turbo44.sig"),
    );
    rejects_the_wrong_mode::<MlDsa65, TurboMlDsa65>(
        include_bytes!("fixtures/turbo65.pk"),
        include_bytes!("fixtures/turbo65.sig"),
    );
    rejects_the_wrong_mode::<MlDsa87, TurboMlDsa87>(
        include_bytes!("fixtures/turbo87.pk"),
        include_bytes!("fixtures/turbo87.sig"),
    );
}
