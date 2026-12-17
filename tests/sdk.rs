//! Public SDK contract and prepared-key encoding.

mod common;

use common::Reference;
use solana_ml_dsa::{
    Error, MlDsa44, MlDsa65, MlDsa87, PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey,
};

type Key44 = PreparedVerifyingKey<MlDsa44>;

fn key() -> VerifyingKey<MlDsa44> {
    VerifyingKey::from_bytes(include_bytes!("fixtures/campaign.pk"))
}

#[test]
fn prepared_encoding_matches_shared_fixture() {
    let expected = std::fs::read("tests/fixtures/sdk-prepared.bin").unwrap();
    let prepared = key().prepare();
    assert_eq!(prepared.as_bytes(), expected);
    let decoded = Key44::try_from(expected.as_slice()).unwrap();
    assert_eq!(decoded.as_bytes(), prepared.as_bytes());
    assert_eq!(
        Key44::try_from(&expected[1..]).err(),
        Some(Error::InvalidLength)
    );

    // The key is its 20 polynomials, one after another: built whole or a
    // polynomial at a time, it is the same bytes.
    let mut poly = PreparedPoly::ZERO;
    let polys = expected[..Key44::PUBLIC_KEY_HASH_OFFSET].chunks(1024);
    assert_eq!(polys.len(), 20);
    for (index, expected) in polys.enumerate() {
        key().prepare_poly_into(index, &mut poly).unwrap();
        assert_eq!(poly.as_bytes().as_slice(), expected);
    }
    assert_eq!(
        key().prepare_poly_into(20, &mut poly),
        Err(Error::InvalidIndex)
    );
    assert_eq!(poly.as_bytes().as_slice(), &expected[19 * 1024..20 * 1024]);
}

#[test]
fn resume_preparation_matches_shared_fixture() {
    let key = key();
    let mut bytes = Vec::new();
    for _ in 0..21 {
        key.prepare_next(bytes.len(), |chunk| bytes.extend_from_slice(chunk))
            .unwrap();
    }
    assert_eq!(
        bytes,
        include_bytes!("fixtures/sdk-prepared.bin").as_slice()
    );
    key.prepare_next(bytes.len(), |_| panic!("already complete"))
        .unwrap();
    for offset in [1, bytes.len() + 1] {
        assert_eq!(
            key.prepare_next(offset, |_| panic!("invalid offset")),
            Err(Error::InvalidLength)
        );
    }
}

fn encoded_values<S: Reference>() {
    let (pk, sk) = S::keygen([42; 32]);
    let key = VerifyingKey::<S>::try_from(&pk[..]).unwrap();
    let signature = Signature::<S>::try_from(&S::sign(&sk, b"", b"sdk")[..]).unwrap();
    let encoded = *key.as_bytes();
    assert_eq!(VerifyingKey::<S>::from_bytes(&encoded), key);
    assert_eq!(VerifyingKey::<S>::ref_from_bytes(&pk).unwrap(), &key);
    assert_eq!(key.as_ref(), &pk[..]);
    assert_eq!(Signature::<S>::from_bytes(signature.as_bytes()), signature);
    assert_eq!(
        VerifyingKey::<S>::try_from(&pk[..pk.len() - 1]),
        Err(Error::InvalidLength)
    );
    assert_eq!(Signature::<S>::try_from(&[][..]), Err(Error::InvalidLength));
    key.verify(b"sdk", &signature).unwrap();
    key.prepare().verify(b"sdk", &signature).unwrap();
    assert!(key.verify(b"changed", &signature).is_err());
}

#[test]
fn encoded_values_and_verification() {
    encoded_values::<MlDsa44>();
    encoded_values::<MlDsa65>();
    encoded_values::<MlDsa87>();
}

#[test]
#[ignore = "regenerates the shared prepared-key fixture"]
fn regenerate_prepared_fixture() {
    std::fs::write(
        "tests/fixtures/sdk-prepared.bin",
        key().prepare().as_bytes(),
    )
    .unwrap();
}
