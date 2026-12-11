//! Public SDK contract and prepared-key encoding.
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use solana_ml_dsa::ml_dsa_44::{
    Error, PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey,
};

fn key() -> VerifyingKey {
    VerifyingKey::<false>::from_bytes(include_bytes!("fixtures/campaign.pk"))
}

#[test]
fn prepared_encoding_matches_shared_fixture() {
    let expected = std::fs::read("tests/fixtures/sdk-prepared.bin").unwrap();
    let prepared = key().prepare();
    assert_eq!(prepared.as_bytes().as_slice(), expected);
    let decoded = PreparedVerifyingKey::<false>::try_from(expected.as_slice()).unwrap();
    assert_eq!(decoded.as_bytes(), prepared.as_bytes());
    let invalid = [255; PreparedVerifyingKey::<false>::BYTE_LEN];
    assert!(matches!(
        PreparedVerifyingKey::<false>::from_bytes(&invalid),
        Err(Error::InvalidEncoding)
    ));

    // The key is its 20 polynomials, one after another: built whole or a
    // polynomial at a time, it is the same bytes.
    let mut poly = PreparedPoly::ZERO;
    let polys = expected[..PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET].chunks(1024);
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
fn encoded_values_and_verification() {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[42; 32]);
    let key = VerifyingKey::<false>::from_bytes(&pk.into_bytes());
    let signature = Signature::from_bytes(&sk.try_sign_with_seed(&[0; 32], b"sdk", b"").unwrap());
    let encoded = *key.as_bytes();
    assert_eq!(
        VerifyingKey::<false>::try_from(encoded.as_slice()).unwrap(),
        key
    );
    assert_eq!(
        VerifyingKey::<false>::ref_from_bytes(&encoded).unwrap(),
        &key
    );
    assert_eq!(
        Signature::try_from(signature.as_bytes().as_slice()).unwrap(),
        signature
    );
    assert_eq!(
        VerifyingKey::<false>::try_from(&encoded[..1311]),
        Err(Error::InvalidLength)
    );
    assert_eq!(Signature::try_from(&[][..]), Err(Error::InvalidLength));
    key.verify(b"sdk", &signature).unwrap();
    key.prepare().verify(b"sdk", &signature).unwrap();
    assert!(key.verify(b"changed", &signature).is_err());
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
