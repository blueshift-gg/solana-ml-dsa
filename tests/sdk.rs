//! Public SDK contract and prepared-key encoding.
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use solana_ml_dsa::ml_dsa_44::{Error, PreparedVerifyingKey, Signature, VerifyingKey};

fn key() -> VerifyingKey {
    VerifyingKey::<false>::from_bytes(include_bytes!("fixtures/campaign.pk"))
}

#[test]
fn prepared_encoding_matches_shared_fixture() {
    let expected = std::fs::read("tests/fixtures/sdk-prepared.bin").unwrap();
    let prepared = key().prepare();
    assert_eq!(prepared.as_bytes().as_slice(), expected);
    let decoded = PreparedVerifyingKey::<false>::from_slice(&expected).unwrap();
    assert_eq!(decoded.as_bytes(), prepared.as_bytes());
    let invalid = [255; PreparedVerifyingKey::<false>::BYTE_LEN];
    assert!(matches!(
        PreparedVerifyingKey::<false>::from_bytes(&invalid),
        Err(Error::InvalidEncoding)
    ));

    // A row is its five polynomials, one after another: built whole or a
    // polynomial at a time, it is the same bytes.
    for index in 0..4 {
        let mut row = [[0u32; 256]; 5];
        key().prepare_row_into(index, &mut row).unwrap();
        assert_eq!(Some(&row), prepared.row(index));
        for (column, expected) in row.iter().enumerate() {
            let mut poly = [0u32; 256];
            key().prepare_poly_into(index, column, &mut poly).unwrap();
            assert_eq!(&poly, expected);
        }
    }
    let mut row = [[7u32; 256]; 5];
    assert_eq!(key().prepare_row_into(4, &mut row), Err(Error::InvalidRow));
    assert_eq!(row, [[7; 256]; 5]);
    for (index, column) in [(4, 0), (0, 5)] {
        assert_eq!(
            key().prepare_poly_into(index, column, &mut row[0]),
            Err(Error::InvalidRow)
        );
        assert_eq!(row[0], [7; 256]);
    }
}

#[test]
fn encoded_values_and_verification() {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[42; 32]);
    let key = VerifyingKey::<false>::from_bytes(&pk.into_bytes());
    let signature = Signature::from_bytes(&sk.try_sign_with_seed(&[0; 32], b"sdk", b"").unwrap());
    let encoded = key.to_bytes();
    assert_eq!(
        VerifyingKey::<false>::try_from(encoded.as_slice()).unwrap(),
        key
    );
    assert_eq!(
        VerifyingKey::<false>::ref_from_bytes(&encoded).unwrap(),
        &key
    );
    assert_eq!(
        Signature::from_slice(signature.as_bytes()).unwrap(),
        signature
    );
    assert_eq!(
        VerifyingKey::<false>::from_slice(&encoded[..1311]),
        Err(Error::InvalidLength)
    );
    assert_eq!(Signature::from_slice(&[]), Err(Error::InvalidLength));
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
