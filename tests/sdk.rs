//! Public SDK contract and prepared-key encoding.
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use solana_ml_dsa::ml_dsa_44::{
    Error, PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey,
};

const REFUSED: Result<(), Error> = Err(Error::InvalidTag);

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
    let mut invalid = *prepared.as_bytes();
    invalid[4..8].fill(255);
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
fn checked_borrow_requires_the_exact_preparation() {
    type Prepared = PreparedVerifyingKey<false>;
    let pk = key();
    let prepared = pk.prepare();
    let bytes = prepared.as_bytes();
    let checked = Prepared::ref_from_bytes_checked(bytes, &pk).unwrap();
    assert!(core::ptr::eq(checked, &prepared));

    let turbo = VerifyingKey::<true>::from_bytes(pk.as_bytes());
    assert_eq!(
        PreparedVerifyingKey::<true>::ref_from_bytes_checked(bytes, &turbo).err(),
        Some(Error::InvalidTag)
    );

    #[repr(align(4))]
    struct Aligned([u8; Prepared::BYTE_LEN]);
    let reject = |bytes: &Aligned| {
        assert_eq!(
            Prepared::ref_from_bytes_checked(&bytes.0, &pk).err(),
            Some(Error::InvalidEncoding)
        );
    };
    // Same residue, different encoding.
    let mut changed = Aligned(*bytes);
    let second = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    changed.0[4..8].copy_from_slice(&(second + 8_380_417).to_le_bytes());
    reject(&changed);

    // Check the final polynomial and the cached hash independently.
    for index in [
        Prepared::PUBLIC_KEY_HASH_OFFSET - 4,
        Prepared::PUBLIC_KEY_HASH_OFFSET,
    ] {
        let mut changed = Aligned(*bytes);
        changed.0[index] ^= 1;
        reject(&changed);
    }
}

/// The signature with `z = 0`, no hints and `c̃ = H(μ ‖ w1Encode(0))`, which
/// anyone can compute. It verifies under a key whose `t1` is zero.
fn forge(tr: &[u8; 64], message: &[u8]) -> Signature {
    fn shake<const LEN: usize>(parts: &[&[u8]]) -> [u8; LEN] {
        let mut hash = sha3::Shake256::default();
        parts.iter().for_each(|part| hash.update(part));
        let mut out = [0; LEN];
        hash.finalize_xof().read(&mut out);
        out
    }
    let mu: [u8; 64] = shake(&[tr, &[0, 0], message]);
    let mut signature = [0; 2420];
    signature[..32].copy_from_slice(&shake::<32>(&[&mu, &[0; 4 * 192]]));
    // Each 18-bit field holds γ1 − z = 2^17.
    for field in 0..4 * 256 {
        let bit = 18 * field + 17;
        signature[32 + bit / 8] |= 1 << (bit % 8);
    }
    Signature::from_bytes(&signature)
}

#[test]
fn unwritten_and_partly_written_keys_refuse_forgeries() {
    type Prepared = PreparedVerifyingKey<false>;
    #[repr(align(4))]
    struct Account([u8; Prepared::BYTE_LEN]);
    let verdict = |account: &Account, signature: &Signature| {
        Prepared::ref_from_bytes(&account.0).and_then(|key| key.verify(b"m", signature))
    };

    // The compact key accepts it, as FIPS 204 requires.
    let zero = VerifyingKey::<false>::from_bytes(&[0; 1312]);
    assert_eq!(
        zero.verify(b"m", &forge(&zero.public_key_hash(), b"m")),
        Ok(())
    );

    let mut account = Account([0; Prepared::BYTE_LEN]);
    assert_eq!(verdict(&account, &forge(&[0; 64], b"m")), REFUSED);
    let key = Prepared::mut_from_bytes(&mut account.0).unwrap();
    assert_eq!(key.verify(b"m", &forge(&[0; 64], b"m")), REFUSED);
    assert_eq!(Prepared::ZERO.verify(b"m", &forge(&[0; 64], b"m")), REFUSED);

    // The matrix and hash of a real key, with its `t1` still to come.
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[42; 32]);
    let pk = VerifyingKey::<false>::from_bytes(&pk.into_bytes());
    let tr = pk.public_key_hash();
    account.0[Prepared::PUBLIC_KEY_HASH_OFFSET..][..64].copy_from_slice(&tr);
    let mut poly = PreparedPoly::ZERO;
    for t1 in [false, true] {
        for index in (0..20).filter(|i| (i % 5 == 4) == t1) {
            assert_eq!(verdict(&account, &forge(&tr, b"m")), REFUSED);
            pk.prepare_poly_into(index, &mut poly).unwrap();
            account.0[index * 1024..][..1024].copy_from_slice(poly.as_bytes());
        }
    }
    // The last one completes the key.
    let honest = Signature::from_bytes(&sk.try_sign_with_seed(&[0; 32], b"m", b"").unwrap());
    assert_eq!(account.0, *pk.prepare().as_bytes());
    assert_eq!(verdict(&account, &honest), Ok(()));
    assert_eq!(
        verdict(&account, &forge(&tr, b"m")),
        Err(Error::InvalidSignature)
    );
    // The other variant's decoder tells the mismatch from a bad signature.
    assert_eq!(
        PreparedVerifyingKey::<true>::ref_from_bytes(&account.0).err(),
        Some(Error::InvalidTag)
    );
    // A matrix polynomial where its row's t1 belongs also allows forgeries.
    account.0.copy_within(0..1024, 4 * 1024);
    assert_eq!(verdict(&account, &honest), REFUSED);
    for fill in 0..=255 {
        account.0.fill(fill);
        assert_eq!(verdict(&account, &honest), REFUSED);
    }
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
#[ignore = "REGENERATE_FIXTURES=1 cargo +stable test --release --test sdk regenerate_prepared_fixture -- --ignored"]
fn regenerate_prepared_fixture() {
    if std::env::var("REGENERATE_FIXTURES").as_deref() != Ok("1") {
        return;
    }

    std::fs::write(
        "tests/fixtures/sdk-prepared.bin",
        key().prepare().as_bytes(),
    )
    .unwrap();
}
