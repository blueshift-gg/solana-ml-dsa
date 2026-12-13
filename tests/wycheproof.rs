//! Project Wycheproof `mldsa_{44,65,87}_verify_test.json` (`C2SP/wycheproof`
//! at `20b256949e`, `testvectors_v1/`, Apache-2.0), reduced to each group's
//! `publicKey` and its tests. 180, 210 and 241 cases: valid signatures with
//! and without a context, `ExpandA` sampling 0 and `q - 1`, zero public
//! keys, hint limits and encodings, decompose boundaries, `z` at or over the
//! infinity-norm bound, wrong key and signature lengths and 256-byte
//! contexts. Every case is checked on the compact key and the prepared key.

use serde_json::Value;
use solana_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Scheme, Signature, VerifyingKey};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Returns `[invalid, valid]` case counts and the wrong-length count.
fn verify<S: Scheme>(json: &str) -> ([usize; 2], usize) {
    let groups: Vec<Value> = serde_json::from_str(json).unwrap();
    let mut seen = [0usize; 2];
    let mut wrong_length = 0;
    for group in groups {
        let key = VerifyingKey::<S>::try_from(&unhex(group["publicKey"].as_str().unwrap())[..]);
        let prepared = key.as_ref().ok().map(VerifyingKey::prepare);
        for case in group["tests"].as_array().unwrap() {
            let expected = match case["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {}: unexpected result {other}", case["tcId"]),
            };
            let msg = unhex(case["msg"].as_str().unwrap());
            let ctx = case
                .get("ctx")
                .map_or(Vec::new(), |c| unhex(c.as_str().unwrap()));
            let (Ok(key), Some(prepared), Ok(sig)) = (
                &key,
                &prepared,
                Signature::try_from(&unhex(case["sig"].as_str().unwrap())[..]),
            ) else {
                assert!(!expected, "tcId {}: {}", case["tcId"], case["comment"]);
                wrong_length += 1;
                seen[0] += 1;
                continue;
            };
            assert_eq!(
                prepared.verify_with_context(&msg, &ctx, &sig).is_ok(),
                expected,
                "tcId {}: {}",
                case["tcId"],
                case["comment"]
            );
            assert_eq!(
                key.verify_with_context(&msg, &ctx, &sig).is_ok(),
                expected,
                "raw key, tcId {}: {}",
                case["tcId"],
                case["comment"]
            );
            seen[expected as usize] += 1;
        }
    }
    (seen, wrong_length)
}

#[test]
fn verify_test_vectors() {
    // Keys and signatures of the wrong length are rejected by `try_from`:
    // 7 per set.
    assert_eq!(
        verify::<MlDsa44>(include_str!("fixtures/wycheproof_mldsa44_verify.json")),
        ([103, 77], 7)
    );
    assert_eq!(
        verify::<MlDsa65>(include_str!("fixtures/wycheproof_mldsa65_verify.json")),
        ([131, 79], 7)
    );
    assert_eq!(
        verify::<MlDsa87>(include_str!("fixtures/wycheproof_mldsa87_verify.json")),
        ([170, 71], 7)
    );
}
