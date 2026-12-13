//! NIST ACVP `ML-DSA-sigVer-FIPS204` vectors, taken unchanged from
//! `usnistgov/ACVP-Server` at `a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324`
//! (`gen-val/json-files`, `internalProjection.json`) and reduced to the
//! fields the verifier reads. Per parameter set, four groups of fifteen: the external interface (Algorithm 3) with
//! context strings, the external pre-hash interface (HashML-DSA, not
//! supported, skipped), the internal interface with the caller's `M′`
//! (Algorithm 8) and the internal interface with an external `μ`. Each
//! group holds three cases each of: valid, modified message, modified
//! commitment, modified `z`, modified hint.

use serde_json::Value;
use solana_ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, PreparedVerifyingKey, Scheme, Signature, VerifyingKey,
};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const FIXTURES: [&str; 3] = [
    include_str!("fixtures/acvp_mldsa44_sigver.json"),
    include_str!("fixtures/acvp_mldsa65_sigver.json"),
    include_str!("fixtures/acvp_mldsa87_sigver.json"),
];

struct Case<S: Scheme> {
    raw: VerifyingKey<S>,
    key: PreparedVerifyingKey<S>,
    sig: Signature<S>,
    expected: bool,
    what: String,
}

/// The cases of one interface: `json` filtered by `interface`.
fn cases<S: Scheme>(json: &str, interface: impl Fn(&Value) -> bool) -> Vec<(Value, Case<S>)> {
    let all: Vec<Value> = serde_json::from_str(json).unwrap();
    all.into_iter()
        .filter(|c| interface(c))
        .map(|c| {
            let raw = VerifyingKey::try_from(&unhex(c["pk"].as_str().unwrap())[..]).unwrap();
            let case = Case {
                key: raw.prepare(),
                raw,
                sig: Signature::try_from(&unhex(c["signature"].as_str().unwrap())[..]).unwrap(),
                expected: c["testPassed"].as_bool().unwrap(),
                what: format!("tcId {}: {}", c["tcId"], c["reason"]),
            };
            (c, case)
        })
        .collect()
}

/// Checks both key forms against every case; 3 valid and 12 modified.
fn check<S: Scheme>(cases: Vec<(Value, Case<S>)>, verify: impl Fn(&Value, &Case<S>, bool) -> bool) {
    let mut seen = [0usize; 2];
    for (json, case) in &cases {
        assert_eq!(verify(json, case, true), case.expected, "{}", case.what);
        assert_eq!(
            verify(json, case, false),
            case.expected,
            "raw key, {}",
            case.what
        );
        seen[case.expected as usize] += 1;
    }
    assert_eq!(seen, [12, 3], "3 valid and 12 modified cases");
}

fn external_pure<S: Scheme>(json: &str) {
    let pure = |c: &Value| c["interface"] == "external" && c["preHash"] == "pure";
    check::<S>(cases(json, pure), |c, case, prepared| {
        let ctx = unhex(c["context"].as_str().unwrap());
        let msg = unhex(c["message"].as_str().unwrap());
        if prepared {
            case.key.verify_with_context(&msg, &ctx, &case.sig).is_ok()
        } else {
            case.raw.verify_with_context(&msg, &ctx, &case.sig).is_ok()
        }
    });
}

#[test]
fn external_pure_interface() {
    external_pure::<MlDsa44>(FIXTURES[0]);
    external_pure::<MlDsa65>(FIXTURES[1]);
    external_pure::<MlDsa87>(FIXTURES[2]);
}

fn internal_m_prime<S: Scheme>(json: &str) {
    let internal = |c: &Value| c["interface"] == "internal" && c["externalMu"] == false;
    check::<S>(cases(json, internal), |c, case, prepared| {
        let m_prime = unhex(c["message"].as_str().unwrap());
        if prepared {
            case.key.verify_internal(&m_prime, &case.sig).is_ok()
        } else {
            case.raw.verify_internal(&m_prime, &case.sig).is_ok()
        }
    });
}

#[test]
fn internal_interface_with_m_prime() {
    internal_m_prime::<MlDsa44>(FIXTURES[0]);
    internal_m_prime::<MlDsa65>(FIXTURES[1]);
    internal_m_prime::<MlDsa87>(FIXTURES[2]);
}

fn external_mu<S: Scheme>(json: &str) {
    let mu = |c: &Value| c["interface"] == "internal" && c["externalMu"] == true;
    check::<S>(cases(json, mu), |c, case, prepared| {
        let mu: [u8; 64] = unhex(c["mu"].as_str().unwrap()).try_into().unwrap();
        if prepared {
            case.key.verify_mu(&mu, &case.sig).is_ok()
        } else {
            case.raw.verify_mu(&mu, &case.sig).is_ok()
        }
    });
}

#[test]
fn internal_interface_with_external_mu() {
    external_mu::<MlDsa44>(FIXTURES[0]);
    external_mu::<MlDsa65>(FIXTURES[1]);
    external_mu::<MlDsa87>(FIXTURES[2]);
}

#[test]
fn prehash_interface_is_not_supported() {
    for json in FIXTURES {
        let all: Vec<Value> = serde_json::from_str(json).unwrap();
        let skipped = all.iter().filter(|c| c["preHash"] == "preHash").count();
        assert_eq!(
            skipped, 15,
            "HashML-DSA cases present in the fixture, deliberately skipped"
        );
        assert_eq!(all.len(), 60);
    }
}
