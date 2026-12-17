//! SBPF CU measurement under Mollusk via `svm-unit-test`; needs
//! `cargo build-sbf`. The fixtures are one signature per parameter set and
//! hash, embedded so the generated program is self-contained.
//!
//! ```sh
//! cargo test --test sbpf -- --nocapture --test-threads=1
//! ```
use core::hint::black_box;
use solana_ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, PreparedPoly, PreparedVerifyingKey, Signature, TurboMlDsa44,
    TurboMlDsa65, TurboMlDsa87, VerifyingKey,
};
use svm_unit_test::{ProgramError, svm_test};

const CONTEXT: [u8; 13] = *b"solana-ml-dsa";
const PUBLIC_KEY: [u8; 1312] = *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign.pk"));
const SIGNATURE: [u8; 2420] = *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign.sig"));
const MESSAGE: [u8; 32] = *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign.msg"));
const PUBLIC_KEY_65: [u8; 1952] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign65.pk"));
const SIGNATURE_65: [u8; 3309] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign65.sig"));
const PUBLIC_KEY_87: [u8; 2592] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign87.pk"));
const SIGNATURE_87: [u8; 4627] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/campaign87.sig"));
const TURBO_PUBLIC_KEY: [u8; 1312] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo44.pk"));
const TURBO_SIGNATURE: [u8; 2420] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo44.sig"));
const TURBO_PUBLIC_KEY_65: [u8; 1952] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo65.pk"));
const TURBO_SIGNATURE_65: [u8; 3309] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo65.sig"));
const TURBO_PUBLIC_KEY_87: [u8; 2592] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo87.pk"));
const TURBO_SIGNATURE_87: [u8; 4627] =
    *include_bytes!(concat!(env!("ML_DSA_FIXTURES"), "/turbo87.sig"));

/// Prepared at compile time; lives in rodata, never on the stack.
static KEY: PreparedVerifyingKey<MlDsa44> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&PUBLIC_KEY).prepare_into(&mut key);
    key
};

#[svm_test]
fn verify_prepared() {
    let out = black_box(&KEY).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&SIGNATURE)).unwrap(),
    );
    assert!(out.is_ok());
    let _ = black_box(out);
}

/// Rejection at the final commitment check costs the whole verification.
#[svm_test(error = ProgramError::Custom(1))]
fn reject_tampered_message() -> u64 {
    let mut message = MESSAGE;
    message[0] ^= 1;
    let out = black_box(&KEY).verify_with_context(
        black_box(&message),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&SIGNATURE)).unwrap(),
    );
    black_box(out).is_err() as u64
}

/// Rejection at the norm check happens before any hashing.
#[svm_test(error = ProgramError::Custom(1))]
fn reject_out_of_norm_z() -> u64 {
    let mut signature = SIGNATURE;
    // First z coefficient's 18-bit field set to 0 → coefficient γ1 ≥ γ1 − β.
    signature[32] = 0;
    signature[33] = 0;
    signature[34] &= 0xFC;
    let out = black_box(&KEY).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&signature)).unwrap(),
    );
    black_box(out).is_err() as u64
}

/// On-chain registration: the key prepared into the program's heap region,
/// which stands in for the account.
#[svm_test]
fn prepare_into_heap() {
    const HEAP: *mut u8 = 0x3_0000_0000 as *mut u8;
    // SAFETY: the SBPF heap region is 32 KB of writable, 8-byte aligned
    // memory owned by this invocation; `PreparedVerifyingKey::<MlDsa44>::BYTE_LEN` fits.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(HEAP, PreparedVerifyingKey::<MlDsa44>::BYTE_LEN) };
    let key = PreparedVerifyingKey::<MlDsa44>::mut_from_bytes(bytes).unwrap();
    black_box(&VerifyingKey::<MlDsa44>::from_bytes(&PUBLIC_KEY)).prepare_into(key);
    black_box(key.public_key_hash());
}

/// What a program does: prepare the key into its storage once, then borrow
/// those bytes and verify from them.
#[svm_test]
fn verify_from_prepared_bytes() {
    const HEAP: *mut u8 = 0x3_0000_0000 as *mut u8;
    // SAFETY: as in `prepare_into_heap`.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(HEAP, PreparedVerifyingKey::<MlDsa44>::BYTE_LEN) };
    VerifyingKey::<MlDsa44>::from_bytes(&PUBLIC_KEY)
        .prepare_into(PreparedVerifyingKey::<MlDsa44>::mut_from_bytes(bytes).unwrap());
    let out = PreparedVerifyingKey::<MlDsa44>::ref_from_bytes(black_box(bytes))
        .unwrap()
        .verify_with_context(
            black_box(&MESSAGE),
            black_box(&CONTEXT),
            Signature::ref_from_bytes(black_box(&SIGNATURE)).unwrap(),
        );
    assert!(out.is_ok());
}

/// Verification from the 1,312-byte public key alone, expanding the matrix
/// during verification: the single-transaction path.
#[svm_test]
fn verify_with_key() {
    let out = black_box(&VerifyingKey::<MlDsa44>::from_bytes(&PUBLIC_KEY)).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&SIGNATURE)).unwrap(),
    );
    assert!(out.is_ok());
    let _ = black_box(out);
}

static TURBO_KEY: PreparedVerifyingKey<TurboMlDsa44> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&TURBO_PUBLIC_KEY).prepare_into(&mut key);
    key
};

#[svm_test]
fn verify_prepared_turbo() {
    assert!(
        black_box(&TURBO_KEY)
            .verify_with_context(
                black_box(&[7; 32]),
                black_box(&CONTEXT),
                Signature::ref_from_bytes(black_box(&TURBO_SIGNATURE)).unwrap(),
            )
            .is_ok()
    );
}

#[svm_test]
fn verify_with_key_turbo() {
    assert!(
        black_box(&VerifyingKey::<TurboMlDsa44>::from_bytes(&TURBO_PUBLIC_KEY))
            .verify_with_context(
                black_box(&[7; 32]),
                black_box(&CONTEXT),
                Signature::ref_from_bytes(black_box(&TURBO_SIGNATURE)).unwrap(),
            )
            .is_ok()
    );
}

#[svm_test]
fn prepare_into_heap_turbo() {
    const HEAP: *mut u8 = 0x3_0000_0000 as *mut u8;
    // SAFETY: the 32 KB SBPF heap is writable and aligned; the prepared key fits.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(HEAP, PreparedVerifyingKey::<TurboMlDsa44>::BYTE_LEN)
    };
    let key = PreparedVerifyingKey::<TurboMlDsa44>::mut_from_bytes(bytes).unwrap();
    black_box(&VerifyingKey::<TurboMlDsa44>::from_bytes(&TURBO_PUBLIC_KEY)).prepare_into(key);
    black_box(key.public_key_hash());
}

/// One polynomial of the matrix: the unit a key is built by when it is
/// handed over 1,024 bytes at a time.
#[svm_test]
fn prepare_matrix_poly() {
    let mut poly = PreparedPoly::ZERO;
    black_box(&VerifyingKey::<MlDsa44>::from_bytes(&PUBLIC_KEY))
        .prepare_poly_into(black_box(7), &mut poly)
        .unwrap();
    black_box(poly.as_bytes());
}

/// The last polynomial of a row: t1's, which no hash goes into.
#[svm_test]
fn prepare_t1_poly() {
    let mut poly = PreparedPoly::ZERO;
    black_box(&VerifyingKey::<MlDsa44>::from_bytes(&PUBLIC_KEY))
        .prepare_poly_into(black_box(9), &mut poly)
        .unwrap();
    black_box(poly.as_bytes());
}

#[svm_test]
fn prepare_matrix_poly_turbo() {
    let mut poly = PreparedPoly::ZERO;
    black_box(&VerifyingKey::<TurboMlDsa44>::from_bytes(&TURBO_PUBLIC_KEY))
        .prepare_poly_into(black_box(7), &mut poly)
        .unwrap();
    black_box(poly.as_bytes());
}

// ML-DSA-65 and ML-DSA-87: their prepared keys (36,928 and 65,600 bytes)
// exceed the 32 KB heap, so a compile-time key in rodata stands in for the
// account. Verifying from the public key alone exceeds 1.4M CU for both:
// `verify_with_key_turbo_65_exceeds_a_transaction`.

static KEY_65: PreparedVerifyingKey<MlDsa65> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&PUBLIC_KEY_65).prepare_into(&mut key);
    key
};

static KEY_87: PreparedVerifyingKey<MlDsa87> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&PUBLIC_KEY_87).prepare_into(&mut key);
    key
};

static TURBO_KEY_65: PreparedVerifyingKey<TurboMlDsa65> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&TURBO_PUBLIC_KEY_65).prepare_into(&mut key);
    key
};

static TURBO_KEY_87: PreparedVerifyingKey<TurboMlDsa87> = {
    let mut key = PreparedVerifyingKey::ZERO;
    VerifyingKey::from_bytes(&TURBO_PUBLIC_KEY_87).prepare_into(&mut key);
    key
};

#[svm_test]
fn verify_prepared_65() {
    let out = black_box(&KEY_65).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&SIGNATURE_65)).unwrap(),
    );
    assert!(out.is_ok());
}

#[svm_test]
fn verify_prepared_87() {
    let out = black_box(&KEY_87).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&SIGNATURE_87)).unwrap(),
    );
    assert!(out.is_ok());
}

/// The 20-bit `z` norm check (ML-DSA-65/87), before any hashing.
#[svm_test(error = ProgramError::Custom(1))]
fn reject_out_of_norm_z_87() -> u64 {
    // 4627 bytes do not fit a 4 KB stack frame: build it in the heap region.
    const HEAP: *mut u8 = 0x3_0000_0000 as *mut u8;
    // SAFETY: the SBPF heap region is 32 KB of writable memory owned by this
    // invocation; the signature fits.
    let signature = unsafe { core::slice::from_raw_parts_mut(HEAP, SIGNATURE_87.len()) };
    signature.copy_from_slice(&SIGNATURE_87);
    // First z coefficient's 20-bit field set to 0 → coefficient γ1 ≥ γ1 − β.
    signature[64] = 0;
    signature[65] = 0;
    signature[66] &= 0xF0;
    let out = black_box(&KEY_87).verify_with_context(
        black_box(&MESSAGE),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&*signature)).unwrap(),
    );
    black_box(out).is_err() as u64
}

#[svm_test]
fn verify_prepared_turbo_65() {
    let out = black_box(&TURBO_KEY_65).verify_with_context(
        black_box(&[7; 32]),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&TURBO_SIGNATURE_65)).unwrap(),
    );
    assert!(out.is_ok());
}

#[svm_test]
fn verify_prepared_turbo_87() {
    let out = black_box(&TURBO_KEY_87).verify_with_context(
        black_box(&[7; 32]),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&TURBO_SIGNATURE_87)).unwrap(),
    );
    assert!(out.is_ok());
}

/// One matrix polynomial of ML-DSA-87, the unit a large key is built by
/// across transactions: the same cost as ML-DSA-44's.
#[svm_test]
fn prepare_matrix_poly_87() {
    let key = VerifyingKey::<MlDsa87>::ref_from_bytes(black_box(&PUBLIC_KEY_87)).unwrap();
    key.prepare_next(black_box(0), |chunk| {
        black_box(chunk);
    })
    .unwrap();
}

/// TurboSHAKE ML-DSA-65 from the public key alone, the cheapest of the
/// larger sets: `ExpandA` during verification runs past 1.4M CU.
#[svm_test(fail)]
fn verify_with_key_turbo_65_exceeds_a_transaction() {
    let out = black_box(&VerifyingKey::<TurboMlDsa65>::from_bytes(
        &TURBO_PUBLIC_KEY_65,
    ))
    .verify_with_context(
        black_box(&[7; 32]),
        black_box(&CONTEXT),
        Signature::ref_from_bytes(black_box(&TURBO_SIGNATURE_65)).unwrap(),
    );
    assert!(out.is_ok());
}
