# Solana ML-DSA

[![CI](https://github.com/blueshift-gg/solana-ml-dsa/actions/workflows/ci.yml/badge.svg)](https://github.com/blueshift-gg/solana-ml-dsa/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/LICENSE)

ML-DSA signature verification for Solana programs ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)):
ML-DSA-44, ML-DSA-65 and ML-DSA-87, each with SHAKE or TurboSHAKE.
`no_std`, with no allocation during verification.

| Scheme | Public key | Prepared key | Signature |
|---|---:|---:|---:|
| `MlDsa44` | 1,312 bytes | 20,544 bytes | 2,420 bytes |
| `MlDsa65` | 1,952 bytes | 36,928 bytes | 3,309 bytes |
| `MlDsa87` | 2,592 bytes | 65,600 bytes | 4,627 bytes |

## Usage

```toml
[dependencies]
solana-ml-dsa = "0.3.0"
```

```rust
use solana_ml_dsa::{Error, MlDsa65, Signature, VerifyingKey};

fn verify(key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), Error> {
    let key = VerifyingKey::<MlDsa65>::ref_from_bytes(key)?;
    key.verify(message, Signature::ref_from_bytes(signature)?)
}
```

The scheme is a type: `MlDsa44`, `MlDsa65` or `MlDsa87`, and the key,
prepared key and signature carry it, so a key of one set cannot check a
signature of another. Use `verify_with_context` when signing with a nonempty
FIPS 204 context. For JavaScript signing, use Noble's
[`ml_dsa44`, `ml_dsa65` or `ml_dsa87`](https://github.com/paulmillr/noble-post-quantum).

Each scheme hashes with SHAKE128/256 by default. `TurboMlDsa44`,
`TurboMlDsa65` and `TurboMlDsa87` (`MlDsa44<TurboShake>` and so on) use
TurboSHAKE128/256 with domain `0x1f` instead, and preparation carries that
choice into `PreparedVerifyingKey<TurboMlDsa44>`. This variant requires
matching key generation and signing and is not FIPS 204 or compatible with
Noble's unmodified signers. The [TypeScript package](https://github.com/blueshift-gg/solana-ml-dsa/tree/main/packages/ml-dsa) provides matching key generation and signing
through `@blueshift-gg/solana-ml-dsa/turboshake`, using Noble's API.

### Prepared keys

Prepare a key once and store it in an account to make repeated verification cheaper:

```rust
use solana_ml_dsa::{Error, MlDsa44, PreparedVerifyingKey, VerifyingKey};

fn prepare(key: &[u8], storage: &mut [u8]) -> Result<(), Error> {
    let prepared = PreparedVerifyingKey::<MlDsa44>::mut_from_bytes(storage)?;
    VerifyingKey::<MlDsa44>::ref_from_bytes(key)?.prepare_into(prepared);
    Ok(())
}
```

Storage must be `PreparedVerifyingKey::<S>::BYTE_LEN` bytes and four-byte aligned.
Any bytes of that length are a key: a word at or above `Q` acts as its residue,
and no value leaves the arithmetic's range (machine-checked in `src/tests.rs`).
Which key they are is the caller's to bind, as with a public key: store what
`prepare_into` wrote, for the same scheme.

The prepared key is `k(ℓ + 1)` polynomials of 1,024 bytes, one after another
(20, 36 or 64), then the 64-byte public-key hash at `PUBLIC_KEY_HASH_OFFSET`.
Row `i` of the matrix is polynomials `(ℓ + 1)i..=(ℓ + 1)i + ℓ`, and the last of
them is its `t1` polynomial; `ℓ` is 4, 5 or 7. When one instruction cannot
prepare or carry the whole key, build it a polynomial at a time:

```rust
use solana_ml_dsa::{Error, MlDsa87, PreparedPoly, VerifyingKey};

fn prepare_one(key: &[u8], index: usize, out: &mut PreparedPoly) -> Result<(), Error> {
    VerifyingKey::<MlDsa87>::ref_from_bytes(key)?.prepare_poly_into(index, out)
}
```

`PreparedPoly::as_bytes` is the polynomial as the prepared key stores it.

The [on-chain tests](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/tests/sbpf.rs) prepare a key into a program's storage and verify
from those bytes.

## Compute units

Measured on SBPF v3; [benchmarks](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/tests/sbpf.rs).

| Operation | SHAKE CU | TurboSHAKE CU |
|---|---:|---:|
| ML-DSA-44: verify with a prepared key | 261,349 | 219,182 |
| ML-DSA-65: verify with a prepared key | 339,432 | 296,607 |
| ML-DSA-87: verify with a prepared key | 469,294 | 417,433 |
| ML-DSA-44: verify with a compact key | 1,328,381 | 863,912 |
| ML-DSA-44: prepare a key | 1,086,923 | 664,553 |
| Prepare one matrix polynomial, any set | 57,405 | 33,991 |
| Prepare one `t1` polynomial, any set | 16,972 | 16,970 |

ML-DSA-65 and ML-DSA-87 verify from a prepared key only: with the compact
key, `ExpandA` alone runs past a transaction's 1.4M CU. Their prepared keys
are 36 and 64 polynomials, built a polynomial at a time across transactions.

## Tests

```sh
cargo test --release --lib --test acvp --test oracle --test campaign --test sdk --test turbo --test wycheproof
cargo test --doc
cargo test --test sbpf -- --nocapture --test-threads=1
```

SBPF tests use `cargo-build-sbf 4.2.0`. Not independently audited.

## Changes in 0.3.0

Breaking:

- ML-DSA-65 and ML-DSA-87 join ML-DSA-44. The scheme is a type parameter:
  `VerifyingKey<MlDsa44>`, `PreparedVerifyingKey<MlDsa65>`,
  `Signature<MlDsa87>`. The `ml_dsa_44` module is removed; the types are at
  the crate root.
- The hash is part of the scheme: `VerifyingKey::<true>` is
  `VerifyingKey<TurboMlDsa44>` (`MlDsa44<TurboShake>`), and
  `VerifyingKey::<false>` is `VerifyingKey<MlDsa44>`.
- `PUBLIC_KEY_LEN` and `SIGNATURE_LEN` are `VerifyingKey::<S>::BYTE_LEN` and
  `Signature::<S>::BYTE_LEN`; `CONTEXT_MAX_LEN` is at the crate root.
  `PreparedVerifyingKey::as_bytes` returns a slice.
- `VerifyingKey::public_key_hash` is `compute_public_key_hash`: it hashes
  the key, where the prepared key's `public_key_hash` borrows its cache.
- `PreparedVerifyingKey::from_bytes` is removed: decode an owned copy with
  `TryFrom<&[u8]>`, borrow one with `ref_from_bytes`.
- `Error::InvalidEncoding` is removed: `TryFrom<&[u8]>` accepts any bytes of
  the length, as `ref_from_bytes` always has.

Unchanged: ML-DSA-44 encodings, prepared keys included (bytes prepared by
0.2.0 verify under 0.3.0), and its compute units, within 50 CU.

## Changes in 0.2.0

Breaking:

- A prepared key stores its polynomials one after another instead of
  coefficient by coefficient. Bytes prepared by 0.1.0 do not verify; prepare
  them again. Public keys and signatures are FIPS 204's, unchanged.
- `VerifyingKey::prepare_poly_into` and `PreparedPoly` replace the row calls:
  `prepare_row_into`, `PreparedVerifyingKey::{row, borrow_row_mut, ROW_BYTE_LEN}`
  and `PreparedRow` are removed.
- `Error::InvalidRow` is `Error::InvalidIndex`.
- One way to convert a key or signature: `from_bytes`, `ref_from_bytes`,
  `as_bytes`, `TryFrom<&[u8]>` and `AsRef<[u8]>`. Removed: `from_slice`,
  `to_bytes`, `into_bytes`, `From<Signature> for [u8; 2420]`, and
  `PreparedVerifyingKey::{from_slice, to_bytes}`.

## License

[MIT](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/LICENSE).
