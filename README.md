# Solana ML-DSA

[![CI](https://github.com/blueshift-gg/solana-ml-dsa/actions/workflows/ci.yml/badge.svg)](https://github.com/blueshift-gg/solana-ml-dsa/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/LICENSE)

ML-DSA-44 signature verification for Solana programs ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).
`no_std`, with no allocation during verification.

| Public key | Prepared key | Signature |
|---:|---:|---:|
| 1,312 bytes | 20,544 bytes | 2,420 bytes |

## Usage

```toml
[dependencies]
solana-ml-dsa = "0.2.0"
```

```rust
use solana_ml_dsa::ml_dsa_44::{Error, Signature, VerifyingKey};

fn verify(key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), Error> {
    let key = VerifyingKey::<false>::ref_from_bytes(key)?;
    key.verify(message, Signature::ref_from_bytes(signature)?)
}
```

Before authorization, check that the program has registered the key for this
account. Decoding the bytes alone cannot establish that: a never-written
account decodes as a key, and anyone can compute a signature it accepts. So
does any key whose `t1` coefficients are all near either end of their range,
which a comparison with zero does not find.

Use `verify_with_context` when signing with a nonempty FIPS 204 context.
For standard ML-DSA-44 in JavaScript, install
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) directly.

```ts
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
```

`VerifyingKey::<false>` uses SHAKE128/256. Select `VerifyingKey::<true>` for
TurboSHAKE128/256 with domain `0x1f`; preparation carries that choice into
`PreparedVerifyingKey<true>`. This variant requires matching key generation and
signing and is not FIPS 204 or compatible with Noble's unmodified `ml_dsa44`.
For this variant only, install
[`@blueshift-gg/solana-ml-dsa`](https://github.com/blueshift-gg/solana-ml-dsa/tree/main/packages/ml-dsa)
and import the matching signer.

```ts
import { ml_dsa44_turboshake } from '@blueshift-gg/solana-ml-dsa/turboshake';
```

### Prepared keys

Prepare a key once and store it in an account to make repeated verification cheaper:

```rust
use solana_ml_dsa::ml_dsa_44::{Error, PreparedVerifyingKey, VerifyingKey};

fn prepare(key: &[u8], storage: &mut [u8]) -> Result<(), Error> {
    let prepared = PreparedVerifyingKey::<false>::mut_from_bytes(storage)?;
    VerifyingKey::<false>::ref_from_bytes(key)?.prepare_into(prepared);
    Ok(())
}
```

Storage must be `PreparedVerifyingKey::<false>::BYTE_LEN` bytes and four-byte aligned.
Each polynomial stores 256 little-endian `u32` coefficients on every target.

**Bind the compact public key and variant to the account before accepting a
prepared key.** Even a complete cache with every coefficient in range can
accept another signer's signature. If the registrant supplies the cache,
verification against that cache alone cannot establish who signed the message.

Prefer `prepare_into` or `prepare_poly_into` using the account's compact key.
For an imported cache, call `PreparedVerifyingKey::ref_from_bytes_checked(storage, &key)?`
once at registration. It recomputes the hash and all 20 polynomials for the
expected key, variant and layout (1,088,038 CU for SHAKE on SBPF v3).

Keep the completed cache in program-controlled storage. Use `ref_from_bytes`
for later verification only while the bytes and their binding to the key,
variant and layout version remain intact. It checks length, alignment and a tag
in each polynomial, and returns `Error::InvalidTag` if one is missing, misplaced,
or of another variant or layout. The host decoder `from_bytes` also checks
coefficient ranges, and `public_key_hash()` reads the stored hash. None of them
checks which public key produced the cache. Many encodings verify as the same
key, so do not use prepared bytes or their hash to identify one.

The prepared key is 20 polynomials of 1,024 bytes, one after another, then the
64-byte public-key hash at `PUBLIC_KEY_HASH_OFFSET`. Row `i` of the matrix is
polynomials `5i..5i + 4`, and `5i + 4` is its `t1` polynomial. When one
instruction cannot prepare or carry the whole key, build it a polynomial at a
time:

```rust
use solana_ml_dsa::ml_dsa_44::{Error, PreparedPoly, PreparedVerifyingKey, VerifyingKey};

/// Step `step` of 21, in any order, from the compact key bound to the account.
fn prepare_step(key: &[u8], storage: &mut [u8], step: usize) -> Result<(), Error> {
    let key = VerifyingKey::<false>::ref_from_bytes(key)?;
    if storage.len() != PreparedVerifyingKey::<false>::BYTE_LEN {
        return Err(Error::InvalidLength);
    }
    if step == 20 {
        storage[PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET..]
            .copy_from_slice(&key.public_key_hash());
    } else {
        let mut poly = PreparedPoly::ZERO;
        key.prepare_poly_into(step, &mut poly)?;
        storage[step * 1024..][..1024].copy_from_slice(poly.as_bytes());
    }
    Ok(())
}
```

**Start from zeroed storage.** A key that is missing polynomials could accept
signatures anyone can compute, so it verifies nothing until all 20 tags are in
place. Polynomials left from an earlier key still have theirs. Without the
hash, the key rejects its owner's signatures.

The [on-chain tests](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/tests/sbpf.rs) prepare a key into a program's storage and verify
from those bytes.

## Compute units

The [SBPF v3 benchmarks](https://github.com/blueshift-gg/solana-ml-dsa/blob/main/tests/sbpf.rs)
use a 32-byte message and a 13-byte context for verification. The test programs
use `opt-level = 3`, `lto = "fat"`, `codegen-units = 1` and overflow checks off.
Set these optimization options in your own workspace to reproduce the build.
[Cargo reads profiles from the workspace root](https://doc.rust-lang.org/cargo/reference/profiles.html).
With overflow checks on, SHAKE verification used 262,494 CU with a prepared
key and 1,331,459 CU with a compact key.

| Operation | SHAKE CU | TurboSHAKE CU |
|---|---:|---:|
| Prepare a key | 1,087,243 | 664,873 |
| Prepare one matrix polynomial | 57,420 | 34,006 |
| Prepare one `t1` polynomial | 16,987 | Unmeasured |
| Verify with a prepared key | 261,376 | 219,237 |
| Verify with a compact key | 1,328,310 | 863,869 |

Compact SHAKE verification in the table leaves just 71,690 CU under the
[1,400,000 CU transaction limit](https://solana.com/docs/core/fees).
Longer messages and contexts cost more to hash. Benchmark your whole
transaction with the largest inputs you accept. Prefer a prepared key for
long messages or substantial program logic. Only verify a fixed-size digest
if the protocol specifies that the signer signs that digest.

## Tests

The library supports Rust 1.88. The test suite needs a newer compiler for
its Solana dependencies. Use current stable Rust, as CI does.

```sh
cargo +stable test --release --lib --test acvp --test oracle --test campaign --test sdk --test turbo --test wycheproof
cargo +stable test --doc
cargo +stable test --test sbpf -- --nocapture --test-threads=1
```

SBPF tests use `cargo-build-sbf 4.2.0`. Not independently audited.

## Changes in 0.2.0

Breaking:

- A prepared key stores its polynomials one after another instead of
  coefficient by coefficient. Bytes prepared by 0.1.0 do not verify; prepare
  them again. Public keys and signatures are FIPS 204's, unchanged.
- Each prepared polynomial carries a tag for its position, variant and layout.
  Decoding and verification return `Error::InvalidTag` unless all 20 are right.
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
