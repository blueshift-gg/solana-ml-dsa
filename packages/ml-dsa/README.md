# TurboSHAKE ML-DSA for Solana

Use this package only with the Rust `solana_ml_dsa::ml_dsa_44::VerifyingKey::<true>`
verifier. It uses Noble's ML-DSA-44 with TurboSHAKE128/256 (domain `0x1f`).
For standard FIPS 204 ML-DSA, use `@noble/post-quantum/ml-dsa.js` directly.

```sh
npm install @blueshift-gg/solana-ml-dsa
```

```ts
import { ml_dsa44_turboshake } from '@blueshift-gg/solana-ml-dsa/turboshake';

const { secretKey, publicKey } = ml_dsa44_turboshake.keygen();
const message = new Uint8Array(32).fill(7);
const signature = ml_dsa44_turboshake.sign(message, secretKey);
ml_dsa44_turboshake.verify(signature, message, publicKey); // true
```

Same [Noble API](https://github.com/paulmillr/noble-post-quantum): byte arrays,
optional context, deterministic or randomized signing. Public keys are 1,312 bytes.
Signatures are 2,420 bytes.

As of Noble 0.8, `verify` throws on a signature of the wrong length.

TurboSHAKE keys and signatures are incompatible with standard ML-DSA.
Record the variant alongside each key.

The TurboSHAKE bundle uses Noble's Keccak-p[1600,12] with the same rates
and domain as SHAKE. The build adapter relies on an internal Noble export.
Keep both Noble versions pinned and run `bun run test` from the workspace
root on upgrades to check the signer against the Rust fixtures.

## Releases

Push an `npm-v<version>` tag matching this package's version to run
`release-npm.yml`. Configure npm trusted publishing for that workflow and
the `release` environment. The workflow tests the packed signer in a clean
project and publishes that same tarball with provenance. Avoid local
publication because npm can skip build scripts.

## License

[MIT](LICENSE). Includes Noble code by Paul Miller.
