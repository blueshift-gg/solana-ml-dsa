# Solana ML-DSA

Noble's ML-DSA-44 with TurboSHAKE128/256, domain `0x1f`. Matches
`solana_ml_dsa::ml_dsa_44::VerifyingKey::<true>` on-chain.

```sh
npm install @blueshift-gg/solana-ml-dsa
```

```ts
import { ml_dsa44 } from '@blueshift-gg/solana-ml-dsa/turboshake';

const { secretKey, publicKey } = ml_dsa44.keygen();
const message = new Uint8Array(32).fill(7);
const signature = ml_dsa44.sign(message, secretKey);
ml_dsa44.verify(signature, message, publicKey); // true
```

Same [Noble API](https://github.com/paulmillr/noble-post-quantum): byte arrays,
optional context, deterministic or randomized signing. Public keys are 1,312 bytes.
Signatures are 2,420 bytes.

As of Noble 0.8, `verify` throws on a signature of the wrong length.

For standard FIPS 204 ML-DSA, use `@noble/post-quantum/ml-dsa.js` directly.
TurboSHAKE keys and signatures are incompatible with standard ML-DSA.
Record the variant alongside each key.

The TurboSHAKE bundle uses Noble's Keccak-p[1600,12] with the same rates
and domain as SHAKE. The build adapter relies on an internal Noble export.
Keep both Noble versions pinned and run `bun run test` from the workspace
root on upgrades to check the signer against the Rust fixtures.

## License

[MIT](LICENSE). Includes Noble code by Paul Miller.
