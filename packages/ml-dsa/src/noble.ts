import type { DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  abytes, checkOptKeys, cleanBytes, getMessage, getMessagePrehash, validateVerOpts,
} from '@noble/post-quantum/utils.js';

export function wrapNoble(dsa: DSA): DSA {
  const internal = Object.freeze<DSA['internal']>({
    ...dsa.internal,
    sign(message, secretKey, opts = {}) {
      // Read options once so that Noble and the snapshot use the same mode.
      const options = checkOptKeys(opts, ['extraEntropy', 'externalMu']);
      if (options.externalMu !== true) return dsa.internal.sign(message, secretKey, options);
      const mu = new Uint8Array(abytes(message, 64, 'mu'));
      try {
        return dsa.internal.sign(mu, secretKey, options);
      } finally {
        cleanBytes(mu);
      }
    },
    verify(signature, message, publicKey, opts) {
      // Noble 0.8.1 already snapshots the signature, but borrows the key.
      const key = new Uint8Array(abytes(publicKey, dsa.lengths.publicKey, 'publicKey'));
      return dsa.internal.verify(signature, message, key, opts);
    },
  });

  // Clear only the verification frames we create, never caller-owned inputs.
  const verify = (format: typeof getMessage): DSA['verify'] =>
    (signature, message, publicKey, opts = {}) => {
      const { context } = validateVerOpts(opts);
      abytes(signature, undefined, 'signature');
      const frame = format(message, context);
      try {
        return internal.verify(signature, frame, publicKey, { externalMu: false });
      } finally {
        cleanBytes(frame);
      }
    };

  return Object.freeze({
    ...dsa,
    internal,
    verify: verify(getMessage),
    prehash: (hash) => Object.freeze({
      ...dsa.prehash(hash),
      verify: verify(getMessagePrehash.bind(null, hash)),
    }),
  });
}
