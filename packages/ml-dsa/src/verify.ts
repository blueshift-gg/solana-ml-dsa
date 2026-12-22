import type { DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  abytes, cleanBytes, getMessage, getMessagePrehash, validateVerOpts,
} from '@noble/post-quantum/utils.js';

// Noble 0.8.1 leaves both verification frames uncleared. Only the formatted
// copy belongs to us. Direct internal.verify callers own their input.
export function withVerifyCleanup(dsa: DSA): DSA {
  const internal = Object.freeze<DSA['internal']>({
    ...dsa.internal,
    verify(signature, message, publicKey, opts) {
      // Noble 0.8.1 already snapshots the signature, but borrows the key.
      const key = new Uint8Array(abytes(publicKey, dsa.lengths.publicKey, 'publicKey'));
      return dsa.internal.verify(signature, message, key, opts);
    },
  });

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
