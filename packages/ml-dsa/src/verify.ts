import type { DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  abytes, cleanBytes, getMessage, getMessagePrehash, validateVerOpts,
} from '@noble/post-quantum/utils.js';

// Noble 0.8.1 leaves both verification frames uncleared. Only the formatted
// copy belongs to us. Direct internal.verify callers own their input.
export function withVerifyCleanup(dsa: DSA): DSA {
  const verify = (format: typeof getMessage): DSA['verify'] =>
    (signature, message, publicKey, opts = {}) => {
      const { context } = validateVerOpts(opts);
      abytes(signature, undefined, 'signature');
      const frame = format(message, context);
      try {
        return dsa.internal.verify(signature, frame, publicKey, { externalMu: false });
      } finally {
        cleanBytes(frame);
      }
    };

  return Object.freeze({
    ...dsa,
    verify: verify(getMessage),
    prehash: (hash) => Object.freeze({
      ...dsa.prehash(hash),
      verify: verify(getMessagePrehash.bind(null, hash)),
    }),
  });
}
