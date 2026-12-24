import type { DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  abytes, checkOptKeys, cleanBytes, copyBytes, getMessage, getMessagePrehash,
  validateSigOpts, validateVerOpts,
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

  function framed(format: typeof getMessage): Pick<DSA, 'sign' | 'verify'> {
    // Noble reads the context length separately from its payload. Give both
    // reads the same fixed input, even when the caller uses growable views.
    function withFrame<T>(message: Uint8Array, context: Uint8Array | undefined, use: (frame: Uint8Array) => T): T {
      if (context && context.length > 255) throw new RangeError('context should be 255 bytes or less');
      const ctx = context && copyBytes(context);
      let msg, frame;
      try {
        msg = copyBytes(message);
        frame = format(msg, ctx);
        return use(frame);
      } finally {
        cleanBytes(frame, msg, ctx);
      }
    }

    return {
      sign(message, secretKey, opts = {}) {
        const { context, ...options } = validateSigOpts(opts);
        return withFrame(message, context, frame => dsa.internal.sign(frame, secretKey, options));
      },
      verify(signature, message, publicKey, opts = {}) {
        const { context } = validateVerOpts(opts);
        abytes(signature, undefined, 'signature');
        return withFrame(message, context, frame => internal.verify(signature, frame, publicKey));
      },
    };
  }

  return Object.freeze({
    ...dsa,
    internal,
    ...framed(getMessage),
    prehash: (hash) => Object.freeze({
      ...dsa.prehash(hash),
      ...framed(getMessagePrehash.bind(null, hash)),
    }),
  });
}
