/// <reference lib="es2024.sharedmemory" />
import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { ml_dsa44_turboshake as turbo44 } from '@blueshift-gg/solana-ml-dsa/turboshake';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa44 as standard } from '@noble/post-quantum/ml-dsa.js';
import { wrapNoble } from '../src/noble.js';

const seed = new Uint8Array(32).fill(42);
const message = new Uint8Array(32).fill(7);
const context = new TextEncoder().encode('solana-ml-dsa');

test('matches the TurboSHAKE fixtures verified by Rust and SBPF', () => {
  const { publicKey, secretKey } = turbo44.keygen(seed);
  const signature = turbo44.sign(message, secretKey, { context, extraEntropy: false });
  expect(publicKey).toEqual(new Uint8Array(readFileSync(new URL('../../../tests/fixtures/turbo.pk', import.meta.url))));
  expect(signature).toEqual(new Uint8Array(readFileSync(new URL('../../../tests/fixtures/turbo.sig', import.meta.url))));
  expect(turbo44.getPublicKey(secretKey)).toEqual(publicKey);
  expect(turbo44.verify(signature, message, publicKey, { context })).toBe(true);
  expect(standard.verify(signature, message, publicKey, { context })).toBe(false);
  expect(turbo44.verify(signature, message, publicKey)).toBe(false);

  const original = standard.keygen(seed);
  const originalSignature = standard.sign(message, original.secretKey, { context, extraEntropy: false });
  expect(standard.verify(originalSignature, message, original.publicKey, { context })).toBe(true);
  expect(turbo44.verify(originalSignature, message, original.publicKey, { context })).toBe(false);
});

test('Noble signing options and rejection behavior', () => {
  const { secretKey, publicKey } = turbo44.keygen();
  for (const ctx of [new Uint8Array(), context, new Uint8Array(255).fill(1)]) {
    const sig = turbo44.sign(message, secretKey, { context: ctx });
    expect(turbo44.verify(sig, message, publicKey, { context: ctx })).toBe(true);
    expect(turbo44.verify(sig, new Uint8Array(32), publicKey, { context: ctx })).toBe(false);
    sig[0]! ^= 1;
    expect(turbo44.verify(sig, message, publicKey, { context: ctx })).toBe(false);
  }
  expect(() => turbo44.sign(message, secretKey, { context: new Uint8Array(256) })).toThrow();
  expect(() => turbo44.sign(message, new Uint8Array(32))).toThrow();
});

test('growable views use the same frames as fixed inputs', () => {
  const { secretKey, publicKey } = turbo44.keygen(seed);
  const buffer = new SharedArrayBuffer(context.length + 1, { maxByteLength: 257 });
  const ctx = new Uint8Array(buffer, 1);
  ctx.set(context);
  const msg = new Uint8Array(new SharedArrayBuffer(message.length, { maxByteLength: 64 }));
  msg.set(message);
  const hash = Object.assign((input: Uint8Array) => {
    expect(input.buffer).toBeInstanceOf(ArrayBuffer);
    return sha512(input);
  }, sha512);

  for (const signer of [turbo44, turbo44.prehash(hash)]) {
    const expected = signer.sign(message, secretKey, { context, extraEntropy: false });
    expect(signer.sign(msg, secretKey, { context: ctx, extraEntropy: false })).toEqual(expected);
    expect(signer.verify(expected, msg, publicKey, { context: ctx })).toBe(true);
  }
  expect(new Uint8Array(ctx)).toEqual(context);
  expect(new Uint8Array(msg)).toEqual(message);
  buffer.grow(257);
  for (const signer of [turbo44, turbo44.prehash(hash)]) {
    expect(() => signer.sign(msg, secretKey, { context: ctx })).toThrow(RangeError);
    expect(() => signer.verify(new Uint8Array(2420), msg, publicKey, { context: ctx })).toThrow(RangeError);
  }
});

test('non-enumerable context and signing options survive normalization', () => {
  const { secretKey, publicKey } = turbo44.keygen(seed);
  const signing = Object.defineProperties({}, {
    context: { value: context },
    extraEntropy: { value: false },
  });
  const verifying = Object.defineProperty({}, 'context', { get: () => context });

  for (const signer of [turbo44, turbo44.prehash(sha512)]) {
    const expected = signer.sign(message, secretKey, { context, extraEntropy: false });
    expect(signer.sign(message, secretKey, signing)).toEqual(expected);
    expect(signer.verify(expected, message, publicKey, verifying)).toBe(true);
    const empty = signer.sign(message, secretKey);
    expect(signer.verify(empty, message, publicKey, verifying)).toBe(false);
  }
});

test('internal calls honor non-enumerable externalMu', () => {
  const { secretKey, publicKey } = turbo44.keygen(seed);
  const mu = new Uint8Array(64).fill(7);
  const opts = Object.defineProperty({}, 'externalMu', { value: true });
  const { internal } = turbo44;
  const signature = internal.sign(mu, secretKey, opts);
  expect(internal.verify(signature, mu, publicKey, { externalMu: true })).toBe(true);
  expect(internal.verify(signature, mu, publicKey, opts)).toBe(true);
  expect(internal.verify(signature, mu, publicKey)).toBe(false);
});

test('internal signing snapshots external mu and clears only the copy', () => {
  const { secretKey } = standard.keygen(seed);
  const mu = new Uint8Array(new SharedArrayBuffer(64)).fill(7);
  const expected = standard.internal.sign(mu, secretKey, { externalMu: true, extraEntropy: false });
  let snapshot: Uint8Array | undefined;
  const observed = wrapNoble({
    ...standard,
    internal: {
      ...standard.internal,
      sign(input, key, opts) {
        snapshot = input;
        expect(input.buffer).toBeInstanceOf(ArrayBuffer);
        return standard.internal.sign(input, key, opts);
      },
    },
  });
  let reads = 0;
  const opts = Object.defineProperty({ extraEntropy: false as const }, 'externalMu', {
    get() { reads++; return true; },
  });
  expect(observed.internal.sign(mu, secretKey, opts)).toEqual(expected);
  expect(reads).toBe(1);
  expect(snapshot).toEqual(new Uint8Array(64));
  expect(mu.every(byte => byte === 7)).toBe(true);
});

test('all verification paths pass Noble an owned public key', () => {
  expect.assertions(9);
  const { publicKey, secretKey } = standard.keygen(seed);
  const shared = new Uint8Array(new SharedArrayBuffer(publicKey.length));
  shared.set(publicKey);
  const observed = wrapNoble({
    ...standard,
    internal: {
      ...standard.internal,
      verify(sig, msg, key, opts) {
        expect(key.buffer).toBeInstanceOf(ArrayBuffer);
        expect(key).toEqual(publicKey);
        return standard.internal.verify(sig, msg, key, opts);
      },
    },
  });
  for (const signer of [observed, observed.prehash(sha512), observed.internal]) {
    expect(signer.verify(signer.sign(message, secretKey), message, shared)).toBe(true);
  }
});

test('verification clears only its formatted copy on success, rejection and throw', () => {
  // Retain the actual frames passed to Noble instead of relying on allocator reuse.
  const frames: Uint8Array[] = [];
  const observed = wrapNoble({
    ...turbo44,
    internal: {
      ...turbo44.internal,
      verify(sig, frame, pk, opts) {
        frames.push(frame);
        return turbo44.internal.verify(sig, frame, pk, opts);
      },
    },
  });
  const { secretKey, publicKey } = observed.keygen(seed);
  const msg = message.slice();
  const opts = { context: context.slice() };
  for (const signer of [observed, observed.prehash(sha512)]) {
    const sig = signer.sign(msg, secretKey, opts);
    expect(signer.verify(sig, msg, publicKey, opts)).toBe(true);
    sig[0]! ^= 1;
    expect(signer.verify(sig, msg, publicKey, opts)).toBe(false);
    expect(() => signer.verify(sig.subarray(1), msg, publicKey, opts)).toThrow(RangeError);
  }
  expect(frames).toHaveLength(6);
  for (const frame of frames) expect(frame).toEqual(new Uint8Array(frame.length));
  expect(msg).toEqual(message);
  expect(opts.context).toEqual(context);
});
