import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import * as turbo from '@blueshift-gg/solana-ml-dsa/turboshake';
import * as noble from '@noble/post-quantum/ml-dsa.js';

const { ml_dsa44 } = turbo;

const seed = new Uint8Array(32).fill(42);
const message = new Uint8Array(32).fill(7);
const context = new TextEncoder().encode('solana-ml-dsa');

const fixture = (name: string) =>
  new Uint8Array(readFileSync(new URL(`../../../tests/fixtures/${name}`, import.meta.url)));

for (const set of ['44', '65', '87'] as const) {
  test(`ML-DSA-${set} matches the TurboSHAKE fixtures verified by Rust and SBPF`, () => {
    const signer = turbo[`ml_dsa${set}`];
    const standard = noble[`ml_dsa${set}`];
    const { publicKey, secretKey } = signer.keygen(seed);
    const signature = signer.sign(message, secretKey, { context, extraEntropy: false });
    expect(publicKey).toEqual(fixture(`turbo${set}.pk`));
    expect(signature).toEqual(fixture(`turbo${set}.sig`));
    expect(signer.getPublicKey(secretKey)).toEqual(publicKey);
    expect(signer.verify(signature, message, publicKey, { context })).toBe(true);
    expect(standard.verify(signature, message, publicKey, { context })).toBe(false);
    expect(signer.verify(signature, message, publicKey)).toBe(false);

    const original = standard.keygen(seed);
    const originalSignature = standard.sign(message, original.secretKey, { context, extraEntropy: false });
    expect(standard.verify(originalSignature, message, original.publicKey, { context })).toBe(true);
    expect(signer.verify(originalSignature, message, original.publicKey, { context })).toBe(false);
  });
}

test('Noble signing options and rejection behavior', () => {
  const { secretKey, publicKey } = ml_dsa44.keygen();
  for (const ctx of [new Uint8Array(), context, new Uint8Array(255).fill(1)]) {
    const sig = ml_dsa44.sign(message, secretKey, { context: ctx });
    expect(ml_dsa44.verify(sig, message, publicKey, { context: ctx })).toBe(true);
    expect(ml_dsa44.verify(sig, new Uint8Array(32), publicKey, { context: ctx })).toBe(false);
    sig[0]! ^= 1;
    expect(ml_dsa44.verify(sig, message, publicKey, { context: ctx })).toBe(false);
  }
  expect(() => ml_dsa44.sign(message, secretKey, { context: new Uint8Array(256) })).toThrow();
  expect(() => ml_dsa44.sign(message, new Uint8Array(32))).toThrow();
});
