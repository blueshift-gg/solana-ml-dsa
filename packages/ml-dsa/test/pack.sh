#!/usr/bin/env bash
# Run from the repository root after bun run test. Keep the consumer outside the workspace.
set -euo pipefail
out=${1:?expected an output directory}
root=$PWD
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT

name=$(cd packages/ml-dsa && npm pack --ignore-scripts --silent --pack-destination "$out")
mv "$out/$name" "$out/signer.tgz"
cd "$consumer"
echo '{"private":true}' > package.json
npm install --ignore-scripts --no-audit --no-fund "$out/signer.tgz"

# Include the type declarations and both legacy entry points in the package check.
for file in turboshake.{js,d.ts} dist/turboshake.{js,d.ts}; do
  cmp "$root/packages/ml-dsa/$file" "node_modules/@blueshift-gg/solana-ml-dsa/$file"
done
node --input-type=module - "$root/tests/fixtures" <<'JS'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as turbo from '@blueshift-gg/solana-ml-dsa/turboshake';

const message = new Uint8Array(32).fill(7);
const context = new TextEncoder().encode('solana-ml-dsa');
assert(!('ml_dsa44' in turbo));
const signer = turbo.ml_dsa44_turboshake;
const { publicKey, secretKey } = signer.keygen(new Uint8Array(32).fill(42));
const signature = signer.sign(message, secretKey, { context, extraEntropy: false });
const base = `${process.argv[2]}/turbo`;
assert(readFileSync(base + '.pk').equals(publicKey), 'TurboSHAKE-44 key mismatch');
assert(readFileSync(base + '.sig').equals(signature), 'TurboSHAKE-44 signature mismatch');
assert(signer.verify(signature, message, publicKey, { context }));
JS
