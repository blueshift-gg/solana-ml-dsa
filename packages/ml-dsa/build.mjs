import { rmSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { build } from 'esbuild';

process.chdir(import.meta.dirname);
const clean = () => rmSync('dist', { recursive: true, force: true });
clean();

const { metafile } = await build({
  metafile: true,
  entryPoints: ['src/turboshake.ts'],
  outdir: 'dist',
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  banner: { js: '/*! Copyright (c) 2024 Paul Miller (https://paulmillr.com). MIT License. */' },
  plugins: [{
    name: 'turboshake',
    setup(build) {
      // Only redirect Noble's ML-DSA bundle. The adapter imports the original permutation.
      build.onResolve({ filter: /^@noble\/hashes\/sha3\.js$/ }, ({ importer }) => {
        if (basename(importer) === '_hashes.js') return { path: resolve('src/sha3.ts') };
      });
    },
  }],
  external: ['@noble/hashes/*'],
});

if (!metafile.inputs['src/sha3.ts']) {
  clean();
  throw new Error('Noble bypassed the TurboSHAKE adapter');
}
