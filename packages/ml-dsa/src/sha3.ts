import { _keccakP1600BI as keccakP } from '@noble/hashes/sha3.js';

// Noble ML-DSA supplies SHAKE's rates and domain 0x1f. TurboSHAKE uses Keccak-p[1600,12].
export function _keccakP1600BI(state: Int32Array, scratch: Int32Array): void {
  keccakP(state, scratch, 12);
}
