// The build substitutes TurboSHAKE128/256 (domain 0x1f) in Noble's ML-DSA.
import * as noble from '@noble/post-quantum/ml-dsa.js';
import { wrapNoble } from './noble.js';

export const ml_dsa44_turboshake = wrapNoble(noble.ml_dsa44);
