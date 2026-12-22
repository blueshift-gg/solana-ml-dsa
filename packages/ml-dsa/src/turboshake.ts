// The build substitutes TurboSHAKE128/256 (domain 0x1f) in Noble's ML-DSA.
import * as noble from '@noble/post-quantum/ml-dsa.js';
import { withVerifyCleanup } from './verify.js';

export const ml_dsa44_turboshake = withVerifyCleanup(noble.ml_dsa44);
