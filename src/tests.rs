//! Defining properties of every transcribed or derived constant, and the
//! reference arithmetic each departure from PQClean is pinned against.

use crate::ntt::{PLANTARD, ZETAS};
use crate::params::*;
use crate::reduce::{QINV64, plantard};
use crate::rounding::w1_coefficient;
use crate::scheme::*;
use crate::verify::{INVNTT_SCALE, PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey};

/// PQClean `montgomery_reduce`, the reference the Plantard pins compare
/// against. The `(uint64_t)a * QINV` truncation to `int32_t` is spelled
/// out as `as u32 as i32`.
fn montgomery_reduce(a: i64) -> i64 {
    let t = (a as u64).wrapping_mul(QINV as u64) as u32 as i32;
    (a - (t as i64) * Q) >> 32
}

fn modpow(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut acc = 1u64;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * base % m;
        }
        base = base * base % m;
        exp >>= 1;
    }
    acc
}

fn centred(x: i64) -> i64 {
    let q = Q;
    let r = x.rem_euclid(q);
    if r > q / 2 { r - q } else { r }
}

#[test]
fn q_is_prime_of_the_stated_form() {
    assert_eq!(Q, (1 << 23) - (1 << 13) + 1);
    let q = Q as u64;
    let mut d = 2;
    while d * d <= q {
        assert_ne!(q % d, 0, "Q divisible by {d}");
        d += 1;
    }
}

#[test]
fn root_of_unity_has_order_512() {
    let q = Q as u64;
    assert_eq!(modpow(ROOT_OF_UNITY as u64, 512, q), 1);
    assert_ne!(modpow(ROOT_OF_UNITY as u64, 256, q), 1);
}

#[test]
fn zetas_are_montgomery_root_powers_in_bit_reversed_order() {
    let q = Q as u64;
    let mont = modpow(2, 32, q);
    assert_eq!(ZETAS[0], 0, "index 0 is unused");
    for (i, &z) in ZETAS.iter().enumerate().skip(1) {
        let brv = (i as u8).reverse_bits() as u64;
        let expected = modpow(ROOT_OF_UNITY as u64, brv, q) * mont % q;
        assert_eq!(z.rem_euclid(q as i64) as u64, expected, "zetas[{i}]");
        assert!(z.unsigned_abs() < Q as u64, "zetas[{i}] not centred");
    }
}

#[test]
fn montgomery_constants() {
    assert_eq!(
        (Q as u32).wrapping_mul(QINV as u32),
        1,
        "QINV·Q ≡ 1 mod 2^32"
    );
    assert_eq!(MONT, centred(1i64 << 32), "MONT ≡ 2^32 mod Q, centred");
    // The inverse transform's scaling constant satisfies f·256 ≡ 2^64 (mod Q).
    let q = Q as u64;
    assert_eq!(INVNTT_SCALE as u64 * 256 % q, modpow(2, 64, q));
}

/// FIPS 204 Table 1 for `S`: `η` and `λ`, the two inputs the type does not
/// carry, then every derived value and length against them.
fn table_1<S: Scheme>(eta: i64, lambda: usize) {
    assert_eq!(S::BETA, S::TAU as i64 * eta, "β = τ·η");
    assert_eq!(S::C_TILDE_BYTES, lambda / 4, "c̃ is 2λ bits");
    assert_eq!((Q - 1) % (2 * S::GAMMA2), 0);
    assert!(S::K <= MAX_K && S::L <= MAX_L);
    // `rows` compares c̃ with the sponge's first output lanes.
    assert!(S::C_TILDE_BYTES % 8 == 0 && S::C_TILDE_BYTES <= solana_shake::SHAKE256_RATE);
    assert!(w1_bytes::<S>() <= MAX_W1_BYTES);
    // §7.2: t1 has bitlen(q − 1) − d = 10 bits per coefficient.
    assert_eq!(POLYT1_PACKEDBYTES, 32 * (23 - D as usize));
    assert_eq!(
        VerifyingKey::<S>::BYTE_LEN,
        SEEDBYTES + S::K * POLYT1_PACKEDBYTES
    );
    assert_eq!(
        Signature::<S>::BYTE_LEN,
        S::C_TILDE_BYTES + S::L * z_bytes::<S>() + hint_bytes::<S>()
    );
    // The prepared key is its k(ℓ + 1) polynomials, then `tr`.
    assert_eq!(
        PreparedVerifyingKey::<S>::PUBLIC_KEY_HASH_OFFSET,
        S::K * (S::L + 1) * size_of::<PreparedPoly>()
    );
    assert_eq!(
        PreparedVerifyingKey::<S>::BYTE_LEN,
        PreparedVerifyingKey::<S>::PUBLIC_KEY_HASH_OFFSET + TRBYTES
    );
}

#[test]
fn parameters_are_fips_204_table_1() {
    type A = MlDsa44;
    type B = MlDsa65;
    type C = MlDsa87;
    assert_eq!((A::K, A::L, A::TAU, A::OMEGA), (4, 4, 39, 80));
    assert_eq!((B::K, B::L, B::TAU, B::OMEGA), (6, 5, 49, 55));
    assert_eq!((C::K, C::L, C::TAU, C::OMEGA), (8, 7, 60, 75));
    assert_eq!((A::GAMMA1, A::GAMMA2), (1 << 17, (Q - 1) / 88));
    assert_eq!((B::GAMMA1, B::GAMMA2), (1 << 19, (Q - 1) / 32));
    assert_eq!((C::GAMMA1, C::GAMMA2), (1 << 19, (Q - 1) / 32));
    table_1::<A>(2, 128);
    table_1::<B>(4, 192);
    table_1::<C>(2, 256);
    assert_eq!((z_bits::<A>(), w1_bits::<A>()), (18, 6));
    assert_eq!((z_bits::<B>(), w1_bits::<B>()), (20, 4));
    assert_eq!((z_bits::<C>(), w1_bits::<C>()), (20, 4));
}

#[test]
fn lengths_match_fips204() {
    use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
    assert_eq!(VerifyingKey::<MlDsa44>::BYTE_LEN, ml_dsa_44::PK_LEN);
    assert_eq!(VerifyingKey::<MlDsa65>::BYTE_LEN, ml_dsa_65::PK_LEN);
    assert_eq!(VerifyingKey::<MlDsa87>::BYTE_LEN, ml_dsa_87::PK_LEN);
    assert_eq!(Signature::<MlDsa44>::BYTE_LEN, ml_dsa_44::SIG_LEN);
    assert_eq!(Signature::<MlDsa65>::BYTE_LEN, ml_dsa_65::SIG_LEN);
    assert_eq!(Signature::<MlDsa87>::BYTE_LEN, ml_dsa_87::SIG_LEN);
    // The hash choice changes no length.
    assert_eq!(
        PreparedVerifyingKey::<TurboMlDsa87>::BYTE_LEN,
        PreparedVerifyingKey::<MlDsa87>::BYTE_LEN
    );
}

/// FIPS 204 Algorithm 36, `Decompose`, in integers.
fn decompose_reference(r: i64, gamma2: i64) -> (i64, i64) {
    let q = Q;
    let alpha = 2 * gamma2;
    let r_plus = r.rem_euclid(q);
    // r0 = r+ mod± α, in (−α/2, α/2].
    let mut r0 = r_plus.rem_euclid(alpha);
    if r0 > alpha / 2 {
        r0 -= alpha;
    }
    if r_plus - r0 == q - 1 {
        (0, r0 - 1)
    } else {
        ((r_plus - r0) / alpha, r0)
    }
}

/// FIPS 204 Algorithm 40 on top of Algorithm 36.
fn use_hint_reference(h: bool, r: i64, gamma2: i64) -> i64 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose_reference(r, gamma2);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

fn w1_exhaustive<S: Scheme>() {
    for a in 0..Q {
        for h in [false, true] {
            assert_eq!(
                w1_coefficient::<S>(a, h),
                use_hint_reference(h, a, S::GAMMA2),
                "γ2 = {}, a = {a}, h = {h}",
                S::GAMMA2
            );
        }
    }
}

#[test]
fn w1_coefficient_matches_the_standard_on_every_representative() {
    w1_exhaustive::<MlDsa44>();
    w1_exhaustive::<MlDsa65>();
    w1_exhaustive::<MlDsa87>();
}

#[test]
fn norm_check_matches_absolute_value() {
    fn check<S: Scheme>() {
        let bound = S::GAMMA1 - S::BETA;
        for a in -2 * S::GAMMA1..=2 * S::GAMMA1 {
            assert_eq!(
                crate::poly::norm_at_least(a, bound),
                a.abs() >= bound,
                "a = {a}"
            );
        }
    }
    check::<MlDsa44>();
    check::<MlDsa65>();
    check::<MlDsa87>();
}

fn xorshift(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

#[test]
fn qinv64_inverts_q_modulo_2_64() {
    assert_eq!((Q as u64).wrapping_mul(QINV64), 1);
}

/// Every Plantard twiddle is congruent to the reference's Montgomery
/// twiddle product over the whole admitted input range, and lands in the
/// theorem's output range `[−(q+1)/2, q/2)`, i.e. up to `(q−1)/2` inclusive.
#[test]
fn plantard_twiddles_match_montgomery_twiddles() {
    let bound = Q << 8;
    let mut x = 0x0123_4567_89ab_cdefu64;
    for k in 1..N {
        for i in 0..2000 {
            let a = match i {
                0 => -bound,
                1 => bound,
                2 => 0,
                _ => (xorshift(&mut x) % (2 * bound as u64 + 1)) as i64 - bound,
            };
            let ours = plantard(a, PLANTARD[k]);
            let reference = montgomery_reduce(ZETAS[k] * a);
            assert_eq!((ours - reference).rem_euclid(Q), 0, "k = {k}, a = {a}");
            assert!(
                (-(Q + 1) / 2..=(Q - 1) / 2).contains(&ours),
                "k = {k}, a = {a}: {ours}"
            );
            let neg = plantard(a, PLANTARD[k].wrapping_neg());
            let reference = montgomery_reduce(-ZETAS[k] * a);
            assert_eq!(
                (neg - reference).rem_euclid(Q),
                0,
                "negated k = {k}, a = {a}"
            );
        }
    }
}

/// The Plantard reduction of a 64-bit accumulator is `c · (−2^-64) mod Q`
/// in range, over the accumulator's admitted range.
#[test]
fn plantard_reduction_is_congruent() {
    let bound = ((Q as i128) * (Q as i128)) << 16;
    let mut x = 0x2545_f491_4f6c_dd1du64;
    for i in 0..200_000 {
        let c: i128 = match i {
            0 => -bound,
            1 => bound,
            _ => ((xorshift(&mut x) as u128) % (2 * bound as u128 + 1)) as i128 - bound,
        };
        let c = c as i64;
        let r = plantard(c, QINV64);
        // r · (−2^64) ≡ c (mod Q)
        let lhs = (r as i128 * -(1i128 << 64)).rem_euclid(Q as i128);
        assert_eq!(lhs, (c as i128).rem_euclid(Q as i128), "c = {c}");
        assert!((-(Q + 1) / 2..=(Q - 1) / 2).contains(&r), "c = {c}: {r}");
    }
}

/// FIPS 204 Algorithm 41 / PQClean `ntt`, the loop the unrolled transform
/// was written out from.
fn ntt_reference(a: &mut [i64; N]) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS[k];
            for j in start..start + len {
                let t = montgomery_reduce(zeta * a[j + len]);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 204 Algorithm 42 / PQClean `invntt_tomont`.
fn invntt_reference(a: &mut [i64; N]) {
    let mut k = 256;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -ZETAS[k];
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce(zeta * a[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for v in a.iter_mut() {
        *v = montgomery_reduce(41978 * *v);
    }
}

/// The unrolled transforms agree with the looped reference (FIPS 204
/// Algorithms 41 and 42) coefficient by coefficient modulo Q, and their
/// outputs respect the bounds the verifier relies on. Both are linear
/// modulo Q, so agreeing on the 256 unit inputs is agreeing on every input;
/// the random inputs then exercise the bounds.
#[test]
fn unrolled_transforms_are_congruent_to_the_reference_loops() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..N + 200 {
        let unit = |a: &mut [i64; N]| {
            if i < N {
                *a = [0; N];
                a[i] = 1;
            }
        };
        let mut a = [0i64; N];
        for v in a.iter_mut() {
            *v = (xorshift(&mut x) % (1 << 20)) as i64 - (1 << 19);
        }
        unit(&mut a);
        let mut u = a;
        let mut r = a;
        crate::ntt::ntt(&mut u);
        ntt_reference(&mut r);
        for k in 0..N {
            assert_eq!((u[k] - r[k]).rem_euclid(Q), 0, "forward, k = {k}");
            assert!(u[k].abs() < 1 << 27, "forward bound, k = {k}");
        }
        // Inverse inputs below Q in absolute value, the transform's contract.
        let mut a = [0i64; N];
        for v in a.iter_mut() {
            *v = (xorshift(&mut x) % (2 * Q as u64 - 1)) as i64 - (Q - 1);
        }
        unit(&mut a);
        let mut u = a;
        let mut r = a;
        crate::ntt::invntt(&mut u);
        for v in u.iter_mut() {
            *v = montgomery_reduce(INVNTT_SCALE * *v);
        }
        invntt_reference(&mut r);
        for k in 0..N {
            assert_eq!((u[k] - r[k]).rem_euclid(Q), 0, "inverse, k = {k}");
        }
    }
}

/// Interval arithmetic over the reference schedule (the written-out
/// transforms perform the same butterflies, in an order that changes no
/// value): every Plantard input must lie within `±Q·2^8`, the inverse
/// output within `reduce32`'s domain, and the row accumulator within the
/// Plantard reduction's `Q^2·2^16`, for every signature encoding, valid or
/// not.
#[test]
fn every_bound_the_arithmetic_relies_on_holds() {
    const PLANTARD_IN: i64 = Q << 8;
    const PLANTARD_OUT: (i64, i64) = (-(Q + 1) / 2, (Q - 1) / 2);
    const REDUCE32_IN: i64 = (1 << 31) - (1 << 22) - 1;
    type Interval = (i64, i64);

    fn forward(mut a: [Interval; N]) -> [Interval; N] {
        let mut len = 128;
        while len > 0 {
            let mut start = 0;
            while start < N {
                for j in start..start + len {
                    let (lo, hi) = a[j + len];
                    assert!(
                        -PLANTARD_IN <= lo && hi <= PLANTARD_IN,
                        "forward len {len} j {j}"
                    );
                    let t = PLANTARD_OUT;
                    a[j + len] = (a[j].0 - t.1, a[j].1 - t.0);
                    a[j] = (a[j].0 + t.0, a[j].1 + t.1);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        a
    }

    fn inverse(mut a: [Interval; N]) -> [Interval; N] {
        let mut len = 1;
        while len < N {
            let mut start = 0;
            while start < N {
                for j in start..start + len {
                    let (t, u) = (a[j], a[j + len]);
                    let diff = (t.0 - u.1, t.1 - u.0);
                    assert!(
                        -PLANTARD_IN <= diff.0 && diff.1 <= PLANTARD_IN,
                        "inverse len {len} j {j}: {diff:?}"
                    );
                    a[j] = (t.0 + u.0, t.1 + u.1);
                    a[j + len] = PLANTARD_OUT;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        a
    }

    fn max(a: [Interval; N]) -> i64 {
        a.iter()
            .map(|&(lo, hi)| lo.abs().max(hi.abs()))
            .max()
            .unwrap()
    }

    // c from SampleInBall.
    let c_max = max(forward([(-1, 1); N]));
    fn row<S: Scheme>(c_max: i64) {
        // z from any field of the set's width.
        let z = (S::GAMMA1 - (1 << z_bits::<S>()) + 1, S::GAMMA1);
        let z_max = max(forward([z; N]));
        // The prepared key's words at any 32-bit value, not only below Q:
        // bytes read from an account are never out of the arithmetic's range.
        let acc_max =
            S::L as i128 * u32::MAX as i128 * z_max as i128 + u32::MAX as i128 * c_max as i128;
        assert!(
            acc_max <= ((Q as i128) * (Q as i128)) << 16,
            "ℓ = {}: row accumulator {acc_max}",
            S::L
        );
    }
    row::<MlDsa44>(c_max);
    row::<MlDsa65>(c_max);
    row::<MlDsa87>(c_max);

    let w = inverse([PLANTARD_OUT; N]);
    for (k, &(lo, hi)) in w.iter().enumerate() {
        assert!(
            -REDUCE32_IN <= lo && hi <= REDUCE32_IN,
            "inverse output {k}: ({lo}, {hi})"
        );
    }
}

/// Plantard over its whole admitted input range, for the twiddle constant
/// of largest magnitude and for the reduction constant. Slow; run with
/// `cargo test --release -- --ignored`.
#[test]
#[ignore]
fn plantard_exhaustive_on_extreme_constants() {
    let bound = Q << 8;
    let k = (1..N)
        .max_by_key(|&k| (PLANTARD[k] as i64).unsigned_abs())
        .unwrap();
    let mut a = -bound;
    while a <= bound {
        let r = plantard(a, PLANTARD[k]);
        assert!(
            (-(Q + 1) / 2..=(Q - 1) / 2).contains(&r),
            "twiddle a = {a}: {r}"
        );
        assert_eq!(
            r.rem_euclid(Q),
            montgomery_reduce(ZETAS[k] * a).rem_euclid(Q),
            "twiddle a = {a}"
        );
        let r = plantard(a, QINV64);
        assert!(
            (-(Q + 1) / 2..=(Q - 1) / 2).contains(&r),
            "reduction a = {a}: {r}"
        );
        // r · (−2^64) ≡ a (mod Q)
        let lhs = (r as i128 * -(1i128 << 64)).rem_euclid(Q as i128);
        assert_eq!(lhs, (a as i128).rem_euclid(Q as i128), "reduction a = {a}");
        a += 1;
    }
}

/// The table-scaling constant multiplies by `−f` modulo Q over the inputs
/// registration feeds it.
#[test]
fn table_scaling_constant_multiplies_by_minus_f() {
    let m = crate::reduce::plantard_constant(-INVNTT_SCALE);
    let mut x = 0x1234_5678_9abc_def1u64;
    for i in 0..200_000 {
        let a = match i {
            0 => 0,
            1 => Q - 1,
            2 => -(1 << 26),
            3 => 1 << 26,
            _ => (xorshift(&mut x) % (1u64 << 27)) as i64 - (1 << 26),
        };
        let r = crate::reduce::caddq(plantard(a, m));
        let expected = (a as i128 * -(INVNTT_SCALE as i128)).rem_euclid(Q as i128) as i64;
        assert_eq!(r, expected, "a = {a}");
    }
}

mod exact;
