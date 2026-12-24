//! Defining properties of every transcribed or derived constant, and the
//! reference arithmetic each departure from PQClean is pinned against.

use crate::ml_dsa_44::{INVNTT_SCALE, PreparedPoly, PreparedVerifyingKey};
use crate::ntt::PLANTARD;
use crate::params::*;
use crate::reduce::{
    PlantardConst, QINV64, canonicalize_invntt, plantard_reduce, pow_mod, reduce32,
};
use crate::rounding::w1_coefficient;

/// `2^32 mod q`, centred (PQClean `reduce.h`).
const MONT: i64 = -4_186_625;
/// `q^-1 mod 2^32` (PQClean `reduce.h`).
const QINV: i64 = 58_728_449;

/// The range of every Plantard output.
const PLANTARD_OUT: core::ops::RangeInclusive<i64> = -(Q + 1) / 2..=(Q - 1) / 2;

/// `ζ^brv8(k) · 2^32 mod Q`, centred, PQClean `ntt.c`; index 0 unused.
const ZETAS: [i64; N] = [
    0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251,
    -2091905, 3119733, -2884855, 3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488,
    -1119584, 2619752, -2108549, -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497,
    280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439, -3861115,
    -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
    -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043, 3900724,
    -2556880, 2071892, -2797779, -3930395, -1528703, -3677745, -3041255, -1452451, 3475950,
    2176455, -1585221, -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
    3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047, -671102, -1228525,
    -22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992,
    44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969,
    -1316856, 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669,
    -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961, 2091667, 3407706, 2316500,
    3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439, -1235728, 3513181, -3520352,
    -3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491, -1613174, -43260,
    -522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838, 342297,
    286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044, 2842341, 2691481, -2590150,
    1265009, 4055324, 1247620, 2486353, 1595974, -3767016, 1250494, 2635921, -3548272, -2994039,
    1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115,
    -1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412,
    -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455,
    -164721, 1957272, 3369112, 185531, -1207385, -3183426, 162844, 1616392, 3014001, 810149,
    1652634, -3694233, -1799107, -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735,
    472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893, -2939036,
    -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306,
    -1362209, 3937738, 1400424, -846154, 1976782,
];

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
        assert!(z.abs() <= Q / 2, "zetas[{i}] not centred");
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

#[test]
fn derived_parameters_and_sizes() {
    assert_eq!(GAMMA2, 95_232);
    assert_eq!((Q - 1) % 88, 0);
    assert_eq!(BETA, 78);
    assert_eq!(GAMMA1, 1 << 17);
    assert_eq!((Q - 1) / (2 * GAMMA2), 44, "w1 coefficients lie in [0, 43]");
    // bitlen(Q − 1) − D = 23 − 13 = 10 bits per t1 coefficient.
    assert_eq!(POLYT1_PACKEDBYTES, 32 * (23 - D as usize));
    // bitlen(γ1 − 1) + 1 = 18 bits per z coefficient.
    assert_eq!(POLYZ_PACKEDBYTES, 32 * 18);
    // 6 bits per w1 coefficient.
    assert_eq!(POLYW1_PACKEDBYTES, 32 * 6);
    assert_eq!(PUBLIC_KEY_LEN, 1312);
    assert_eq!(SIGNATURE_LEN, 2420);
    assert_eq!(CTILDEBYTES, 2 * 128 / 8, "2λ bits");
    assert_eq!(POLYVECH_PACKEDBYTES, OMEGA + K);
}

/// FIPS 204 Algorithm 36, `Decompose`, in integers.
fn decompose_reference(r: i64) -> (i64, i64) {
    let q = Q;
    let alpha = 2 * GAMMA2;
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
fn use_hint_reference(h: bool, r: i64) -> i64 {
    let m = (Q - 1) / (2 * GAMMA2);
    let (r1, r0) = decompose_reference(r);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) => (r1 + 1).rem_euclid(m),
        (true, false) => (r1 - 1).rem_euclid(m),
    }
}

#[test]
fn w1_coefficient_matches_the_standard_on_every_representative() {
    for a in 0..Q {
        assert_eq!(
            w1_coefficient(a, false),
            use_hint_reference(false, a),
            "a = {a}, h = 0"
        );
        assert_eq!(
            w1_coefficient(a, true),
            use_hint_reference(true, a),
            "a = {a}, h = 1"
        );
    }
}

#[test]
fn norm_check_matches_absolute_value() {
    let bound = GAMMA1 - BETA;
    for a in -(1 << 18)..=(1 << 18) {
        assert_eq!(
            crate::poly::norm_at_least(a, bound),
            a.abs() >= bound,
            "a = {a}"
        );
    }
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
            let ours = PLANTARD[k].mul(a);
            let reference = montgomery_reduce(ZETAS[k] * a);
            assert_eq!((ours - reference).rem_euclid(Q), 0, "k = {k}, a = {a}");
            assert!(PLANTARD_OUT.contains(&ours), "k = {k}, a = {a}: {ours}");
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
        let r = plantard_reduce(c);
        // r · (−2^64) ≡ c (mod Q)
        let lhs = (r as i128 * -(1i128 << 64)).rem_euclid(Q as i128);
        assert_eq!(lhs, (c as i128).rem_euclid(Q as i128), "c = {c}");
        assert!(PLANTARD_OUT.contains(&r), "c = {c}: {r}");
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
        *v = montgomery_reduce(INVNTT_SCALE * *v);
    }
}

/// The unrolled transforms agree with the looped reference (FIPS 204
/// Algorithms 41 and 42) coefficient by coefficient modulo Q, and their
/// outputs respect the bounds the verifier relies on. Both are linear
/// modulo Q, so agreeing on the 256 unit inputs is agreeing on every input;
/// the others exercise the bounds: every coefficient at one end of the input
/// range, coefficients at either end, and coefficients anywhere between.
#[test]
fn unrolled_transforms_are_congruent_to_the_reference_loops() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut input = |case: usize, lo: i64, hi: i64| -> [i64; N] {
        core::array::from_fn(|k| match case {
            _ if case < N => (k == case) as i64,
            N => lo,
            _ if case == N + 1 => hi,
            _ if case < N + 100 => [lo, hi][(xorshift(&mut x) >> 63) as usize],
            _ => lo + (xorshift(&mut x) % (hi - lo + 1) as u64) as i64,
        })
    };
    for case in 0..N + 200 {
        // From the least `z` coefficient to the largest `t1 · 2^d`.
        let a = input(case, 1 - GAMMA1, Q - 1);
        let (mut u, mut r) = (a, a);
        crate::ntt::ntt(&mut u);
        ntt_reference(&mut r);
        for k in 0..N {
            assert_eq!((u[k] - r[k]).rem_euclid(Q), 0, "forward, k = {k}");
            assert!(u[k].abs() < 1 << 26, "forward bound, k = {k}");
        }
        let a = input(case, *PLANTARD_OUT.start(), *PLANTARD_OUT.end());
        let (mut u, mut r) = (a, a);
        crate::ntt::invntt(&mut u);
        invntt_reference(&mut r);
        for k in 0..N {
            assert!(u[k].abs() <= 128 * (Q + 1), "inverse bound, k = {k}");
            let scaled = montgomery_reduce(INVNTT_SCALE * u[k]);
            assert_eq!((scaled - r[k]).rem_euclid(Q), 0, "inverse, k = {k}");
        }
        if case == N {
            assert_eq!(u[0], -128 * (Q + 1), "the inverse bound is attained");
        }
    }
}

/// `reduce32` rounds `a / 2^23`, so its result is extreme at the two ends of
/// each rounding interval: checking both ends of every interval in the
/// domain checks the stated range, which is attained.
#[test]
fn reduce32_range_is_tight() {
    let (mut min, mut max) = (0, 0);
    for t in -256..=255i64 {
        let lo = ((t << 23) - (1 << 22)).max(-1 << 31);
        let hi = (t << 23) + (1 << 22) - 1;
        for a in [lo, hi] {
            let r = reduce32(a);
            assert_eq!((r - a).rem_euclid(Q), 0, "a = {a}");
            assert_eq!(canonicalize_invntt(a), a.rem_euclid(Q), "a = {a}");
            (min, max) = (min.min(r), max.max(r));
        }
    }
    assert_eq!((min, max), (-6_283_009, 6_283_008));
}

/// Interval arithmetic over the reference schedule (the written-out
/// transforms perform the same butterflies, in an order that changes no
/// value): every Plantard input must lie within `±Q·2^8`, the inverse
/// output below `2^30`, and the row accumulator within the Plantard
/// reduction's `Q^2·2^16`, for every signature encoding, valid or
/// not.
#[test]
fn every_bound_the_arithmetic_relies_on_holds() {
    const PLANTARD_IN: i64 = Q << 8;
    const OUT: (i64, i64) = (*PLANTARD_OUT.start(), *PLANTARD_OUT.end());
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
                    let t = OUT;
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
                    let diff = (u.0 - t.1, u.1 - t.0);
                    assert!(
                        -PLANTARD_IN <= diff.0 && diff.1 <= PLANTARD_IN,
                        "inverse len {len} j {j}: {diff:?}"
                    );
                    a[j] = (t.0 + u.0, t.1 + u.1);
                    a[j + len] = OUT;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        a
    }

    fn magnitude(a: &[Interval; N]) -> i64 {
        a.iter()
            .map(|&(lo, hi)| lo.abs().max(hi.abs()))
            .max()
            .unwrap()
    }

    // z from any 18-bit encoding, c from SampleInBall, t1 · 2^d from any
    // 10-bit encoding.
    let z_max = magnitude(&forward([(GAMMA1 - (1 << 18) + 1, GAMMA1); N]));
    let c_max = magnitude(&forward([(-1, 1); N]));
    let t1_max = magnitude(&forward([(0, ((1 << 10) - 1) << D); N]));
    assert!(z_max < 1 << 26, "z_hat {z_max}");
    assert!(c_max < 1 << 25, "c_hat {c_max}");
    assert!(t1_max < 1 << 26, "t1_hat {t1_max}");
    let row_max = L as i64 * (Q - 1) * z_max + c_max * t1_max;
    assert!(row_max < 1 << 52, "raw-key row {row_max}");
    // The prepared key's words at any 32-bit value, not only below Q: bytes
    // read from an account are never out of the arithmetic's range.
    let acc_max = 4 * u32::MAX as i128 * z_max as i128 + u32::MAX as i128 * c_max as i128;
    assert!(acc_max <= i64::MAX as i128);
    assert!(
        acc_max <= ((Q as i128) * (Q as i128)) << 16,
        "row accumulator {acc_max}"
    );

    // Within `reduce32`'s domain on both sides.
    assert_eq!(magnitude(&inverse([OUT; N])), 128 * (Q + 1));
    const { assert!(128 * (Q + 1) < 1 << 30) };
}

/// Plantard over its whole admitted input range, for the twiddle whose
/// centred operand `b ≡ −ζ · 2^64` is largest and for the reduction constant. Slow; run with
/// `cargo +stable test --release --lib plantard_exhaustive_on_extreme_constants -- --ignored`.
#[test]
#[ignore]
fn plantard_exhaustive_on_extreme_constants() {
    let bound = Q << 8;
    let k = (1..N)
        .max_by_key(|&k| {
            let zeta = pow_mod(ROOT_OF_UNITY, (k as u8).reverse_bits());
            centred(-zeta * centred(MONT * MONT)).abs()
        })
        .unwrap();
    let mut a = -bound;
    while a <= bound {
        let r = PLANTARD[k].mul(a);
        assert!(PLANTARD_OUT.contains(&r), "twiddle a = {a}: {r}");
        assert_eq!(
            r.rem_euclid(Q),
            montgomery_reduce(ZETAS[k] * a).rem_euclid(Q),
            "twiddle a = {a}"
        );
        let r = plantard_reduce(a);
        assert!(PLANTARD_OUT.contains(&r), "reduction a = {a}: {r}");
        // r · (−2^64) ≡ a (mod Q)
        let lhs = (r as i128 * -(1i128 << 64)).rem_euclid(Q as i128);
        assert_eq!(lhs, (a as i128).rem_euclid(Q as i128), "reduction a = {a}");
        a += 1;
    }
}

/// The table-scaling constant multiplies by `−f` modulo Q over the inputs
/// preparation feeds it.
#[test]
fn table_scaling_constant_multiplies_by_minus_f() {
    let m = PlantardConst::for_factor(-INVNTT_SCALE);
    let mut x = 0x1234_5678_9abc_def1u64;
    for i in 0..200_000 {
        let a = match i {
            0 => 0,
            1 => Q - 1,
            2 => -(1 << 26),
            3 => 1 << 26,
            _ => (xorshift(&mut x) % (1u64 << 27)) as i64 - (1 << 26),
        };
        let r = crate::reduce::caddq(m.mul(a));
        let expected = (a as i128 * -(INVNTT_SCALE as i128)).rem_euclid(Q as i128) as i64;
        assert_eq!(r, expected, "a = {a}");
    }
}

/// The prepared key is its 20 polynomials, then `tr`.
#[test]
fn prepared_key_is_its_polynomials_then_the_hash() {
    assert_eq!(
        K * (L + 1) * size_of::<PreparedPoly>(),
        PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET
    );
    assert_eq!(
        PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET + TRBYTES,
        PreparedVerifyingKey::<false>::BYTE_LEN
    );
}

mod exact;
