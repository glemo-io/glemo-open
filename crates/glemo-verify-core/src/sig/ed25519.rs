use core::cmp::Ordering;

/// Field elements of GF(2^255 - 19) as four little-endian 64-bit limbs. Nothing here handles a secret, so none of it is
/// constant time.
type Fe = [u64; 4];

const P: Fe = [
    0xffff_ffff_ffff_ffed,
    u64::MAX,
    u64::MAX,
    0x7fff_ffff_ffff_ffff,
];
const D: Fe = [
    0x75eb_4dca_1359_78a3,
    0x0070_0a4d_4141_d8ab,
    0x8cc7_4079_7779_e898,
    0x5203_6cee_2b6f_fe73,
];
const ONE: Fe = [1, 0, 0, 0];
const ZERO: Fe = [0; 4];
/// The `y` of the points of order 8, with the sign of `x` either way: `y` and `p - y` give the four.
const ORDER_8_Y: Fe = [
    0x4fd8_4d3d_706a_17c7,
    0x0f67_100d_760b_3cba,
    0xc6cc_392c_fa53_202a,
    0x7a03_ac92_77fd_c74e,
];
const HALF_ORDER: Fe = [
    0xffff_ffff_ffff_fff6,
    u64::MAX,
    u64::MAX,
    0x3fff_ffff_ffff_ffff,
];

/// Whether `encoding` is the encoding of a point of Ed25519 of large order, as RFC 8032 section 5.1.3 decodes it.
///
/// The low 255 bits, read little-endian, are `y` and the top bit is the sign of `x`. The encoding is a point if `y` is
/// below `2^255 - 19`, `x^2 = (y^2 - 1) / (d * y^2 + 1)` has a solution, and `x = 0` does not come with the sign bit.
/// The eight points of order 1, 2, 4 and 8 decode but are refused: the identity makes every message verify under a
/// verifier that does not check the order, and a strict verifier such as `verify_strict` of `ed25519-dalek` rejects such
/// a key, so a bundle must not list one. They are the points with `y` equal to 1, `p - 1`, 0 and the two values of
/// the order-8 constant. RFC 8037 section 2 requires the decoding for the `x` of an `OKP` key with `crv` `Ed25519`.
#[must_use]
pub fn is_ed25519_point(encoding: &[u8; 32]) -> bool {
    let Some((y_squared, numerator)) = large_order_candidate(encoding) else {
        return false;
    };
    let denominator = add(&mul(&D, &y_squared), &ONE);
    let ratio = mul(&numerator, &denominator);
    canonical(pow(&ratio, &HALF_ORDER)) == ONE
}

/// `y^2` and `y^2 - 1` for the `y` of `encoding`, unless `y` is not below the prime or is that of a point of order 1,
/// 2, 4 or 8, which are the encodings that need no square root to be refused.
fn large_order_candidate(encoding: &[u8; 32]) -> Option<(Fe, Fe)> {
    let mut bytes = *encoding;
    bytes[31] &= 0x7f;
    let mut y = ZERO;
    for (limb, chunk) in y.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        *limb = u64::from_le_bytes(word);
    }
    if compare(&y, &P) != Ordering::Less {
        return None;
    }
    let y_squared = mul(&y, &y);
    let numerator = canonical(sub(&y_squared, &ONE));
    if numerator == ZERO || y == ZERO || y == ORDER_8_Y || y == sub_raw(&P, &ORDER_8_Y) {
        return None;
    }
    Some((y_squared, numerator))
}

fn split(value: u128) -> (u64, u64) {
    let low = u64::try_from(value & u128::from(u64::MAX)).unwrap_or_default();
    let high = u64::try_from(value >> 64).unwrap_or_default();
    (low, high)
}

fn compare(a: &Fe, b: &Fe) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn sub_raw(a: &Fe, b: &Fe) -> Fe {
    let mut out = ZERO;
    let mut borrow = false;
    for i in 0..4 {
        let (difference, first) = a[i].overflowing_sub(b[i]);
        let (difference, second) = difference.overflowing_sub(u64::from(borrow));
        out[i] = difference;
        borrow = first | second;
    }
    out
}

/// Adds `carry * 2^256`, which is `carry * 38` modulo the prime, until nothing is left to carry.
fn fold(mut limbs: Fe, mut carry: u64) -> Fe {
    while carry != 0 {
        let mut pending = u128::from(carry) * 38;
        for limb in &mut limbs {
            let (low, high) = split(u128::from(*limb) + pending);
            *limb = low;
            pending = u128::from(high);
        }
        carry = u64::try_from(pending).unwrap_or_default();
    }
    limbs
}

fn canonical(mut value: Fe) -> Fe {
    for _ in 0..2 {
        if compare(&value, &P) != Ordering::Less {
            value = sub_raw(&value, &P);
        }
    }
    value
}

fn add(a: &Fe, b: &Fe) -> Fe {
    let mut out = ZERO;
    let mut carry = 0u64;
    for i in 0..4 {
        let (low, high) = split(u128::from(a[i]) + u128::from(b[i]) + u128::from(carry));
        out[i] = low;
        carry = high;
    }
    fold(out, carry)
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    add(a, &sub_raw(&P, &canonical(*b)))
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut wide = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u64;
        for j in 0..4 {
            let sum =
                u128::from(a[i]) * u128::from(b[j]) + u128::from(wide[i + j]) + u128::from(carry);
            let (low, high) = split(sum);
            wide[i + j] = low;
            carry = high;
        }
        wide[i + 4] = carry;
    }
    let mut out = ZERO;
    let mut carry = 0u64;
    for i in 0..4 {
        let (low, high) =
            split(u128::from(wide[i]) + u128::from(wide[i + 4]) * 38 + u128::from(carry));
        out[i] = low;
        carry = high;
    }
    fold(out, carry)
}

fn pow(base: &Fe, exponent: &Fe) -> Fe {
    let mut result = ONE;
    for bit in (0..256usize).rev() {
        result = mul(&result, &result);
        if (exponent[bit >> 6] >> (bit & 63)) & 1 == 1 {
            result = mul(&result, base);
        }
    }
    result
}

#[cfg(kani)]
mod kani;
