//! Bounded proofs for `cargo kani` of the Ed25519 point check on its 32-byte encoding.
//!
//! The check is a square root by a 256-step exponentiation, which a bounded proof of this size cannot cover. What is
//! proved is the part that does not need it: the field operations never panic for any limbs, `canonical` leaves a
//! value below the prime, and `large_order_candidate` refuses every encoding whose `y` is not below the prime and the
//! encodings of the points of order 1, 2, 4 and 8. The proofs hold within the unwind bound stated on each harness;
//! the 1,232 classified strings of the tests and the fuzz targets cover the rest.
//!
//! Proof times are those of Kani 0.68 with CBMC 6.11, four harnesses at a time on a 16-core x86-64 machine.

use super::{
    Fe, ONE, ORDER_8_Y, P, add, canonical, compare, fold, large_order_candidate, mul, sub, sub_raw,
};
use core::cmp::Ordering;

/// `canonical` leaves a value below the prime, for every value of 256 bits. Unwind 6: four limbs, two subtractions.
/// Proof time: 1 s.
#[kani::proof]
#[kani::unwind(6)]
fn canonical_is_below_the_prime() {
    let value: Fe = kani::any();
    assert_eq!(compare(&canonical(value), &P), Ordering::Less);
}

/// `sub_raw` and `compare` never panic, and `a - b` is not above `a` when `a` is above `b`. Unwind 6. Proof time: 1 s.
#[kani::proof]
#[kani::unwind(6)]
fn raw_subtraction_never_panics_and_decreases() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let difference = sub_raw(&a, &b);
    if compare(&a, &b) == Ordering::Greater {
        assert_ne!(compare(&difference, &a), Ordering::Greater);
    }
}

/// `fold` terminates and never panics for any limbs and carry. Unwind 6. Proof time: 2 s.
#[kani::proof]
#[kani::unwind(6)]
fn fold_never_panics() {
    let limbs: Fe = kani::any();
    let carry: u64 = kani::any();
    let _ = fold(limbs, carry);
}

/// `add` never panics. Unwind 6. Proof time: 2 s.
#[kani::proof]
#[kani::unwind(6)]
fn addition_never_panics() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let _ = add(&a, &b);
}

/// `sub` never panics. Unwind 6. Proof time: 4 s.
#[kani::proof]
#[kani::unwind(6)]
fn subtraction_never_panics() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let _ = sub(&a, &b);
}

/// `mul` never panics. Unwind 6. Proof time: 33 s.
#[kani::proof]
#[kani::unwind(6)]
fn multiplication_never_panics() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let _ = mul(&a, &b);
}

/// An encoding whose `y`, with the sign bit cleared, is at or above `2^255 - 19` is refused. Unwind 34: the 32 bytes.
/// Proof time: 136 s.
#[kani::proof]
#[kani::unwind(34)]
fn an_encoding_with_y_at_or_above_the_prime_is_refused() {
    let encoding: [u8; 32] = kani::any();
    let mut y = encoding;
    y[31] &= 0x7f;
    let mut big_endian = y;
    big_endian.reverse();
    let mut prime = [0xff_u8; 32];
    prime[0] = 0x7f;
    prime[31] = 0xed;
    kani::assume(big_endian >= prime);
    assert!(large_order_candidate(&encoding).is_none());
}

fn encoding_of(y: &Fe, sign: bool) -> [u8; 32] {
    let mut encoding = [0_u8; 32];
    for (chunk, limb) in encoding.chunks_exact_mut(8).zip(y.iter()) {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    if sign {
        encoding[31] |= 0x80;
    }
    encoding
}

/// The encoding of `y` equal to 0, the point of order 4, is refused, whatever the sign bit. Unwind 34. Proof time: 141
/// s.
#[kani::proof]
#[kani::unwind(34)]
fn the_point_of_order_4_is_refused() {
    let sign: bool = kani::any();
    assert!(large_order_candidate(&encoding_of(&[0; 4], sign)).is_none());
}

/// The encoding of `y` equal to 1, the identity, is refused, whatever the sign bit. Unwind 34. Proof time: 128 s.
#[kani::proof]
#[kani::unwind(34)]
fn the_point_of_order_1_is_refused() {
    let sign: bool = kani::any();
    assert!(large_order_candidate(&encoding_of(&ONE, sign)).is_none());
}

/// The encoding of `y` equal to `p - 1`, the point of order 2, is refused, whatever the sign bit. Unwind 34. Proof
/// time: 161 s.
#[kani::proof]
#[kani::unwind(34)]
fn the_point_of_order_2_is_refused() {
    let sign: bool = kani::any();
    assert!(large_order_candidate(&encoding_of(&sub_raw(&P, &ONE), sign)).is_none());
}

/// The encoding of the first `y` of the points of order 8 is refused, whatever the sign bit. Unwind 34. Proof time: 153
/// s.
#[kani::proof]
#[kani::unwind(34)]
fn the_first_point_of_order_8_is_refused() {
    let sign: bool = kani::any();
    assert!(large_order_candidate(&encoding_of(&ORDER_8_Y, sign)).is_none());
}

/// The encoding of the second `y` of the points of order 8, `p` minus the first, is refused, whatever the sign bit.
/// Unwind 34. Proof time: 141 s.
#[kani::proof]
#[kani::unwind(34)]
fn the_second_point_of_order_8_is_refused() {
    let sign: bool = kani::any();
    assert!(large_order_candidate(&encoding_of(&sub_raw(&P, &ORDER_8_Y), sign)).is_none());
}
