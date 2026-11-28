//! Bounded proofs for `cargo kani` of the Ed25519 point check on its 32-byte encoding.
//!
//! The field operations are proved panic free and exact in the part of their contract that the point check relies on,
//! for all limbs. The encodings that the check refuses before the square root, whose 256-step exponentiation is out of
//! reach of a bounded proof, are proved to be refused by `large_order_candidate`. The proofs hold within the unwind bound stated on each harness; they complement the fuzz targets
//! and the 1,232 classified strings of the tests, and do not replace them.

use super::{
    Fe, ONE, ORDER_8_Y, P, add, canonical, compare, fold, large_order_candidate, mul, sub, sub_raw,
};
use core::cmp::Ordering;

/// `canonical` leaves a value below the prime, for every value of 256 bits.
#[kani::proof]
#[kani::unwind(6)]
fn canonical_is_below_the_prime() {
    let value: Fe = kani::any();
    assert_eq!(compare(&canonical(value), &P), Ordering::Less);
}

/// `sub_raw` and `compare` never panic and `a - b` is below `a` when `a` is above `b`.
#[kani::proof]
#[kani::unwind(6)]
fn raw_subtraction_never_panics_and_decreases() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let difference = sub_raw(&a, &b);
    if compare(&a, &b) == Ordering::Greater {
        assert_eq!(compare(&difference, &a), Ordering::Less);
    }
}

/// `fold` terminates and never panics for any limbs and carry. Unwind 6 covers the passes that a carry of 2^64 - 1
/// needs.
#[kani::proof]
#[kani::unwind(6)]
fn fold_never_panics() {
    let limbs: Fe = kani::any();
    let carry: u64 = kani::any();
    let _ = fold(limbs, carry);
}

/// `add` and `sub` never panic.
#[kani::proof]
#[kani::unwind(6)]
fn addition_and_subtraction_never_panic() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let _ = add(&a, &b);
    let _ = sub(&a, &b);
}

/// `mul` never panics.
#[kani::proof]
#[kani::unwind(6)]
fn multiplication_never_panics() {
    let a: Fe = kani::any();
    let b: Fe = kani::any();
    let _ = mul(&a, &b);
}

/// An encoding whose `y`, with the sign bit cleared, is at or above `2^255 - 19` is rejected. Unwind 34.
#[kani::proof]
#[kani::unwind(34)]
fn an_encoding_with_y_at_or_above_the_prime_is_rejected() {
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

/// The encodings of the points of order 1, 2, 4 and 8 are rejected, with either value of the sign bit.
#[kani::proof]
#[kani::unwind(34)]
fn the_points_of_small_order_are_rejected() {
    let sign: bool = kani::any();
    let mut limbs = [
        ORDER_8_Y,
        sub_raw(&P, &ORDER_8_Y),
        ONE,
        sub_raw(&P, &ONE),
        [0; 4],
    ];
    let which: usize = kani::any();
    kani::assume(which < limbs.len());
    let y = &mut limbs[which];
    let mut encoding = [0_u8; 32];
    for (chunk, limb) in encoding.chunks_exact_mut(8).zip(y.iter()) {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    if sign {
        encoding[31] |= 0x80;
    }
    assert!(large_order_candidate(&encoding).is_none());
}
