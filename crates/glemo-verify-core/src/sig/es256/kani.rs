//! Bounded proofs for `cargo kani` of the decoding of a 64-byte ES256 signature `r || s`.
//!
//! They hold for every input of the length they name, within the unwind bound stated on each harness, and for no other
//! input. They complement the fuzz targets and the property tests and do not replace them.
//!
//! Proof times are those of Kani 0.68 with CBMC 6.11, four harnesses at a time on a 16-core x86-64 machine.

use super::{SigError, decode};

/// The order of P-256, big endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Half of the order of P-256, rounded down, big endian: the largest `s` of the low form.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

const ZERO: [u8; 32] = [0; 32];

/// For every 64 bytes the decoding accepts exactly the `r || s` with both halves in `[1, n - 1]` and `s` at most
/// `n / 2`, answers `Invalid` for a half out of range and `HighS` for a high `s` of a signature otherwise in range,
/// and never panics. Unwind 70: the 64 bytes that `Signature::from_slice` copies into its fixed-size arrays. Proof time:
/// 165 s.
#[kani::proof]
#[kani::unwind(70)]
fn a_64_byte_signature_is_accepted_exactly_when_its_scalars_are_in_range_and_s_is_low() {
    let bytes: [u8; 64] = kani::any();
    let (r, s) = bytes.split_at(32);
    let in_range =
        r != ZERO.as_slice() && s != ZERO.as_slice() && r < N.as_slice() && s < N.as_slice();
    let high = s > HALF_N.as_slice();
    match decode(&bytes) {
        Ok(_) => assert!(in_range && !high),
        Err(SigError::Invalid) => assert!(!in_range),
        Err(SigError::HighS) => assert!(in_range && high),
        Err(_) => panic!("decode returns no other error"),
    }
}

/// A signature of any length up to 65 bytes other than 64 is rejected as invalid. Unwind 70: the copy of the slice.
/// Proof time: 17 s.
#[kani::proof]
#[kani::unwind(70)]
fn a_signature_that_is_not_64_bytes_long_is_rejected() {
    let bytes: [u8; 65] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= 65 && length != 64);
    assert!(matches!(decode(&bytes[..length]), Err(SigError::Invalid)));
}
