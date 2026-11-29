//! The time rules of a Key Binding JWT at the ends of the range of the clock and of the claims.

use super::{TimeFault, check_time};

const MAX_INT: u64 = (1 << 53) - 1;

#[test]
fn the_time_check_has_no_overflow_at_the_ends_of_the_range() {
    let skew = u32::MAX;
    assert_eq!(
        check_time(0, 300, MAX_INT, Some(MAX_INT), None),
        Err(TimeFault::Iat)
    );
    assert_eq!(
        check_time(u64::MAX, 300, MAX_INT, Some(MAX_INT), None),
        Err(TimeFault::Iat)
    );
    assert_eq!(check_time(0, 300, 0, Some(0), Some(0)), Ok(()));
    assert_eq!(check_time(0, 300, 300, None, None), Ok(()));
    assert_eq!(check_time(0, 300, 301, None, None), Err(TimeFault::Iat));
    assert_eq!(
        check_time(u64::MAX, 300, u64::MAX, Some(u64::MAX), Some(u64::MAX)),
        Ok(())
    );
    assert_eq!(
        check_time(u64::MAX, 300, u64::MAX - 300, None, None),
        Ok(())
    );
    assert_eq!(
        check_time(u64::MAX, 300, u64::MAX - 301, None, None),
        Err(TimeFault::Iat)
    );
    assert_eq!(check_time(0, skew, u64::from(skew), None, None), Ok(()));
    assert_eq!(
        check_time(0, skew, u64::from(skew) + 1, None, None),
        Err(TimeFault::Iat)
    );
    assert_eq!(
        check_time(u64::MAX, skew, MAX_INT, Some(MAX_INT), Some(MAX_INT)),
        Err(TimeFault::Iat)
    );
    assert_eq!(
        check_time(MAX_INT, skew, MAX_INT, Some(0), None),
        Err(TimeFault::Expired)
    );
    assert_eq!(
        check_time(u64::MAX - 10, 300, u64::MAX - 10, None, Some(u64::MAX)),
        Ok(()),
        "a sum that saturates is not in the future"
    );
    assert_eq!(
        check_time(1_000, 300, 0, Some(0), None),
        Err(TimeFault::Iat),
        "iat is checked first"
    );
    assert_eq!(check_time(1_000, 300, 1_000, Some(700), None), Ok(()));
    assert_eq!(
        check_time(1_000, 300, 1_000, Some(699), None),
        Err(TimeFault::Expired)
    );
    assert_eq!(check_time(1_000, 300, 1_000, None, Some(1_300)), Ok(()));
    assert_eq!(
        check_time(1_000, 300, 1_000, None, Some(1_301)),
        Err(TimeFault::NotYetValid)
    );
    assert_eq!(
        check_time(1_000, 0, 1_000, Some(1_000), Some(1_000)),
        Ok(())
    );
    assert_eq!(
        check_time(1_000, 0, 1_000, Some(999), None),
        Err(TimeFault::Expired)
    );
    assert_eq!(
        check_time(1_000, 0, 1_000, None, Some(1_001)),
        Err(TimeFault::NotYetValid)
    );
    assert_eq!(
        check_time(1_000, 300, 700, Some(0), Some(u64::MAX)),
        Err(TimeFault::Expired),
        "exp is checked before nbf"
    );
}
