//! The clock rules of a status list token at the ends of the range of the clock and of the claims.

use super::{Clock, clock, older};

const MAX_INT: u64 = (1 << 53) - 1;

fn state(future: bool, stale: bool, expired: bool, age: u64) -> Clock {
    Clock {
        future,
        stale,
        expired,
        age,
    }
}

#[test]
fn the_clock_has_no_overflow_at_the_ends_of_the_range() {
    assert_eq!(clock(0, 0, 0, 1, None), state(false, false, false, 0));
    assert_eq!(clock(0, 300, 300, 301, None), state(false, false, false, 0));
    assert_eq!(clock(0, 300, 301, 302, None), state(true, false, false, 0));
    assert_eq!(
        clock(0, u32::MAX, MAX_INT, MAX_INT, None),
        state(true, false, false, 0)
    );
    assert_eq!(
        clock(0, u32::MAX, u64::from(u32::MAX), MAX_INT, Some(0)),
        state(false, false, false, 0)
    );
    assert_eq!(
        clock(u64::MAX, u32::MAX, MAX_INT - 1, MAX_INT, Some(MAX_INT)),
        state(false, true, true, u64::MAX - (MAX_INT - 1))
    );
    assert_eq!(
        clock(u64::MAX, 0, u64::MAX, u64::MAX, Some(0)),
        state(false, false, false, 0)
    );
    assert_eq!(
        clock(u64::MAX, u32::MAX, 0, u64::MAX, None),
        state(false, false, false, u64::MAX)
    );
    assert_eq!(
        clock(u64::MAX, 0, 0, 1, Some(u64::MAX)),
        state(false, false, true, u64::MAX)
    );
    assert_eq!(
        clock(u64::MAX - 1, 300, u64::MAX, u64::MAX, None),
        state(false, false, false, 0)
    );
    assert_eq!(
        clock(u64::MAX - 301, 300, u64::MAX, u64::MAX, None),
        state(true, false, false, 0)
    );
    assert_eq!(
        clock(u64::MAX - 300, 300, u64::MAX, u64::MAX, None),
        state(false, false, false, 0)
    );
}

#[test]
fn an_age_equal_to_the_limit_is_not_stale_and_an_expiry_at_the_skew_is_not_expired() {
    assert_eq!(
        clock(100, 0, 40, 1000, Some(60)),
        state(false, false, false, 60)
    );
    assert_eq!(
        clock(100, 0, 40, 1000, Some(59)),
        state(false, true, false, 60)
    );
    assert_eq!(
        clock(100, 0, 40, 1000, Some(61)),
        state(false, false, false, 60)
    );
    assert_eq!(
        clock(100, 0, 40, 1000, None),
        state(false, false, false, 60)
    );
    assert_eq!(
        clock(1300, 300, 0, 1000, None),
        state(false, false, false, 1300)
    );
    assert_eq!(
        clock(1301, 300, 0, 1000, None),
        state(false, false, true, 1301)
    );
    assert_eq!(
        clock(1000, 0, 0, 1000, None),
        state(false, false, false, 1000)
    );
    assert_eq!(
        clock(1001, 0, 0, 1000, None),
        state(false, false, true, 1001)
    );
    assert_eq!(
        clock(50, 0, 60, 1000, Some(0)),
        state(true, false, false, 0)
    );
    assert_eq!(
        clock(60, 0, 60, 1000, Some(0)),
        state(false, false, false, 0)
    );
    assert_eq!(
        clock(61, 0, 60, 1000, Some(0)),
        state(false, true, false, 1)
    );
}

#[test]
fn a_list_is_older_than_a_receipt_when_it_precedes_the_receipt_by_more_than_the_skew() {
    assert!(!older(0, 0, 0));
    assert!(older(0, 301, 300));
    assert!(!older(1, 301, 300));
    assert!(!older(0, 300, 300));
    assert!(!older(5, 3, 10));
    assert!(!older(0, 100, u32::MAX));
    assert!(older(MAX_INT, u64::MAX, u32::MAX));
    assert!(!older(u64::MAX - u64::from(u32::MAX), u64::MAX, u32::MAX));
    assert!(older(
        u64::MAX - u64::from(u32::MAX) - 1,
        u64::MAX,
        u32::MAX
    ));
}
