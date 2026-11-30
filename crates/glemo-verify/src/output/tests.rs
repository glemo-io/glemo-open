#![allow(clippy::integer_division_remainder_used)]

use super::utc;

fn is_leap(year: u64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[test]
fn known_instants() {
    for (unix, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (86_399, "1970-01-01T23:59:59Z"),
        (86_400, "1970-01-02T00:00:00Z"),
        (68_256_000, "1972-03-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_793_541_600, "2026-11-01T14:00:00Z"),
        (4_102_444_799, "2099-12-31T23:59:59Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
        (253_402_300_800, "10000-01-01T00:00:00Z"),
        (9_007_199_254_740_991, "285428751-11-12T07:36:31Z"),
    ] {
        assert_eq!(utc(unix), text, "{unix}");
    }
}

#[test]
fn every_day_from_1970_to_2400_at_four_times_of_day() {
    let lengths = |year: u64| {
        [
            31,
            if is_leap(year) { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ]
    };
    let times = [
        (0, "00:00:00"),
        (3_661, "01:01:01"),
        (45_296, "12:34:56"),
        (86_399, "23:59:59"),
    ];
    let mut days = 0_u64;
    for year in 1970..=2400_u64 {
        for (month, length) in lengths(year).into_iter().enumerate() {
            for day in 1..=length {
                for (seconds, clock) in times {
                    let expected = format!("{year:04}-{:02}-{day:02}T{clock}Z", month + 1);
                    assert_eq!(utc(days * 86_400 + seconds), expected);
                }
                days += 1;
            }
        }
    }
}
