use super::{is_absolute_uri, is_authority, is_https_uri, is_scheme, is_sub_delim, uri_characters};

#[test]
fn every_sub_delimiter_is_allowed_in_a_uri() {
    for byte in b"!$&'()*+,;=" {
        assert!(is_sub_delim(*byte), "{}", char::from(*byte));
    }
    for byte in b"\"#<>[\\]^`{|} %/?" {
        assert!(!is_sub_delim(*byte), "{}", char::from(*byte));
    }
    assert!(is_https_uri("https://a.example/x$y"));
    assert!(is_https_uri("https://a.example/(a);b,c=d"));
}

#[test]
fn a_percent_escape_is_three_characters_with_two_hexadecimal_digits() {
    for good in ["%41", "a%41", "%41b", "%41%42", "a%41b%42c", "%aF%0a"] {
        assert!(uri_characters(good, b""), "{good}");
    }
    for bad in ["%", "%4", "a%4", "%4g", "%g4", "%41%", "%41%4", "a%"] {
        assert!(!uri_characters(bad, b""), "{bad}");
    }
    assert!(!uri_characters("a b", b""));
    assert!(uri_characters("a/b", b"/"));
    assert!(!uri_characters("a/b", b""));
}

#[test]
fn a_port_is_a_number_from_1_to_65535() {
    assert!(is_authority("a.example"));
    assert!(is_authority("a.example:1"));
    assert!(is_authority("a.example:65535"));
    assert!(!is_authority("a.example:0"));
    assert!(!is_authority("a.example:65536"));
    assert!(!is_authority("a.example:"));
    assert!(!is_authority("a.example:8x"));
}

#[test]
fn an_absolute_uri_has_a_scheme_a_colon_and_a_rest() {
    for good in [
        "a:b",
        "urn:glemo:x",
        "x+y-z.w:rest",
        "https://a.example/p?q#f",
        "a:[::1]",
    ] {
        assert!(is_absolute_uri(good), "{good}");
    }
    for bad in [
        "",
        "a",
        ":x",
        "a:",
        "1a:b",
        "+a:b",
        "a_b:c",
        "a b:c",
        "a:b c",
        "a:b\u{e9}",
        "a:%4",
    ] {
        assert!(!is_absolute_uri(bad), "{bad}");
    }
}

#[test]
fn a_scheme_starts_with_a_lowercase_letter_and_continues_with_letters_digits_and_hyphens() {
    for good in ["a", "ab-1", "x9"] {
        assert!(is_scheme(good), "{good}");
    }
    for bad in ["", "A", "Aa", "1a", "-a", "a_b", "a.b", "aB"] {
        assert!(!is_scheme(bad), "{bad}");
    }
}
