# Mutants that no test can kill

`cargo mutants` over `glemo-formats` and `glemo-verify-core` (`.cargo/mutants.toml`) lists every mutant that survived,
or that timed out, here with its reason. A mutant that a test can distinguish is not listed: it has a test that fails on
it.

## Equivalent: the mutant behaves exactly as the code

- `crates/glemo-formats/src/header.rs`: replace match guard `UNDERSTOOD_CRIT.contains(&name.as_str())` with `false` in
  `understood`. `UNDERSTOOD_CRIT` is an empty array, so the guard is already false for every name.
- `crates/glemo-formats/src/json.rs`: delete match arm `0xdc00..= 0xdfff` in `Parser<'_>::escape`. A lone low
  surrogate then reaches `char::from_u32`, which returns `None` for every surrogate code point, so the same
  `FormatError::Json` is returned at the same place; the tests of a lone low surrogate alone, after a character, before
  a high surrogate, in an array and in a member name pass on both.
- `crates/glemo-formats/src/json.rs`: replace `|` with `^` in `Parser<'_>::hex4`. The accumulator is shifted left by
  four bits first, so its low four bits are zero and `|` equals `^` for a digit below 16.
- `crates/glemo-formats/src/trust_bundle.rs`: replace `==` with `!=` in `root_keys`. `root_alg` admits only ES256 and
  ML-DSA-65, so "some key is not ES256" and "some key is not ML-DSA-65" hold together exactly when both algorithms are
  present.
- `crates/glemo-formats/src/claims/ctx.rs`: delete match arm `Code::Parse | Code::Canon` in `rank`. The rank only orders
  findings, and the one `E_PARSE` finding of claims validation, for nesting past the limit, is recorded alone because
  validation does not run after it, while no claims rule records `E_CANON`.
- `crates/glemo-formats/src/claims/ctx.rs`: delete match arm `Code::ProfileUnsupported` in `rank`. The root object check
  before the profile records nothing when the root is an object, and validation returns right after an unsupported
  profile, so that finding is always the only one.
- `crates/glemo-verify-core/src/sig/ed25519.rs`: replace `|` with `^` in `sub_raw`. The two borrows are never both set:
  when `a[i] < b[i]` the wrapped difference is at least 1, so subtracting the incoming borrow cannot wrap again.

## Non-terminating: the mutant never ends, so the run stops it by its timeout

No assertion can fail on these mutants: the test that reaches them never returns.

- `crates/glemo-formats/src/json.rs`: replace `+=` with `*=` in `Parser<'_>::skip_whitespace` and `Parser<'_>::digits`.
  `pos *= 1` leaves the position where it is, so the loop spins on the first whitespace character or digit.
- `crates/glemo-formats/src/json.rs`: replace `+=` with `*=` in `Parser<'_>::string`, in the loop over plain characters.
  Inside a string the position is at least 1, so `pos *= 1` never moves past the first plain character.
- `crates/glemo-formats/src/json.rs`: replace `+=` with `-=` in `Parser<'_>::string`, at the backslash. The position
  moves back to the byte before the backslash; when that byte is the opening quote or the letter of a one-character escape, as in `"\n"`,
  `escape` returns a character and leaves the position on the same backslash, so the string grows without end (where
  that byte is another character, the escape is rejected instead).
- `crates/glemo-formats/src/json.rs`: replace `+=` with `-=` in `Parser<'_>::escape`. The position moves back from the
  escape letter to the backslash, so a one-character escape such as `\n` is read again and again and the string grows
  without end.
- `crates/glemo-formats/src/claims/scalar.rs`: replace `+=` with `*=` in `uri_characters`, after a percent escape. A
  percent escape at index 0 leaves the index at 0 forever; elsewhere the index jumps ahead and the loop ends.
- `crates/glemo-formats/src/claims/scalar.rs`: replace `+=` with `*=` in `uri_characters`, after an allowed byte.
  `index *= 1` never moves past the first allowed byte.
- `crates/glemo-verify-core/src/sig/ed25519.rs`: replace `split -> (u64, u64)` with `(0, 1)` and with `(1, 1)`. `fold`
  then carries a high half of 1 out of every limb, so `carry` is 1 after every pass and the loop never ends.
- `crates/glemo-verify-core/src/sig/ed25519.rs`: replace `!=` with `==` in `fold`. A call with a zero carry enters the
  loop, adds nothing and keeps the carry at zero, so it never leaves it.
