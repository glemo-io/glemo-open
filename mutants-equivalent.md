# Mutants that no test can kill

`cargo mutants` over `glemo-formats` and `glemo-verify-core` (`.cargo/mutants.toml`) lists every mutant that survived,
or that timed out, here with its reason. A mutant that a test can distinguish is not listed: it has a test that fails on
it.

## Equivalent: the mutant behaves exactly as the code

- `crates/glemo-formats/src/json.rs`: replace `|` with `^` in `Parser<'_>::hex4`. The accumulator is shifted left by
  four bits first, so its low four bits are zero and `|` equals `^` for a digit below 16.
- `crates/glemo-formats/src/json.rs`: delete match arm `0xdc00..= 0xdfff` in `Parser<'_>::escape`. A lone low surrogate
  then reaches `char::from_u32`, which refuses it with the same `FormatError::Json`.
- `crates/glemo-formats/src/header.rs`: replace match guard `UNDERSTOOD_CRIT.contains(&name.as_str())` with `false` in
  `understood`. `UNDERSTOOD_CRIT` is empty, so the guard is always false.
- `crates/glemo-formats/src/trust_bundle.rs`: replace `==` with `!=` in `root_keys`. `root_alg` admits only ES256 and
  ML-DSA-65, so "some key is not ES256" and "some key is not ML-DSA-65" hold together exactly when both algorithms are
  present.
- `crates/glemo-formats/src/claims/ctx.rs`: delete match arm `Code::Parse | Code::Canon` in `rank`. The nesting check
  records `E_PARSE` and stops validation, so it is always the only finding, and `E_CANON` is never a finding of claims.
- `crates/glemo-formats/src/claims/ctx.rs`: delete match arm `Code::ProfileUnsupported` in `rank`. Validation stops
  right after an unsupported profile, before any other claim is read, so that finding is always the only one.
- `crates/glemo-formats/src/json.rs`: replace `discard` with `()`. Dropping a parsed value recursively instead of
  iteratively differs only in stack use, which `tests/json_stack.rs` measures in release builds only.

## Killed only by the timeout: the mutant never terminates

The position stops advancing, so the loop never ends. No assertion can fail; the test run is stopped by its timeout.

- `crates/glemo-formats/src/json.rs`: replace `+=` with `*=` in `Parser<'_>::skip_whitespace`, `Parser<'_>::digits`
  and `Parser<'_>::string`; replace `+=` with `-=` in `Parser<'_>::string` and `Parser<'_>::escape`.
- `crates/glemo-formats/src/claims/scalar.rs`: replace `+=` with `*=` in `uri_characters` (two sites).
