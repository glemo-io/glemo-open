# Mutants that no test can kill

`cargo mutants` over `glemo-formats` and `glemo-verify-core` (`.cargo/mutants.toml`) leaves out every mutant in a file
that matches `**/kani.rs`, through `exclude_globs`, because those files hold the Kani harnesses, which `cargo test` does
not run, and apart from those exactly the mutants named here, each with the reason no test can kill it. Every bullet
that starts with a mutant name, written as `cargo mutants --list` prints it, has a pattern in `exclude_re` that matches
that name and nothing else, and every pattern there has its bullet here; a test in
`tools/glemo-vectors/tests/repository.rs` keeps the two lists the same. A mutant that a test can distinguish is not
listed: it has a test that fails on it. When the code moves, the line and column of a name change with it, and the moved
mutant shows up in the weekly run until both files are updated. The two entries under `tools/glemo-vectors` apply when
the emitter is mutated, which the weekly run (over `glemo-formats` and `glemo-verify-core`) does not do.

`test_package` in `.cargo/mutants.toml` is an option of cargo-mutants 27.1.0 (`test_package` in `src/config.rs:82` of
that release, described under "Workspaces" in its book): the packages it names are tested for the baseline and for every
mutant, not only the package that holds the mutant, so a mutant in `glemo-formats` or `glemo-verify-core` can be killed
by a test of `glemo-vectors`. On the command line, `--test-package` and `--test-workspace=true` override it
(`src/options.rs`); `--test-workspace=false` does not.

## Equivalent: the mutant behaves exactly as the code

- `crates/glemo-formats/src/header.rs:175:36: replace match guard UNDERSTOOD_CRIT.contains(&name.as_str()) with false in understood`

  `UNDERSTOOD_CRIT` is an empty array, so the guard is already false for every name.

- `crates/glemo-formats/src/json.rs:410:21: delete match arm 0xdc00..= 0xdfff in Parser<'_>::escape`

  A lone low surrogate then reaches `char::from_u32`, which returns `None` for every surrogate code point, so the same
  `FormatError::Json` is returned at the same place; the tests of a lone low surrogate alone, after a character, before
  a high surrogate, in an array and in a member name pass on both.

- `crates/glemo-formats/src/json.rs:427:32: replace | with ^ in Parser<'_>::hex4`

  The accumulator is shifted left by four bits first, so its low four bits are zero and `|` equals `^` for a digit
  below 16.

- `crates/glemo-formats/src/trust_bundle.rs:1002:54: replace == with != in root_keys`

  `root_alg` admits only ES256 and ML-DSA-65, so "some key is not ES256" and "some key is not ML-DSA-65" hold together
  exactly when both algorithms are present.

- `crates/glemo-formats/src/claims/ctx.rs:63:9: delete match arm Code::Parse | Code::Canon in rank`

  The rank only orders findings, and the one `E_PARSE` finding of claims validation, for nesting past the limit, is
  recorded alone because validation does not run after it, while no claims rule records `E_CANON`.

- `crates/glemo-formats/src/claims/ctx.rs:64:9: delete match arm Code::ProfileUnsupported in rank`

  The root object check before the profile records nothing when the root is an object, and validation returns right
  after an unsupported profile, so that finding is always the only one.

- `crates/glemo-verify-core/src/sig/ed25519.rs:98:24: replace | with ^ in sub_raw`

  The two borrows are never both set: when `a[i] < b[i]` the wrapped difference is at least 1, so subtracting the
  incoming borrow cannot wrap again.

- `tools/glemo-vectors/src/receipt.rs:298:29: replace | with ^ in pseudonym::text`
- `tools/glemo-vectors/src/receipt.rs:302:29: replace | with ^ in pseudonym::long`

  The major type is shifted left by five bits first, so its low five bits are zero, and the length (below 24, which
  `text` asserts) or the constant 24 is below 32, so `|` equals `^` for every input that can reach the line.

- `crates/glemo-formats/src/status_list.rs:676:9: replace | with ^ in inflate`

  The two flags are `TINFL_FLAG_PARSE_ZLIB_HEADER`, 1, and `TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF`, 4, in
  `miniz_oxide` 0.9.1 (`src/inflate/core.rs`): they share no bit, so `|` and `^` both give 5.

## Non-terminating: the mutant never ends, so a run can stop it only by its timeout

No assertion can fail on these mutants: the test that reaches them never returns.

- `crates/glemo-formats/src/json.rs:194:22: replace += with *= in Parser<'_>::skip_whitespace`
- `crates/glemo-formats/src/json.rs:303:22: replace += with *= in Parser<'_>::digits`

  `pos *= 1` leaves the position where it is, so the loop spins on the first whitespace character or digit.

- `crates/glemo-formats/src/json.rs:366:26: replace += with *= in Parser<'_>::string`

  Inside a string the position is at least 1, so `pos *= 1` never moves past the first plain character.

- `crates/glemo-formats/src/json.rs:375:30: replace += with -= in Parser<'_>::string`

  The position moves back to the byte before the backslash; when that byte is the opening quote or the letter of a
  one-character escape, as in `"\n"`, `escape` returns a character and leaves the position on the same backslash, so
  the string grows without end (where that byte is another character, the escape is rejected instead).

- `crates/glemo-formats/src/json.rs:385:18: replace += with -= in Parser<'_>::escape`

  The position moves back from the escape letter to the backslash, so a one-character escape such as `\n` is read
  again and again and the string grows without end.

- `crates/glemo-formats/src/claims/scalar.rs:75:19: replace += with *= in uri_characters`

  A percent escape at index 0 leaves the index at 0 forever; elsewhere the index jumps ahead and the loop ends.

- `crates/glemo-formats/src/claims/scalar.rs:81:19: replace += with *= in uri_characters`

  `index *= 1` never moves past the first allowed byte.

- `crates/glemo-verify-core/src/sig/ed25519.rs:76:5: replace split -> (u64, u64) with (0, 1)`
- `crates/glemo-verify-core/src/sig/ed25519.rs:76:5: replace split -> (u64, u64) with (1, 1)`

  `fold` then carries a high half of 1 out of every limb, so `carry` is 1 after every pass and the loop never ends.

- `crates/glemo-verify-core/src/sig/ed25519.rs:105:17: replace != with == in fold`

  A call with a zero carry enters the loop, adds nothing and keeps the carry at zero, so it never leaves it.

## Not compiled by the tests

- `crates/glemo-verify-core/src/lib.rs:51:9: replace fuzzing::apply_disclosures -> Result<(Value, bool), Code> with Ok((Default::default(), true))`
- `crates/glemo-verify-core/src/lib.rs:51:9: replace fuzzing::apply_disclosures -> Result<(Value, bool), Code> with Ok((Default::default(), false))`

  The `fuzzing` module exists only under `--cfg fuzzing`, which `cargo fuzz` sets for the disclosure target, so no test
  build contains the mutated function.
