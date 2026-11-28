# R-023: A two-attestor source with two K

Profile reference: section 2.5.1, 3.2 step 3.

The first source lists two attestors of role `K` and none of role `T`. Their operators and platforms differ, so the only defect is the roles.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_ATTESTOR_SET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
