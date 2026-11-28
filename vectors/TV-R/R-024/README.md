# R-024: A two-attestor source with one operator

Profile reference: section 2.5.1, 3.2 step 3.

The `K` and the `T` attestor of the first source are both operated by `glemo`, on different platforms. The two attestors must be of different operators.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_ATTESTOR_SET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
