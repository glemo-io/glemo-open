# R-034: An optional cosigner whose signature is invalid

Profile reference: section 2.5.8, 3.2 step 6.

`sig_policy.cosigners` lists the bank's key with `required: false` and the receipt carries a third signature by that key that is well-formed but over another message. The two issuer signatures are valid, so the receipt is accepted with a warning.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with the warning `W_COSIGNER_INVALID`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
