# R-020: An authorization receipt without a mandate

Profile reference: section 2.5.4, 3.2 step 3.

A `kind: authorization` receipt whose `mandate` object is missing. In an authorization receipt `decision` has no `mode`, no signer and no signature, because the authorization service decides and the issuer is its only signer; every other claim is as in the profile example of section 9.7.4.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SCHEMA` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
