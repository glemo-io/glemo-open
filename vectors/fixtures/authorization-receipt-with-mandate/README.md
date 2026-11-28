# Authorization receipt with its mandate

A `kind: authorization` receipt of the shape of the profile example of section 9.7.4, with the `mandate` object that R-020 leaves out. It is not a vector of the profile's list: it is the positive control of R-020, and the tests of this repository check that R-020 is this receipt minus its mandate and that this receipt passes steps 1 to 7 and has no schema finding.

In an authorization receipt `decision` has no `mode`, no signer and no signature, because the authorization service decides and the issuer is its only signer. The mandate chain, the status evidence and the facts it names are not yet covered by this version of the verifier.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock and `expected/report.json` is the report of the verifier.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
