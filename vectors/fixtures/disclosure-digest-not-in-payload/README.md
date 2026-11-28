# disclosure-digest-not-in-payload

A fixture of the disclosure rules of step 8 of the receipt verification, not a vector of the profile's list.

A disclosure that the receipt carries and that no digest of the payload matches. Step 8 of section 3.2 rejects it with `E_DISCLOSURE_DIGEST`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock. `expected/report.json` is the report of the verifier.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
