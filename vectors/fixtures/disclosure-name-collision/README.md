# disclosure-name-collision

A fixture of the disclosure rules of step 8 of the receipt verification, not a vector of the profile's list.

A disclosure that names `aud`, a claim that is in the clear in the payload. Step 8 rejects it with `E_DISCLOSURE_COLLISION`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock. `expected/report.json` is the report of the verifier.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
