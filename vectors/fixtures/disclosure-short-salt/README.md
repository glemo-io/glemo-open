# disclosure-short-salt

A fixture of the disclosure rules of step 8 of the receipt verification, not a vector of the profile's list.

A disclosure of `posture` with a salt of 64 bits. The receipt is valid and carries the warning `W_SALT_SHORT`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock. `expected/report.json` is the report of the verifier.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
