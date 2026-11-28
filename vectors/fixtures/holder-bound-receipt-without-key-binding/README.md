# holder-bound-receipt-without-key-binding

A fixture of the key binding rule of step 9 of the receipt verification, not a vector of the profile's list.

The receipt carries `cnf`, a binding to a holder key, and no key-binding JWT is given. Step 9 of section 3.2 rejects it with `E_KB_REQUIRED` and the exit code is 1.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock and the audience. `expected/report.json` is the report of the verifier and `expected/exit_code` its exit code.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
