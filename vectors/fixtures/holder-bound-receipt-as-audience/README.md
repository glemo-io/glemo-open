# holder-bound-receipt-as-audience

A fixture of the key binding rule of step 9 of the receipt verification, not a vector of the profile's list.

The same receipt, verified by the party that is its audience (`i_am_audience` in `input/options.json`, `--i-am-audience` on the command line), which needs no key binding. The receipt is valid and the exit code is 0.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock and `i_am_audience`. `expected/report.json` is the report of the verifier and `expected/exit_code` its exit code.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
