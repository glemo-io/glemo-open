# R-004: NOT_MET without a reason code

Profile reference: section 2.5.3, 3.2 step 3.

The outcome is `NOT_MET` and `reason_codes` is empty. Every `NOT_MET` and `NOT_CHECKABLE` decision must carry at least one. The bank's decision signature covers the decision as it is, so the signatures are valid and only the schema is wrong.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_REASON_REQUIRED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
