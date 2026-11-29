# P-011: A receipt bound to a holder key and presented without a key binding JWT

Profile reference: section 3.2 step 9, 3.4.

The receipt carries `cnf`, the thumbprint of the holder key, and no key binding JWT is given. A receipt that is bound to a holder key must be presented with a key binding JWT, so step 9 rejects it with `E_KB_REQUIRED`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_KB_REQUIRED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
