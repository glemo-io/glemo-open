# S-025: A list signed by a status key that was not valid at its iat

Profile reference: section 3.2 step 10, 3.3.2, 5.5.

The token of S-001, with a trust bundle that differs from the common one only in that the ES256 key `status/es256` of the status list issuer has `nbf` 2026-11-01 14:10:00 UTC (1793542200): ten minutes after the `iat` of the list and twenty minutes before the clock, with no `revoked_at`. The key is valid at the clock but was not when the list was issued, and both signatures verify. A key signs a list only inside its window at the `iat` of the list, so step 10 rejects the token with `E_STATUS_TOKEN`. A verifier that asks only whether the key is valid now accepts it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
