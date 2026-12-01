# S-008: A list whose sub is another URI than the one of the receipt

Profile reference: section 3.2 step 10, 5.5.

As S-001, except that `sub` is `https://status.glemo.io/receipts/2026-11/08`, which the same status list issuer covers, so the keys are the right ones and `sub` is the one thing that fails. The list differs from S-001 in `sub` and in both signatures and in nothing else. The `sub` of the token must equal the `uri` of the receipt, so step 10 rejects it with `E_STATUS_TOKEN`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
