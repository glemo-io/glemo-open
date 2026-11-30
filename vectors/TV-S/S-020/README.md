# S-020: The index of the receipt is beyond the list

Profile reference: section 3.2 step 10, 5.5.

As S-001, except that the list has 131,072 entries and not 262,144, so the index 184635 of the receipt is beyond its last entry. The list differs from S-001 in `lst` and in both signatures and in nothing else. No statement about the state can be made, so step 10 rejects the token with `E_STATUS_TOKEN`; a verifier that reads the missing entry as VALID accepts it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
