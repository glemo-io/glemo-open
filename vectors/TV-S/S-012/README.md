# S-012: The ML-DSA-65 signature of the list is changed by one bit

Profile reference: section 3.2 step 10, 5.5.

The token of S-001 with one bit of its ML-DSA-65 signature changed: the first bit of the signature. The ES256 signature is S-001's and still verifies, so the ML-DSA-65 signature is the one thing that fails, and a verifier that checks only the classical signature accepts the token. Step 10 rejects it with `E_STATUS_TOKEN`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
