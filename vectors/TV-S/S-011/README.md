# S-011: The ES256 signature of the list is changed by one bit

Profile reference: section 3.2 step 10, 5.5.

The token of S-001 with one bit of its ES256 signature changed: the first bit of the signature. The payload, the protected headers and the ML-DSA-65 signature are S-001's, and the ML-DSA-65 signature still verifies, so the ES256 signature is the one thing that fails. A verifier that does not check every signature of the token accepts it as S-001 and would accept a forged list. Step 10 rejects the token with `E_STATUS_TOKEN`, and no state is read.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
