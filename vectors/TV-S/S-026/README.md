# S-026: A signature whose kid names a key of another algorithm

Profile reference: section 3.2 step 10, 5.5.

A General token with the claims of S-001 whose first signature is a real ES256 signature by `status/es256`, but whose `kid`, in its protected header and in `sig_policy`, is the one of the key `status/ml-dsa-65`; the second signature is the ML-DSA-65 signature of this token by `status/ml-dsa-65` (not the signature of S-001: the payload differs, so the bytes do), so both signatures name the ML-DSA-65 key. The status list issuer lists that key, valid at the `iat` of the list. The algorithm of the key is not the algorithm of the signature, so step 10 rejects the token with `E_STATUS_TOKEN`. A verifier that takes the key of a signature by its algorithm and not by its `kid` accepts it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
