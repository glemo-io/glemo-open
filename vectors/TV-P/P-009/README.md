# P-009: A key binding JWT for another audience than the verifier asks for

Profile reference: section 3.2 step 9, 3.4.

The presentation of P-007 byte for byte, verified by a verifier that is another audience (`expected_aud` of `input/options.json`). The key binding JWT is signed by the holder and is right in every other way, so the audience is the one thing that fails: this is how a verifier sees a presentation that was made for another verifier. Step 9 rejects it with `E_KB_JWT`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520 and the verifier asks for the audience `https://auditor.other.example` (`expected_aud`) and the nonce `n-6f1c9b2e4d8a7f30c5a91e0b3d7f4a62` (`expected_nonce`).

The receipt is `invalid` with `E_KB_JWT` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
