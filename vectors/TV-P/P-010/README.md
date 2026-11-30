# P-010: A key binding JWT whose sd_hash covers the disclosures in another order

Profile reference: section 3.2 step 9, 3.4.

As P-007, except that the `sd_hash` of the key binding JWT was computed with the two disclosures in the opposite order to the one of `header.disclosures`, so it differs from the `sd_hash` of P-007, and its ES256 signature, which is valid over what it says, differs with it. Nothing else differs from P-007. Step 9 rejects it with `E_KB_JWT`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520 and the verifier asks for the audience `https://audit.regulator.example` (`expected_aud`) and the nonce `n-6f1c9b2e4d8a7f30c5a91e0b3d7f4a62` (`expected_nonce`).

The receipt is `invalid` with `E_KB_JWT` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
