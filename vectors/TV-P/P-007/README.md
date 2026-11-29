# P-007: A key binding JWT that binds the presentation to the holder, the verifier and the occasion

Profile reference: section 3.2 step 9, 3.4.

A receipt bound to a holder key (`cnf.jkt` is the thumbprint of the key `holder/key-binding`), presented with its first two disclosures and a key binding JWT in `signatures[0].header.kb_jwt`. The holder signed it with ES256 and put its public key in the `jwk` of the header; it names the audience and the nonce that the verifier asks for, was issued 30 seconds before the clock, and its `sd_hash` covers the first signature and the two disclosures in the order of the header. Step 9 verifies every one of those things.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520 and the verifier asks for the audience `https://audit.regulator.example` (`expected_aud`) and the nonce `n-6f1c9b2e4d8a7f30c5a91e0b3d7f4a62` (`expected_nonce`).

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
