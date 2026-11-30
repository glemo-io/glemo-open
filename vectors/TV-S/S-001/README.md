# S-001: A fresh list that reads VALID at the index of the receipt

Profile reference: section 3.2 step 10, 3.7, 5.5.

The receipt is verified with the status list token that covers it, in the JWS General form: signed with ES256 and then ML-DSA-65 by the keys `status/es256` and `status/ml-dsa-65`, with `sig_policy` naming both in its payload, `sub` equal to the `uri` of the receipt, an `iat` two hours after the receipt, an `exp` a day later and a `ttl` of an hour. The clock is half an hour after the `iat` of the list, so the list is fresh. Its 262,144 entries read VALID at the index of the receipt. Every check passes, and the report says which state it read and as of which date: the `iat` of the list, never the state now.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
