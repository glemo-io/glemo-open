# S-024: A list signed by the keys of another status list issuer

Profile reference: section 3.2 step 10, 3.3.2, 5.5.

A General token whose claims are those of S-001, except that `sig_policy` names the keys `status/mandates/es256` and `status/mandates/ml-dsa-65`, which sign it under their own `kid`. The trust bundle differs from the common one only in a second `status_list_issuers` entry, with its own `iss`, the disjoint `uri_prefix` `https://status.glemo.io/mandates/` and those two keys, valid at the `iat` of the list. `sub` is the URI of the receipt, which only the first entry covers, and both signatures verify. A status list is signed by the keys of the one entry whose `uri_prefix` starts its `sub`, so step 10 rejects the token with `E_STATUS_TOKEN`: the `kid` is not a key of the status list issuer that covers the list. A verifier that takes a status key from any entry of the bundle accepts it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
