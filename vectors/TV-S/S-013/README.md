# S-013: A list signed by the keys of the issuer of receipts

Profile reference: section 3.2 step 10, 3.3.2, 5.5.

A General token whose claims are those of S-001, except that `sig_policy` names the keys `issuer/es256` and `issuer/ml-dsa-65`, which sign it, each under its own `kid`. The trust bundle lists both keys, valid at the `iat` of the list, but as keys of the issuer of receipts and not of a status list issuer, and both signatures verify. A key signs a status list only if the `status_list_issuers` entry that covers `sub` lists it, so step 10 rejects the token with `E_STATUS_TOKEN`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
