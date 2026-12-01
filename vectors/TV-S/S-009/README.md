# S-009: A compact token signed with ES256 only

Profile reference: section 3.2 step 10, 5.5.

The list of S-001 as the compact JWT of the standard: a header, a payload without `sig_policy` and one ES256 signature by `status/es256`. The profile accepts that form, which draft-ietf-oauth-status-list-21 defines, but it is not the double signature that the profile asks for, so the receipt is valid with the warning `W_STATUS_CLASSICAL_ONLY`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.jwt` is the status list token that covers the receipt, as a compact JWT.

The receipt is `valid` with the warning `W_STATUS_CLASSICAL_ONLY`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
