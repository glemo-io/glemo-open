# P-002: A subset of the disclosures presented: the claims in part

Profile reference: section 3.2 step 8.

P-001 presented with only its first disclosure, the annual income. The payload and both signatures are those of P-001, because the disclosures are in the unprotected header, which no signature covers. The digests of the disclosures that were not presented stay hidden in the payload, and the claims of the report show the income and neither the debt, the balance nor `sub`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
