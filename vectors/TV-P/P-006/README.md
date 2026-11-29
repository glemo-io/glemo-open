# P-006: A disclosure with a salt of 64 bits

Profile reference: section 3.2 step 8.

A disclosure of `posture` with a salt of 64 bits, where RFC 9901 asks for at least 128. The receipt is valid and carries the warning `W_SALT_SHORT`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with the warning `W_SALT_SHORT`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
