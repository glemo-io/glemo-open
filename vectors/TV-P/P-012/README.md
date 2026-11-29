# P-012: The same receipt verified by its audience

Profile reference: section 3.2 step 9, 3.4.

The receipt of P-011 verified by the party that is its audience (`i_am_audience` in `input/options.json`, `--i-am-audience` on the command line), which needs no key binding. The receipt is valid and step 9 is skipped.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520 and `i_am_audience` is set.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
