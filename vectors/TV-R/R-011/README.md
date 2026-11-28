# R-011: A protected header with x5c

Profile reference: section 2.2, 3.2 step 2.

The first protected header carries an `x5c` member. Trust comes from the trust bundle and never from embedded material, so the member is rejected whatever it holds; here it holds an opaque string that is never parsed. The signature is valid over the header.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_HEADER_FORBIDDEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
