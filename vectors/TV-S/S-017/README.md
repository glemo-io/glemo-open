# S-017: The ES256 half of a dual token written as a compact token

Profile reference: section 3.2 step 10, 5.5.

The first protected header, the payload and the ES256 signature of the token of S-001, joined as a compact JWT. The ES256 signature verifies, because the signing input is the same, but the payload still declares a `sig_policy` of two signers, so the token asks for a signature that a compact token cannot carry and the ML-DSA-65 signature is gone. The profile accepts a compact token only when its payload declares no policy (S-009), so step 10 rejects it with `E_STATUS_TOKEN`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.jwt` is the status list token that covers the receipt, as a compact JWT.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
