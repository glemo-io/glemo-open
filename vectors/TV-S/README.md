# TV-S: status list vectors

Vectors S-001 to S-023 of the receipt profile: a receipt verified with the status list token that covers it, which step 10 of the verification algorithm of section 3.2 reads. A status list token is evidence of the state of a receipt as of its own `iat` and of nothing later, so the report of every vector that reads a state carries `status.as_of`, the `iat` of the list, and no vector says that the receipt is not revoked now.

Each vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte), `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle), `input/options.json` and the status list token: `input/status-list.json` for the JWS General form of the profile, signed with ES256 and then ML-DSA-65, and `input/status-list.jwt` for the compact JWT of draft-ietf-oauth-status-list-21, signed with ES256 only. `input/options.json` holds the clock `now` in Unix seconds, `max_skew`, `historical` (S-022 sets it) and `strict_revocation` as in the other families and, when a vector needs them, `accept_suspended` (a suspended receipt is accepted, `--accept-suspended` on the command line), `require_status` (the result is `indeterminate` when no list gives the state, `--require-status`) and `status_max_age`, in seconds (`--status-max-age`). The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`, written from the profile text.

All the vectors verify the same receipt, a `decision` receipt whose `status.status_list` names the list `https://status.glemo.io/receipts/2026-11/07` and the index 184635, against the same trust bundle (S-014 excepted, whose bundle differs from the common one only in a `revoked_at`). The keys of the lists are `status/es256` and `status/ml-dsa-65` in `../keys`, listed in the `status_list_issuers` entry whose `uri_prefix` is `https://status.glemo.io/receipts/`, derived from public seeds like every other key here and never production keys. S-001 is the list that every other vector changes in one thing: its `sub` is the URI of the receipt, its `iat` is 2026-11-01 14:00:00 UTC (1793541600), two hours after the receipt, its `exp` is 24 hours later, its `ttl` is 3600 seconds, its `bits` is 2 and its list has 262,144 entries (every list has, except the one of S-020), which the entry of the receipt reads as VALID. The clock of S-001 is half an hour after the `iat` of the list. S-002, S-003 and S-005 differ from S-001 only in the two bits of the entry of the receipt, which read INVALID, SUSPENDED and CONSUMED, and therefore in `lst` and in the signatures. S-004 is the list of S-003 verified with `accept_suspended`. S-006 is the list of S-001 at a clock two `ttl` after its `iat`, and S-007 the same list one hour after its `exp` with `require_status`. S-008 differs from S-001 only in `sub` and S-010 only in `bits`, and therefore in the signatures. S-009 is S-001 as a compact token without `sig_policy`, signed with ES256 only.

S-011 to S-023 catch a verifier that is broken in one place and passes the first ten. S-011 and S-012 change one bit of the ES256 and of the ML-DSA-65 signature of S-001. S-013 is S-001 signed by the keys of the issuer of receipts, which the bundle lists but not as status keys, with a `sig_policy` that names them. S-014 is S-001 with a bundle in which the ES256 status key has a `revoked_at` after the `iat` of the list and before the clock. S-015 and S-016 are the lists of S-002 and S-005 with `accept_suspended`. S-017 is the ES256 half of S-001 written as a compact token whose payload still declares its `sig_policy`. S-018 is S-001 with `status_max_age` of 900 seconds, below the age of the list and inside its `ttl`. S-019 is the list of S-002 at the clock of S-007. S-020 is S-001 with a list of 131,072 entries, which the index of the receipt is beyond (it is the one list that does not have 262,144 entries). S-021 is a list issued half an hour before the receipt, whose entry reads INVALID, at a clock that makes it neither stale nor expired. S-022 is S-001 at the clock of S-007 in historical mode. S-023 is S-001 at a clock ten minutes before its `iat`. The expected report of S-021 and S-007 carries `W_STATUS_UNKNOWN` on the skipped check `status`; the manifest leaves that code out of `warnings`, as it does everywhere.

The corpus is the only oracle that a verifier written elsewhere has, so each defect that a verifier can have is caught by a vector:

| A verifier that | Fails |
|---|---|
| does not verify the ES256 signature of the token | S-011, S-014 |
| does not verify the ML-DSA-65 signature of the token | S-012 |
| takes a key of the issuer of receipts, or of anyone else, for a status key | S-013 |
| asks only whether the key was valid at the `iat` of the list, and accepts a key that has a `revoked_at` | S-014 |
| lets `accept_suspended` accept an INVALID entry | S-015 |
| lets `accept_suspended` accept a CONSUMED entry | S-016 |
| accepts the ES256 half of a dual token as a compact token | S-017 |
| ignores `status_max_age`, or lets the `ttl` rule over it | S-018 |
| takes an expired list that reads INVALID for no information | S-019 |
| reads an index beyond the list as VALID | S-020 |
| reads the entry of a list issued before the receipt | S-021 |
| does not read an expired list in historical mode | S-022 |
| accepts a list issued after the clock | S-023 |
| accepts a suspension without `accept_suspended`, or never rejects INVALID or CONSUMED | S-002, S-003, S-005 |
| does not warn of a stale list, or reads the state of an expired one in operational mode | S-006, S-007 |
| compares `sub` loosely, reads `bits` other than 2, or does not warn of a compact token | S-008, S-010, S-009 |

The entries of the list other than the one of the receipt are not VALID. Entry j of every list reads the state (j mod 3) + 1, which is INVALID, SUSPENDED or CONSUMED in turn, so that a reader that takes the wrong index, packs the bits from the wrong end of the byte or reads another width reads another state in S-001, and in at least three of S-001, S-002, S-003 and S-005 whatever it reads. The entry is read as section 4.1 of the draft says: entry `idx` of 2 bits starts at bit `idx * 2` of the inflated bytes, counted from the least significant bit of the first byte.

The clocks are chosen so that each vector exercises its own rule and no neighbouring one: no vector is within `max_skew` of a boundary unless the boundary is its subject. The receipts expire on 2026-12-01 12:00:00 UTC and the issuer and status keys are valid from 2026-10-02 to 2027-11-01.

`lst` is the base64url of a zlib stream (RFC 1950) of the packed list, compressed by `miniz_oxide` 0.9.1 at level 6. A consumer must not expect to reproduce `lst` byte for byte with another compressor, only to inflate it and read the same list; the General token is signed over the canonical (RFC 8785) payload, so its signatures depend on the bytes of `lst` too. Regenerating with this emitter gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.

Licence: CC0-1.0.
