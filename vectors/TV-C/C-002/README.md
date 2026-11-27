# C-002: Integers at the range limits are accepted

Profile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).

The payload carries -(2^53 - 1), 2^53 - 1 and 0. Profile section 1.6 allows every integer with absolute value below 2^53.

`expected/canonical.json` holds the exact RFC 8785 bytes of `input/payload.json`.

Licence: CC0-1.0.
