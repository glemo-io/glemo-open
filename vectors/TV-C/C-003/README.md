# C-003: Integer 2^53 is rejected

Profile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).

The payload carries 9007199254740992, the first integer that does not satisfy |n| < 2^53.

`expected/error` holds the profile error code: `E_CANON`.

Licence: CC0-1.0.
