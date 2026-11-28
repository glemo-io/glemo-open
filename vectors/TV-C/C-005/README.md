# C-005: A payload that is not the canonical form is rejected

Profile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).

The payload has whitespace and its keys are not sorted. It parses to a valid object, but its bytes differ from the RFC 8785 serialization of that object.

`expected/error` holds the profile error code: `E_CANON`.

Licence: CC0-1.0.
