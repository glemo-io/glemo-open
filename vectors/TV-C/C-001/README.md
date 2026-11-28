# C-001: JCS key order by UTF-16 code units

Profile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).

Keys include an emoji (U+1F600, two UTF-16 code units D83D DE00), U+FB33, a C1 control, precomposed and decomposed e with acute accent, a carriage return and a digit. UTF-16 order puts the emoji before U+FB33 and U+20AC after U+00F6, while UTF-8 or code point order would put the emoji last. Decomposed and precomposed keys are distinct and neither is normalized.

`expected/canonical.json` holds the exact RFC 8785 bytes of `input/payload.json`.

Licence: CC0-1.0.
