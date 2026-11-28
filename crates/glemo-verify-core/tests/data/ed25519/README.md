# Ed25519 point encodings

`points.json` lists 1,232 strings of 32 bytes and whether each is accepted as the `x` of an Ed25519 JWK. The string must decode as
a point under RFC 8032 section 5.1.3: the low 255 bits are a `y` below `2^255 - 19`, `(y^2 - 1) / (d * y^2 + 1)` has a square
root, and `x = 0` does not come with the sign bit. The point must also not have a small order: the identity, the point of
order 2, the two of order 4 and the four of order 8 are rejected, since a key of that kind verifies signatures that its
holder never made. 620 are accepted and 612 are not.

The list holds the eight encodings of small order and the edge cases of the decoding (`y` equal to 0, 1, 2, 3, `p - 2`, `p - 1`, `p`, `p + 1`, `p + 18`, `2^255 - 1`,
`2^254` and `2^254 + 1`, each with the sign bit clear and set), 1,000 random strings and 200 strings built from a random `y` and
a random sign bit. The random ones come from a fixed seed.

`generate.py` writes the file with plain Python integers and no library, and `python3 generate.py > points.json` reproduces it
byte for byte. It follows `recover_x` of RFC 8032 section 6 with one correction: the RFC code leaves `x2` unreduced, so for
`y = p - 1` it accepts the sign bit that section 5.1.3 rejects.

The Rust test checks the decoding of `glemo-verify-core` against the file. The file does not depend on the Rust code.
