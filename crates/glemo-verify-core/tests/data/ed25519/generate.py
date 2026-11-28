#!/usr/bin/env python3
"""Writes points.json: 32-byte strings and whether each is accepted as the public key of an Ed25519 JWK: RFC 8032 section
5.1.3 decodes it as a point and the point is not of small order.

The decoding is `recover_x` of RFC 8032 section 6 with `x2` reduced modulo p, which the RFC code omits: without
it, y = p - 1 with the sign bit set is accepted although section 5.1.3 rejects x = 0 with that bit. Run:

    python3 generate.py > points.json
"""

import json
import random

P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


# The y of the points of order 1, 2, 4 and 8: the identity, (0, -1), the two with y = 0 and the four of order 8.
Y8 = 0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7
SMALL_ORDER_Y = (1, P - 1, 0, Y8, P - Y8)


def decodes(encoding):
    value = int.from_bytes(encoding, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    return recover_x(y, sign) is not None and y not in SMALL_ORDER_Y


def encoding(y, sign):
    return (y | (sign << 255)).to_bytes(32, "little")


def main():
    cases = []
    edges = [0, 1, 2, 3, P - 2, P - 1, P, P + 1, P + 18, 2**255 - 1, 2**254, 2**254 + 1]
    for y in edges:
        for sign in (0, 1):
            cases.append((f"y={y} sign={sign}", encoding(y, sign)))
    for y in (1, P - 1, 0, Y8, P - Y8):
        for sign in (0, 1):
            if recover_x(y, sign) is not None:
                cases.append((f"small order y={y} sign={sign}", encoding(y, sign)))
    rng = random.Random(0x8032)
    for index in range(1000):
        cases.append((f"random {index}", rng.randbytes(32)))
    for index in range(200):
        y = rng.randrange(P)
        cases.append((f"random y {index}", encoding(y, rng.randrange(2))))
    document = [
        {"name": name, "x": raw.hex(), "valid": decodes(raw)} for name, raw in cases
    ]
    print(json.dumps(document, indent=1))


if __name__ == "__main__":
    main()
