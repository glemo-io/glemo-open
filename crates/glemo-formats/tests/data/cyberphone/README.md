# JCS test data

`input/` and `output/` are copied unchanged from
[cyberphone/json-canonicalization](https://github.com/cyberphone/json-canonicalization/tree/dc406ceaf94b5fa554fcabb92c091089c2357e83/testdata),
commit `dc406ceaf94b5fa554fcabb92c091089c2357e83`, under the Apache License 2.0 (see `LICENSE`).

`structures.json` and `values.json` contain floating point numbers, which the Glemo receipt profile forbids. `derived/`
holds the integer-only variants used by the tests: the floats are replaced by integers and the expected output is
changed only where those numbers appear.
