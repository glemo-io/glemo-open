# RFC 9964 ML-DSA-65 JOSE example

`ml_dsa_65_jose.json` is the `ML_DSA_65` JOSE example of
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), Appendix A.1 (Figure 4), May 2026: the JWK (`kid`, `kty`, `alg`,
`pub`, `priv`), the compact JWS, the signing input as hexadecimal (`raw_to_be_signed`), the signature
(`raw_signature`) and the public key (`raw_public_key`).

The values are those of the RFC. The only change is that the line breaks of the RFC text are removed, and the JSON is
re-indented. The `kid` in the example is the RFC 7638 thumbprint over `alg`, `kty` and `pub`, as Section 6 of the RFC defines.

## Licence

Copyright (c) 2026 IETF Trust and the persons identified as the authors of the document. The examples are reproduced
unchanged as test data under the IETF Trust Legal Provisions,
[TLP 5](https://trustee.ietf.org/license-info/IETF-TLP-5.htm), which license code components extracted from an RFC under the
Revised BSD licence (BSD-3-Clause).
