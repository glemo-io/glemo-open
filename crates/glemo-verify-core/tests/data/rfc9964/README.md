# RFC 9964 ML-DSA-65 JOSE example

`ml_dsa_65_jose.json` is the `ML_DSA_65` JOSE example of
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), Appendix A.1 (Figure 4), May 2026: the JWK (`kid`, `kty`, `alg`,
`pub`, `priv`), the compact JWS, the signing input as hexadecimal (`raw_to_be_signed`), the signature
(`raw_signature`) and the public key (`raw_public_key`).

The values are those of the RFC. The only change is that the line breaks of the RFC text are removed, and the JSON is
re-indented. The `kid` in the example is the RFC 7638 thumbprint over `alg`, `kty` and `pub`, as Section 6 of the RFC defines.

## Licence

Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.

The examples are code components extracted from RFC 9964 and are reproduced as test data under the IETF Trust Legal
Provisions, [TLP 5](https://trustee.ietf.org/license-info/IETF-TLP-5.htm), section 4.c, which licenses code components under the
Revised BSD License (RFC 9964 requires its text, TLP 4.e):

> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following
> conditions are met:
>
> - Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
>   disclaimer in the documentation and/or other materials provided with the distribution.
> - Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or
>   promote products derived from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING,
> BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
> SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
> DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
> INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
> NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
