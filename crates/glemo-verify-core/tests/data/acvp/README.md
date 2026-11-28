# NIST ACVP ML-DSA sigVer vectors

`ML-DSA-sigVer-FIPS204-ML-DSA-65-external-pure.json` is derived from the ML-DSA signature verification vector set of the NIST
Automated Cryptographic Validation Protocol server,
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324/gen-val/json-files/ML-DSA-sigVer-FIPS204),
commit `a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324` (2026-07-31), files `prompt.json` and `expectedResults.json`.

## What was kept, and why

The set has 12 test groups. Only group 3 is kept: parameter set `ML-DSA-65`, signature interface `external`, pre-hash `pure`.
It is the verification that RFC 9964 assigns to `alg: "ML-DSA-65"`: `ML-DSA.Verify` of FIPS 204 Algorithm 3, with a pure message.

Dropped:

- `ML-DSA-44` and `ML-DSA-87` groups, because `ML-DSA-65` is the only ML-DSA algorithm of the receipt profile.
- `preHash` groups (HashML-DSA), because RFC 9964 section 7.2 does not register them.
- `internal` groups (`ML-DSA.Verify_internal` and the external-mu variant), because no JOSE algorithm uses them.

The file keeps every test of the kept group, 15 of them, with the field names of the source. The only change is that
`testPassed` from `expectedResults.json` is merged into each test, and the other test groups are removed. The JSON is
re-indented.

All 15 tests carry a context between 0 and 255 bytes, and the verdict applies to that context. Twelve are expected to fail.
The three expected to pass (`tcId` 33, 43 and 44) use a non-empty context, so a verifier that always uses the empty
context, as RFC 9964 requires, must reject them. The only test with an empty context (`tcId` 39) is expected to fail.

## Licence

The ACVP-Server repository has no licence file. The notice below is the License section of its README at the commit above,
copied verbatim, as the notice asks. These vectors come from the National Institute of Standards and Technology
(NIST). The file here was changed on 2026-11-27 as described above: one test group kept, `testPassed` merged into each test, and the JSON re-indented.

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software. 
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
