# Official NIST ACVP Test Vectors

Any PQC implementation — whether a production library upgrade or a clean reference implementation — must be validated against NIST's official **Automated Cryptographic Validation Protocol (ACVP)** test vectors, not just happy-path round-trip tests.

## Upstream Sources

Official JSON prompt & expected-result files are published in [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files):

| Standard | ACVP Vector Suites | Critical Edge Cases to Verify |
| :--- | :--- | :--- |
| **FIPS 202** (SHA-3 / SHAKE) | `SHA3-256-2.0`, `SHA3-512-2.0`, `SHAKE-128-1.0`, `SHAKE-256-1.0` | Rate boundary padding (`135/136/137`, `167/168/169`), multi-block absorb, incremental XOF squeeze |
| **FIPS 203** (ML-KEM) | `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` | Non-canonical encapsulation key modulus check ($\ge 3329$ must refuse), **implicit rejection** on invalid ciphertext |
| **FIPS 204** (ML-DSA) | `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` | Context string domain separation (`0x00 \|\| len(ctx) \|\| ctx \|\| M`), hedged vs deterministic modes, invalid hint/norm refusal |
| **FIPS 205** (SLH-DSA) | `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, `SLH-DSA-sigVer-FIPS205` | Both `SHA2` and `SHAKE` parameter sets (`128s/f`, `192s/f`, `256s/f`), context domain separation, signature truncation refusal |

## Verification Contract

Before marking any implementation or cross-language wrapper compliant in this repo:

1. Pass 100% of official NIST ACVP `KeyGen` / `EncapDecap` / `SigGen` / `SigVer` vectors.
2. Verify differential parity against an independent oracle (e.g., OpenSSL 3.5+/4.x and Go `crypto/mlkem`).
3. Verify negative / malformed inputs (flipped bits, truncated buffers, non-canonical encodings) fail cleanly without leaking secrets.
