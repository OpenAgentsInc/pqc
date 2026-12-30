# PQC Byte-Size & Production Breakage Cheatsheet

Exact standardized byte sizes from NIST FIPS 203, FIPS 204, and FIPS 205 compared against classical algorithms, plus the **Dec 30, 2026 USG Priority Matrix**.

---

## 0. Dec 30, 2026 USG Triage Priority Matrix

| Tier | Algorithms | Recommended Action |
| :--- | :--- | :--- |
| **Tier 1 (Immediate)** | **DSA**, **Deprecated DH groups (IKE 22–24 / RFC 5114)**, **Elliptic Curve Pairings (BN254, BLS12-381)** | Mitigate immediately (disable/replace, add compensating controls or outer PQC layer). |
| **Tier 2 (Accelerated)** | **Prime-Field ECC < P-384** (`P-256`, `Ed25519`, `X25519`, **`secp256k1`**) | Quickly transition to NIST PQC (`ML-KEM`, `ML-DSA`, `SLH-DSA`), or interim `P-384`/`P-521` where PQC isn't yet supported. |
| **Interim Approved** | **`P-384`**, **`P-521`**, **CNSA 1.0** *(RSA omitted from Dec 30 list)* | Acceptable temporary bridge while completing full PQC migration. |
| **Quantum-Safe** | **`AES-256-GCM`**, **`XChaCha20-Poly1305`**, **`SHA-256/512`**, **`SHA-3`**, **`Argon2id`/`scrypt`** | No emergency change required. |

See [`DEC-30-2026-ADVISORY.md`](DEC-30-2026-ADVISORY.md) for Bitcoin/Nostr UTXO exposure tiers and full guidance.

---

## 1. Key Encapsulation / Key Exchange (KEM)

| Algorithm | Category | Public Key | Secret Key | Ciphertext / Share | Shared Secret |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **X25519** *(classical, Tier 2)* | ~128-bit classical | 32 B | 32 B | 32 B | 32 B |
| **P-256 ECDH** *(classical, Tier 2)* | ~128-bit classical | 65 B *(33 B comp.)* | 32 B | 65 B | 32 B |
| **P-384 ECDH** *(interim CNSA 1.0)* | ~192-bit classical | 97 B *(49 B comp.)* | 48 B | 97 B | 48 B |
| **RSA-2048 OAEP** *(classical)* | ~112-bit classical | 256 B | ~1,192 B | 256 B | — |
| **ML-KEM-512** (FIPS 203) | NIST Level 1 | 800 B | 1,632 B *(or 64 B seed)* | 768 B | 32 B |
| **ML-KEM-768** (FIPS 203) *(recommended default)* | NIST Level 3 | **1,184 B** | 2,400 B *(or 64 B seed)* | **1,088 B** | 32 B |
| **ML-KEM-1024** (FIPS 203) | NIST Level 5 | 1,568 B | 3,168 B *(or 64 B seed)* | 1,568 B | 32 B |
| **X25519MLKEM768** *(TLS 1.3 hybrid)* | Hybrid Level 3 | **1,216 B** | — | **1,120 B** | 64 B *(pre-KDF)* |
| **SecP384r1MLKEM1024** *(TLS 1.3 hybrid)* | Hybrid Level 5 | **1,665 B** | — | **1,665 B** | 80 B *(pre-KDF)* |

---

## 2. Digital Signatures

| Algorithm | Category | Public Key | Secret Key | Signature | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Ed25519** *(classical, Tier 2)* | ~128-bit classical | 32 B | 32 B *(seed)* | 64 B | Tiny, fast; accelerate to ML-DSA |
| **ECDSA P-256 / secp256k1** *(classical, Tier 2)* | ~128-bit classical | 33 / 65 B | 32 B | 64–72 B | Tiny, fast; sub-384-bit prime-field ECC |
| **ECDSA P-384** *(interim CNSA 1.0)* | ~192-bit classical | 49 / 97 B | 48 B | 96–104 B | Interim NIST/USG bridge until PQC |
| **RSA-2048 PSS** *(classical)* | ~112-bit classical | 256 B | ~1,192 B | 256 B | Slow keygen |
| **ML-DSA-44** (FIPS 204) | NIST Level 2 | 1,312 B | 2,560 B *(or 32 B seed)* | **2,420 B** | Fast |
| **ML-DSA-65** (FIPS 204) *(recommended default)* | NIST Level 3 | **1,952 B** | 4,032 B *(or 32 B seed)* | **3,309 B** | Best overall balance |
| **ML-DSA-87** (FIPS 204) | NIST Level 5 | 2,592 B | 4,896 B *(or 32 B seed)* | **4,627 B** | High security |
| **SLH-DSA-128s** (FIPS 205) | NIST Level 1 (hash) | **32 B** | 64 B | **7,856 B** | Smaller sig, slower sign |
| **SLH-DSA-128f** (FIPS 205) | NIST Level 1 (hash) | **32 B** | 64 B | **17,088 B** | Faster sign, larger sig |
| **SLH-DSA-192s** (FIPS 205) | NIST Level 3 (hash) | 48 B | 96 B | 16,224 B | Hash-only |
| **SLH-DSA-192f** (FIPS 205) | NIST Level 3 (hash) | 48 B | 96 B | 35,664 B | Hash-only |
| **SLH-DSA-256s** (FIPS 205) | NIST Level 5 (hash) | 64 B | 128 B | **29,792 B** | Root / firmware anchor |
| **SLH-DSA-256f** (FIPS 205) | NIST Level 5 (hash) | 64 B | 128 B | **49,856 B** | Fastest Level 5 hash-only |

*(Note: For ML-KEM and ML-DSA, private keys can be stored compactly as their 64-byte / 32-byte generation seeds and expanded on load, avoiding multi-kilobyte secret-storage bloat.)*

---

## 3. What Usually Breaks When You Upgrade

Check these six failure modes before rolling out PQC:

1. **Cookies & HTTP Headers:** An `ML-DSA-65` signature is 3,309 bytes raw ($\approx$ 4,412 bytes Base64URL). Putting an ML-DSA JWT inside a browser cookie immediately exceeds the **4,096-byte cookie limit** and can hit 8 KB proxy header caps (`nginx` `large_client_header_buffers`).
2. **Database Columns:** Any `VARCHAR(255)` / `BYTEA` check constraint / index key sized for 64-byte ECDSA or 256-byte RSA signatures will reject PQC signatures.
3. **TLS ClientHello & Middleboxes:** `X25519MLKEM768` adds ~1.2 KB to the TLS 1.3 `ClientHello`, pushing it past a single 1,500-byte Ethernet MTU. Legacy firewalls, DPI boxes, or buggy TLS proxies that assume a 1-packet ClientHello can stall or drop connections.
4. **TLS Certificate Chains:** A 3-cert chain (leaf + intermediate + root) signed with `ML-DSA-65` adds ~15–20 KB to the handshake. Budget accordingly and test TLS handshake latency on constrained mobile networks.
5. **UDP / DNSSEC / QUIC:** Protocols constrained by 1,232–1,400 byte UDP payloads need careful fragmentation handling or TCP fallback when moving to ML-DSA / SLH-DSA.
6. **Hardcoded Struct Layouts & Buffers:** Audit every `[32]u8` / `[64]u8` key or signature array in C/Rust/Go/Coax wire codecs — switch to length-prefixed, algorithm-tagged envelopes ([`../agility/envelope-format.md`](../agility/envelope-format.md)).
