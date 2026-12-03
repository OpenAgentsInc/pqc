# PQC 101: Post-Quantum Cryptography for Engineers

A plain-English, practical guide to NIST's post-quantum cryptography standards and how to migrate real systems without breaking production.

---

## 1. Why This Matters Now

Most public-key cryptography deployed on the internet today — **RSA**, **Diffie-Hellman (DH)**, and **Elliptic Curve Cryptography (ECC: ECDSA, ECDH, Ed25519, secp256k1)** — relies on two mathematical problems: **integer factorization** and **discrete logarithms**.

Two forces have compressed the migration timeline:

1. **Harvest Now, Decrypt Later (HNDL):** Encrypted traffic captured today can be stored and decrypted years later once an attacker can break classical key exchange. That makes **key exchange / confidentiality** urgent *before* any practical break exists.
2. **Accelerated Timelines (EO 14412 & Dec 2, 2026 Statements):** In June 2026, U.S. Executive Order 14412 set accelerated federal PQC deadlines and pushed Cryptographic Bills of Materials (CBOMs). On December 2, 2026, ONCD, NSA, and CISA — alongside a joint statement from Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle — urged organizations to accelerate migration to NIST PQC standards *"as soon as possible"* after frontier AI math discoveries impacted the security outlook for some classical cryptography currently in use.

**Key calibration:** Classical public-key crypto is **not** broken at scale today. Treat this as *"the old 2030–2035 migration buffer is gone; move deliberately now while you can test cleanly."*

*(Note: Symmetric algorithms like **AES-256** and cryptographic hashes like **SHA-256 / SHA-3** are **not** broken by Shor's algorithm and remain strong with adequate key/output sizes.)*

---

## 2. The Three Finalized NIST Standards

In August 2024, NIST finalized its first three Post-Quantum Cryptography Federal Information Processing Standards (FIPS):

| Standard | Algorithm | Original Name | Purpose | Math Foundation |
| :--- | :--- | :--- | :--- | :--- |
| **FIPS 203** | **ML-KEM** | CRYSTALS-Kyber | Key encapsulation / encryption | Structured lattices (Module-LWE) |
| **FIPS 204** | **ML-DSA** | CRYSTALS-Dilithium | Primary digital signatures | Structured lattices (Module-LWE / Module-SIS) |
| **FIPS 205** | **SLH-DSA** | SPHINCS+ | Backup digital signatures | Stateless hash trees (SHA-2 / SHAKE) |

### How to pick between them

- **Use ML-KEM (FIPS 203)** for establishing shared symmetric keys (TLS handshakes, encrypted messaging, envelope encryption). Default parameter set for most systems: **`ML-KEM-768`** (NIST Level 3), or **`ML-KEM-1024`** (Level 5) for highest-assurance links.
- **Use ML-DSA (FIPS 204)** for everyday digital signatures (TLS certificates, API tokens, code signing, auth). Default parameter set: **`ML-DSA-65`** (Level 3) or **`ML-DSA-87`** (Level 5).
- **Use SLH-DSA (FIPS 205)** for **long-lived root keys, release-signing roots, and high-assurance trust anchors**. Because SLH-DSA relies *only* on cryptographic hash functions (SHA-256/SHA-512/SHAKE256) and has zero algebraic/lattice structure, it protects you even if a future mathematical breakthrough weakens lattice assumptions. Tradeoff: much larger signatures (7.8 KB – 49 KB) and slower signing.

*(A fourth selected signature scheme, **FALCON / FN-DSA (FIPS 206)**, and non-lattice backup KEM standardization are tracked separately by NIST for use cases requiring smaller signatures or KEM diversity.)*

---

## 3. Always Use Hybrid Mode During Transition

During migration, **do not immediately replace** a battle-tested classical algorithm with a standalone PQ algorithm unless required by a closed protocol. Combine them:

- **Key Exchange:** `X25519 + ML-KEM-768` (standardized in TLS 1.3 as **`X25519MLKEM768`**)
  - Derive the session key by feeding *both* shared secrets + context through a KDF (`HKDF` or `SHA3-256`).
  - An attacker must break **both** X25519 *and* ML-KEM-768 to recover the session key.
- **Signatures:** Composite/dual signatures (`Ed25519` or `ECDSA` + `ML-DSA-65`) where wire budgets allow, with versioned algorithm tags so verifiers can enforce policy cleanly.

See [`examples/go-hybrid-kem/`](../examples/go-hybrid-kem/) for a complete zero-dependency Go implementation of hybrid `X25519 + ML-KEM-768`.

---

## 4. What Actually Breaks in Production

The hardest part of PQC migration is usually **not** the cryptography — it's every piece of application code that implicitly assumed keys and signatures are 32–64 bytes:

- **Database columns** (`VARCHAR(256)` for public keys or signatures suddenly overflow).
- **HTTP headers & JWTs** (a signed JWT with `ML-DSA-65` jumps by ~4.4 KB Base64URL, blowing past 4 KB cookie limits and default proxy header buffers).
- **UDP / DNS / QUIC initial packets** (larger ClientHello with `X25519MLKEM768` can trigger fragmentation on broken middleboxes).
- **Fixed-size binary wire structs** (`sig: [64]u8` hardcoded in parsers).

Check [`CHEATSHEET.md`](CHEATSHEET.md) for the exact byte sizes and [`agility/envelope-format.md`](../agility/envelope-format.md) for versioned envelope patterns.

---

## 5. Practical 4-Step Migration Checklist

1. **Inventory & CBOM:** Scan your repos ([`../tools/repo-audit.sh`](../tools/repo-audit.sh)) and document every classical public-key usage in a CycloneDX CBOM ([`../tools/cbom-template.json`](../tools/cbom-template.json)).
2. **Turn on Hybrid PQ TLS:** Upgrade edge proxies/CDNs/clients to negotiate `X25519MLKEM768` and verify live with [`../tools/tls-check.sh`](../tools/tls-check.sh).
3. **Make Protocols Crypto-Agile:** Version every key/ciphertext/signature envelope and remove fixed-size assumptions so future algorithm rotations don't require another multi-year rewrite.
4. **Upgrade Signatures & Root Trust:** Roll out **ML-DSA** for routine signing and **SLH-DSA** for root keys and release signing, verified against official NIST ACVP vectors ([`../vectors/`](../vectors/README.md)).

---

## Primary References

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST PQC Announcement (Aug 2024)](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)
- [ONCD / NSA / CISA Joint Statement (Dec 2, 2026)](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
