# PQC 101: Post-Quantum Cryptography for Engineers

A plain-English, practical guide to NIST's post-quantum cryptography standards and how to migrate real systems without breaking production.

---

## 1. Why This Matters Now

Most public-key cryptography deployed on the internet today — **RSA**, **Diffie-Hellman (DH)**, and **Elliptic Curve Cryptography (ECC: ECDSA, ECDH, Ed25519, secp256k1)** — relies on two mathematical problems: **integer factorization** and **discrete logarithms**.

Two forces have compressed the migration timeline:

1. **Harvest Now, Decrypt Later (HNDL):** Encrypted traffic captured today can be stored and decrypted years later once an attacker can break classical key exchange. That makes **key exchange / confidentiality** urgent *before* any practical break exists.
2. **Accelerated Timelines (EO 14412 & Dec 2 / Dec 30, 2026 USG Statements):** In June 2026, U.S. [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) set accelerated federal PQC deadlines and pushed Cryptographic Bills of Materials (CBOMs). On December 2, 2026, ONCD, NSA, and CISA — alongside Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle — urged accelerated PQC migration following mathematical discoveries by U.S. frontier SI labs. On **December 30, 2026**, **ODNI, ONCD, NSA, CISA, and NIST** issued a [Follow-Up Joint Statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) naming specific private-sector priorities:
   - **Mitigate immediately (Tier 1 — "most vulnerable"):** **DSA**, **deprecated Diffie-Hellman groups** (e.g., IKE groups 22, 23, 24 / RFC 5114), and **Elliptic Curve Pairing-based cryptography** (e.g., BN254, BLS12-381).
   - **Quickly transition to PQC (Tier 2 — "accelerated timeline"):** **Prime Field Elliptic Curves other than `P-384` or `P-521`** — explicitly citing ECDH `P-256`, ECDSA `P-256`, and `Ed25519` (and mathematically encompassing `X25519` and Bitcoin/Nostr's **`secp256k1`**).
   - **Interim bridge:** Where PQC is not yet feasible, migrate to NIST-approved interim algorithms (`P-384` / `P-521` / CNSA 1.0) while preparing full PQC cutover. Notably, RSA was omitted from the targeted 4-item list, indicating a discrete-logarithm / ECDLP focus rather than generic factoring.

See **[`DEC-30-2026-ADVISORY.md`](DEC-30-2026-ADVISORY.md)** for the full cryptographic analysis, triage checklist, and **Bitcoin (`secp256k1`) / Nostr / pairing-ZK impact breakdown**.

**Key calibration:** Classical public-key crypto is **not** broken publicly at scale tonight, and Tier 2 curves are explicitly distinguished from Tier 1 immediate mitigations — but the old 2030–2035 migration buffer is gone. Move immediately on Tier 1 dependencies and deliberately now on Tier 2 / HNDL surfaces while you can test cleanly.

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

1. **Inventory & Kill Tier 1 Immediately:** Scan your repos ([`../tools/repo-audit.sh`](../tools/repo-audit.sh)) to build a CycloneDX 1.6 CBOM ([`../tools/cbom-template.json`](../tools/cbom-template.json)), and immediately eliminate or isolate any **DSA**, **deprecated DH groups (IKE 22–24)**, or **elliptic-curve pairings**.
2. **Turn on Hybrid PQ TLS:** Upgrade edge proxies/CDNs/clients to negotiate `X25519MLKEM768` / `SecP384r1MLKEM1024` and verify live with [`../tools/tls-check.sh`](../tools/tls-check.sh).
3. **Make Protocols Crypto-Agile:** Version every key/ciphertext/signature envelope and remove fixed-size assumptions so future algorithm rotations don't require another multi-year rewrite.
4. **Accelerate Sub-384-Bit ECC & Upgrade Signatures / Root Trust:** Transition `P-256`, `Ed25519`, and routine signing to **ML-DSA** (using `P-384`/`P-521` only as an interim bridge where needed), deploy **SLH-DSA** for root keys and release signing, verify against official NIST ACVP vectors ([`../vectors/`](../vectors/README.md)), and enforce strict boundary hygiene on protocol-pinned `secp256k1` ecosystems ([`DEC-30-2026-ADVISORY.md`](DEC-30-2026-ADVISORY.md)).

---

## Primary References

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST PQC Announcement (Aug 2024)](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)
- [ODNI / ONCD / NSA / CISA / NIST — USG Follow-Up Joint Statement on PQC (Dec 30, 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
- [ONCD / NSA / CISA Joint Statement (Dec 2, 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [NSA CSA — *Immediate Actions to Push Toward Post-Quantum* (Dec 1, 2026, PDF)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [Executive Order 14412 (June 2026)](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/)
- [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions)
