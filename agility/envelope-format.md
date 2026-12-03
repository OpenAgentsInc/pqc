# Crypto Agility: Versioned Envelopes & Size-Safe Schemas

The worst outcome of a PQC migration is spending a year hardcoding `ML-KEM-768` and `ML-DSA-65` everywhere — only to repeat the same rewrite if a parameter set or algorithm family needs to rotate again.

Design every cryptographic boundary to be **algorithm-agile** from day one.

---

## 1. Never Store or Transmit Bare Keys / Signatures

Always wrap keys, ciphertexts, and signatures in a **versioned, algorithm-tagged, length-delimited envelope** whose header is authenticated by the signature or AEAD associated data (AAD):

```json
{
  "v": 1,
  "alg": "hybrid-x25519-mlkem768-hkdf-sha256",
  "kid": "k_2026_12_primary",
  "ek": "<base64url>",
  "ct": "<base64url>",
  "nonce": "<base64url>",
  "ciphertext": "<base64url>"
}
```

For binary protocols, use a compact length-prefixed layout:

```text
+------------+--------------+------------+--------------------+------------------+
| version u8 | alg_id u16be | key_id u64 | sig_len u32be      | sig_bytes [...]  |
+------------+--------------+------------+--------------------+------------------+
```

### Mandatory Security Rules
1. **Bind `version` and `alg_id` into the signed payload / AEAD AAD** so an attacker cannot downgrade or cross-protocol replay an envelope.
2. **Enforce an explicit receiver allowlist** — never blindly accept `"alg": "none"` or a deprecated classical-only algorithm just because the header names it.
3. **Key ID (`kid`) identifies the key, NOT the algorithm policy:** look up the expected algorithm for `kid` from trusted key metadata and verify it matches the envelope header.

---

## 2. Database & Buffer Sizing Rules

Stop using fixed-length types sized for 32–64 byte classical crypto:

| Artifact | Classical Size | PQC Headroom Target | Recommended DB / Wire Type |
| :--- | ---: | ---: | :--- |
| Public Key | 32–256 B | up to 4 KB | `BYTEA` / `BLOB` / `TEXT` (no `VARCHAR(255)`) |
| KEM Ciphertext | 32–256 B | up to 4 KB | `BYTEA` / `BLOB` (length-prefixed) |
| Signature (ML-DSA) | 64–256 B | up to 8 KB | `BYTEA` / `BLOB` (keep out of 4 KB cookies) |
| Signature (SLH-DSA) | 64–256 B | up to 64 KB | `BYTEA` / `BLOB` / detached artifact file |

---

## 3. Clean Dual-Period Rotation Pattern

When migrating an active system without downtime:
1. **Phase 1 (Read Both):** Upgrade all verifiers/decapsulators to accept both `v1` (classical) and `v2` (hybrid PQC) envelopes.
2. **Phase 2 (Write Hybrid):** Flip producers/signers to emit `v2` hybrid envelopes (`X25519 + ML-KEM-768` or `Ed25519 + ML-DSA-65`).
3. **Phase 3 (Enforce Policy):** Flip verifiers to reject classical-only `v1` envelopes once legacy traffic drains to zero, and enforce the policy in CI.
