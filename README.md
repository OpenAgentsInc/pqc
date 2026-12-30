# OpenAgents PQC

Practical **Post-Quantum Cryptography (PQC)** engineering: plain-English **101** guides, runnable inspection & migration tools, copy-pasteable configs, vetted-library examples, and our public PQC hardening log.

> **TL;DR (Updated Dec 30, 2026):** The [Dec 30 ODNI/ONCD/NSA/CISA/NIST Follow-Up Statement](101/DEC-30-2026-ADVISORY.md) splits classical public-key triage into two tiers: **mitigate DSA, deprecated DH groups (IKE 22–24), and elliptic-curve pairings immediately**, and **accelerate PQC migration for prime-field elliptic curves smaller than `P-384` (`P-256`, `Ed25519`, `X25519`, and Bitcoin/Nostr's `secp256k1`)** — using `P-384`/`P-521` only as an interim bridge where PQC is not yet available. Enable **hybrid PQ TLS (`X25519MLKEM768` / `SecP384r1MLKEM1024`)** today, inventory your stack (**CBOM**), and roll out **ML-DSA** / **SLH-DSA** with crypto agility.

---

## 60-Second Quickstart

### 1. Check if a domain negotiates Hybrid Post-Quantum TLS (`X25519MLKEM768`)

Requires OpenSSL 3.5+ / 4.x (`brew install openssl` on macOS):

```sh
./tools/tls-check.sh cloudflare.com github.com yourdomain.com
```

### 2. Scan a repository for classical public-key crypto footprints

```sh
./tools/repo-audit.sh /path/to/your/repo
```

### 3. Run a zero-dependency Hybrid `X25519 + ML-KEM-768` handshake in Go (Go 1.24+)

```sh
cd examples/go-hybrid-kem
go test -v ./...
go run .
```

### 4. Generate & verify real FIPS 203 / 204 / 205 keys with OpenSSL CLI

```sh
./examples/openssl-cli/demo.sh
```

---

## Repository Map

| Path | What's inside |
| :--- | :--- |
| [`101/`](101/README.md) | **PQC 101** walkthrough, the **[Dec 30, 2026 USG Advisory & Bitcoin/ECC breakdown](101/DEC-30-2026-ADVISORY.md)**, NIST FIPS 203/204/205 overview, and exact byte-size / breakage [cheatsheet](101/CHEATSHEET.md). |
| [`tools/`](tools/) | Runnable CLI utilities: [`tls-check.sh`](tools/tls-check.sh) (live hybrid PQ TLS probe), [`repo-audit.sh`](tools/repo-audit.sh) (codebase crypto inventory), and a starter [`cbom-template.json`](tools/cbom-template.json). |
| [`examples/`](examples/) | Working examples using vetted stacks: [`go-hybrid-kem/`](examples/go-hybrid-kem/) (Go stdlib `X25519 + ML-KEM-768`), [`openssl-cli/`](examples/openssl-cli/) (FIPS 203/204/205 CLI demo), and [`hybrid-tls/`](examples/hybrid-tls/) (nginx config + browser check). |
| [`agility/`](agility/envelope-format.md) | Crypto-agility patterns: versioned algorithm-tagged envelopes and how to avoid fixed-size buffer/schema breakage. |
| [`vectors/`](vectors/README.md) | **1,667** official NIST ACVP Known-Answer Test (KAT) vectors & automated runners for FIPS 202/203/204/205. |
| [`reference/`](reference/README.md) | Auditable, zero-survivor mutation-tested Coax (`C11` / `wasm32`) reference implementations & differential oracle. |
| [`hardening/`](hardening/2026-12-30-usg-followup-advisory.md) | Public engineering log of OpenAgents' PQC hardening across Phases 1–5 + [Dec 30, 2026 USG follow-up audit](hardening/2026-12-30-usg-followup-advisory.md) — CBOMs, live TLS proofs, and ACVP/mutation metrics. |

---

## Recommended Migration Order

1. **Inventory & Kill Tier 1 Immediately (Day 1):** Run [`tools/repo-audit.sh`](tools/repo-audit.sh) to build a CycloneDX 1.6 CBOM ([`tools/cbom-template.json`](tools/cbom-template.json)) and immediately eliminate or isolate **Tier 1** targets flagged on Dec 30, 2026: **DSA**, **deprecated DH groups (IKE 22–24 / RFC 5114)**, and **elliptic-curve pairings (BN254 / BLS12-381)**.
2. **Confidentiality First (This Week):** Enable hybrid **`X25519MLKEM768`** / **`SecP384r1MLKEM1024`** on edge/TLS termination and clients to stop *"harvest now, decrypt later"* (using `secp384r1` if a classical interim fallback is required).
3. **Crypto Agility & Size Audit (This Month):** Replace hardcoded key/signature lengths and unversioned wire formats ([`agility/envelope-format.md`](agility/envelope-format.md)) before swapping algorithms.
4. **Accelerate Sub-384-Bit ECC & Signatures:** Transition **`P-256`**, **`Ed25519`**, and routine signing to **ML-DSA (FIPS 204)** (or interim `P-384`/`P-521` where PQC isn't yet supported), use hash-based **SLH-DSA (FIPS 205)** for long-lived root trust anchors, and enforce strict protocol-boundary hygiene for external `secp256k1` chains like Bitcoin & Nostr ([details](101/DEC-30-2026-ADVISORY.md#3-direct-impact-on-bitcoin-secp256k1-nostr-and-crypto-ecosystems)).

---

## License

Apache License 2.0 — see [LICENSE](LICENSE). For production deployments, always use vetted cryptographic libraries; see [SECURITY.md](SECURITY.md).
