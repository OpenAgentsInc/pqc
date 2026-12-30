# Hardening Audit — Dec 30, 2026 USG Follow-Up Joint Statement (Tier 1 / Tier 2 Triage, Bitcoin `secp256k1` & 18/18 PQ TLS)

**Date:** 2026-12-30  
**Advisory:** [ODNI / ONCD / NSA / CISA / NIST — USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)  
**Guide:** [`101/DEC-30-2026-ADVISORY.md`](../101/DEC-30-2026-ADVISORY.md)

---

## 1. Summary of Audit Findings

Following the December 30, 2026 USG follow-up statement, we upgraded [`tools/repo-audit.sh`](../tools/repo-audit.sh) to detect **Tier 1 immediate-mitigation primitives** (`DSA`, deprecated DH groups `IKE 22–24 / RFC 5114`, and elliptic-curve pairings `BN254 / BLS12-381`) and to split **Tier 2 sub-384-bit prime-field ECC** (`P-256`, `secp256k1`, `Ed25519/X25519`) from **interim-approved `P-384 / P-521`**, then re-audited `OpenAgentsInc/openagents` (`49c885d1c0`), `OpenAgentsInc/coax` (`fde3ea6`), and all active production TLS endpoints:

1. **Zero production Tier 1 exposure (`DSA`, IKE DH 22–24, Pairings):**
   - `OpenAgentsInc/openagents`: **`0`** DSA, **`0`** deprecated DH groups, **`0`** elliptic-curve pairings. Our ZK rate-limiting nullifier contract (`openagents.zk.rln.v1`) is a hash-only FRI-STARK over Goldilocks (`BLAKE3` / `Poseidon2`, zero curves and zero pairings).
   - `OpenAgentsInc/coax`: **`0`** DSA, **`0`** deprecated DH groups, and **`3`** files matching pairing curves (`coax/lib/crypto/bls12_381.coax`, `coax/lib/crypto/bn254.coax`, `coax/perf/crypto-bench.coax`). Cross-repo verification confirms **zero production callers** in either `openagents` or `coax` — these remain strictly standalone library/benchmark modules and are not permitted in production auth, custody, or settlement paths.
2. **Expanded First-Party PQC Footprint:**
   - First-party PQC files (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `SHRINCS`, `X25519MLKEM768`) grew from `27 -> 81` in `OpenAgentsInc/openagents` and `24 -> 39` in `OpenAgentsInc/coax` since Phase 5 (Dec 3, 2026).
3. **18 / 18 Active Production Domains Verified `PQ-OK` (`X25519MLKEM768`):**
   - All previously pending self-hosted relay and room endpoints (`relay.openagents.com`, `relay-coax.openagents.com`, `room.openagents.com`, `room-staging.openagents.com`) plus the stateless E2EE push relay (`notify.openagents.com`) now negotiate **`TLSv1.3` with `X25519MLKEM768`** live.
   - `docs.openagents.com` and `blog.openagents.com` already present `ecdsa_secp384r1_sha384` leaf certificates alongside `X25519MLKEM768`.
   - Two legacy hostnames from Dec 3 (`auth.openagents.com`, `coder.openagents.com`) are retired/unattached (TCP reset on port 443) and were removed from [`prod-domains.txt`](prod-domains.txt).

---

## 2. Updated CycloneDX 1.6 CBOM Snapshot (Dec 30, 2026)

Generated cleanly via `./tools/repo-audit.sh --cbom ... --timestamp 2026-12-30T23:05:00Z`:

| Category | Dec 30 USG Tier | `openagents` (`49c885d1c0`) | `coax` (`fde3ea6`) | Disposition & Policy |
| :--- | :--- | ---: | ---: | :--- |
| **DSA** | `tier1-immediate-mitigation` | **`0`** | **`0`** | Clean — zero classical finite-field DSA. |
| **Deprecated DH Groups (IKE 22–24 / RFC 5114)** | `tier1-immediate-mitigation` | **`0`** | **`0`** | Clean — zero RFC 5114 / small-subgroup DH. |
| **ECC Pairings (`BN254` / `BLS12-381`)** | `tier1-immediate-mitigation` | **`0`** | **`3`** | **Zero production callers**; standalone Coax library + `crypto-bench.coax` only. Production ZK (`openagents.zk.rln.v1`) is hash-only FRI-STARK. |
| **Prime-Field ECC < P-384 (`P-256` / ECDSA)** | `tier2-accelerated-pqc` | `67` | `99` | Hybrid `P-256 + ML-DSA-65` (`OA-Device-Proof: v2`), WebAuthn COSE AKP `ML-DSA` (`-48/-49/-50`); interim `P-384` where third-party ecosystems lack PQC. |
| **`secp256k1` (Bitcoin / Nostr L1)** | `tier2-accelerated-pqc` | `124` | `245` | **`protocol-pinned-external-l1`** — see Section 3 below. |
| **Ed25519 / X25519 / Curve25519** | `tier2-accelerated-pqc` | `164` | `54` | Hybrid `X25519 + ML-KEM-768` (`OA3E v3`, TLS `X25519MLKEM768`, `pqc_envelope.coax`) and dual-signed `Ed25519 + ML-DSA-65` (`openagents.desktop.update.v2`). |
| **Prime-Field ECC `P-384` / `P-521`** | `interim-approved-cnsa1` | `3` | `16` | Interim NIST/CNSA 1.0 approved (AMD SEV-SNP attestation, Coax `p384.coax`/`p521.coax`, TLS fallback). |
| **RSA (key exchange / signing)** | `legacy-migrate-to-pqc` | `42` | `44` | Verify-only external OIDC JWKS (`fi-jwks.coax` prefers `ML-DSA` when advertised); zero new RSA keygen. |
| **Diffie-Hellman (DH / ECDH)** | `legacy-migrate-to-pqc` | `35` | `84` | Wrapped in hybrid `ML-KEM-768` (`OA3E v3` / `pqc_envelope.coax`). |
| **TLS Group / Cipher Configs** | `pqc-target` | `1` | `1` | Hybrid PQ TLS enforced (`X25519MLKEM768` / `SecP384r1MLKEM1024`). |
| **PQC Present (`ML-KEM`/`ML-DSA`/`SLH-DSA`/`SHRINCS`)** | `pqc-target` | **`81`** | **`39`** | FIPS 202/203/204/205 ACVP verified (`1,667/1,667`, `0` mutation survivors) + Dual-Mode `SHRINCS`. |

Committed updated CBOMs:
- [`cbom-openagents.cdx.json`](cbom-openagents.cdx.json)
- [`cbom-coax.cdx.json`](cbom-coax.cdx.json)

---

## 3. Bitcoin & Nostr (`secp256k1` Tier 2) Operational Posture

Because the Dec 30 statement places **prime-field elliptic curves smaller than `P-384`** in Tier 2 for private-sector accelerated migration, [`cbom-openagents.cdx.json`](cbom-openagents.cdx.json) and [`cbom-coax.cdx.json`](cbom-coax.cdx.json) now tag `crypto-secp256k1` with both `openagents:usgDec30Tier = tier2-accelerated-pqc` and `openagents:bitcoinUtxoGuidance`:

- **Cold storage / treasuries:** Prefer fresh, single-use `P2WPKH` (`bc1q...`) / `P2WSH` (hash-hidden pubkeys) over Taproot `P2TR` (`bc1p...`, which exposes the 32-byte tweaked pubkey directly on-chain) until Bitcoin activates a post-quantum output type; enforce zero address reuse.
- **Hot L2 / Spark wallets:** Keep Breez Spark L2 (`0.32.0`) and Lightning balances bounded strictly to operational spending and contributor settlement; never use hot L2 wallets as long-term cold treasuries.
- **Nostr confidentiality:** Never rely on bare `NIP-44` (`secp256k1` ECDH) for long-term confidential traffic; wrap OpenAgents-to-OpenAgents custody/sync payloads inside `openagents.nostr.custody-pq.v2` (`X25519 + ML-KEM-768 + XChaCha20-Poly1305`) and keep local vaults sealed with 256-bit symmetric AEAD (`AES-256-GCM` / `XChaCha20-Poly1305`).
- **Hash-based Bitcoin PQ readiness:** OpenAgents ships Dual-Mode **SHRINCS** (`32 B` pubkeys, `659 B` stateful / `4,321 B` stateless hash-based signatures) alongside FIPS 205 **SLH-DSA**, tracking Bitcoin BIP-360 / P2QRH standardization.

---

## 4. Live Production Hybrid PQ TLS Verification (`18 / 18` Endpoints)

Verified live on December 30, 2026 via `./tools/tls-check.sh --strict --timeout 10 --file hardening/prod-domains.txt` (`OpenSSL 4.1.0`):

- **18 / 18** active endpoints negotiate **`TLSv1.3` with `X25519MLKEM768` (`0x11ec`)**:
  `openagents.com`, `www.openagents.com`, `notify.openagents.com`, `relay.openagents.com`, `relay-coax.openagents.com`, `room.openagents.com`, `room-staging.openagents.com`, `convex.openagents.com`, `convex-http.openagents.com`, `convex-staging.openagents.com`, `convex-http-staging.openagents.com`, `docs.openagents.com`, `voice.openagents.com`, `blog.openagents.com`, `staging.openagents.com`, `testflight.openagents.com`, `coax.dev`, `www.coax.dev`.
