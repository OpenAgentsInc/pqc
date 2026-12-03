# Phase 1 Hardening Report — Hybrid PQ TLS 1.3 (`X25519MLKEM768`), `tls-native.c` & Baseline CBOM

**Date:** 2026-12-03  
**Issue:** [`OpenAgentsInc/pqc#1`](https://github.com/OpenAgentsInc/pqc/issues/1) (Parent: [`OpenAgentsInc/pqc#2`](https://github.com/OpenAgentsInc/pqc/issues/2))

---

## 1. Live Endpoint TLS 1.3 Audit (`tools/tls-check.sh`)

Verified with `OpenSSL 4.1.0` (`./tools/tls-check.sh --strict --file hardening/prod-domains.txt`):

| Endpoint | Status | Negotiated Group | Cert Signature | Protocol / Cipher |
| :--- | :--- | :--- | :--- | :--- |
| `openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_128_GCM_SHA256` |
| `www.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `ecdsa_secp256r1_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `auth.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `convex.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `convex-http.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `convex-staging.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `convex-http-staging.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `docs.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_128_GCM_SHA256` |
| `voice.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `blog.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_128_GCM_SHA256` |
| `coder.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `staging.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `testflight.openagents.com:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| `coax.dev:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_128_GCM_SHA256` |
| `www.coax.dev:443` | `PQ-OK` | `X25519MLKEM768` | `rsa_pss_rsae_sha256` | `TLSv1.3 / TLS_AES_128_GCM_SHA256` |

### Self-Hosted VM Listeners Identified for Host Runtime Rollout
- `relay.openagents.com:443` & `relay-coax.openagents.com:443`: Currently negotiate TLS 1.3 classical `X25519`. `coax/platform/tls-native.c` (`cxtls_server_load`) now configures `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1` automatically when linked against OpenSSL 3.5+/4.x; VM runtime redeploy is tracked in `NEEDS_OWNER.md`.
- `room.openagents.com:443` & `room-staging.openagents.com:443`: Terminate TLS via Caddy (`X25519` TLS 1.3); tracked in `NEEDS_OWNER.md` for Caddy >= 2.10 (Go 1.24+ `X25519MLKEM768` default) binary upgrade.

---

## 2. Native Coax TLS Hardening (`OpenAgentsInc/coax`)

- **Hybrid PQ Group Preference (`coax/platform/tls-native.c`):**
  - Client (`cxtls_context`) and server (`cxtls_server_load`) explicitly configure `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1")` on OpenSSL 3.5+/4.x (with clean fallback to `X25519:prime256v1:secp384r1` if compiled against OpenSSL 3.0–3.4 without ML-KEM).
  - Updated `cxtls_set_peer_host` to use `SSL_set1_ipaddr`/`SSL_set1_dnsname` on OpenSSL 4.0+ (eliminating `-Wdeprecated-declarations` on `SSL_set1_host`) and updated `coax/platform/tls-env.sh` to recognize `OPENSSL_VERSION_MAJOR` `4` alongside `3`.
- **Negotiated Group Telemetry & Strict PQ Mode (`tls-native.h`, `coax/lib/net/transport.coax`):**
  - `cxtls_group(h)` and `cxtls_server_group(s)` return canonical IANA TLS 1.3 `NamedGroup` codepoints (`0x11ec` for `X25519MLKEM768`, `0x11eb` for `SecP256r1MLKEM768`, `0x11ed` for `SecP384r1MLKEM1024`, `0x001d` for `X25519`).
  - `cxtls_pq_strict(1)` and `cxtls_server_pq_strict(1)` enforce TLS 1.3 minimum + PQ-only groups (`X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`), rejecting classical peers with `CXTLS_PQ_REQUIRED` (`-16`).
- **Apple `Network.framework` (`coax/platform/tls-apple.inc`):**
  - Verified in `coax/tests/net/tls_pq.c` (`coax/tests/net/tls.sh` under ASan/UBSan) against an OpenSSL 4.1.0 `s_server -groups X25519MLKEM768` listener that rejects all classical groups: macOS `Network.framework` negotiates `X25519MLKEM768` out of the box.
  - Because `SecProtocolMetadata` does not expose negotiated key-share group IDs, `cxtls_group(h)` honestly returns `CXTLS_GROUP_UNKNOWN` (`0`) and `cxtls_pq_strict(1)` returns `CXTLS_UNSUPPORTED` (`-7`) unless compiled with `-DCXTLS_USE_OPENSSL`.

---

## 3. First-Party CycloneDX 1.6 CBOM Baseline

Generated after fixing `tools/repo-audit.sh` to exclude nested `**/node_modules/**`, `**/.pnpm-store/**`, and build artifacts relative to the scanned root:

| Category | `OpenAgentsInc/openagents` | `OpenAgentsInc/coax` | Migration Policy |
| :--- | ---: | ---: | :--- |
| RSA (key exchange / signing) | 42 | 44 | Verify-only / OIDC JWKS; first-party signing migrating to `ML-DSA` |
| ECC / ECDSA / P-256 / P-384 | 77 | 91 | Hybrid `P-256 + ML-DSA-65` (`OA-Device-Proof v2`, Phase 4) |
| `secp256k1` (Bitcoin / Nostr L1) | 267 | 232 | `protocol-pinned-external`; OA-to-OA channels PQ-wrapped in Phase 4 |
| Ed25519 / X25519 / Curve25519 | 37 | 29 | Hybrid `X25519 + ML-KEM-768` (Phase 2) & `Ed25519 + ML-DSA-65` (Phase 3) |
| Diffie-Hellman (DH / ECDH) | 90 | 73 | Hybrid `ML-KEM-768` envelope (`pqc_envelope.coax`, Phase 2) |
| TLS Group / Cipher Configs | 0 | 1 | `X25519MLKEM768` enforced (`coax/platform/tls-native.c`) |
| PQC Present (ML-KEM/ML-DSA/SLH-DSA) | 1 | 5 | Expanding across Phases 2–5 |

Committed CBOM artifacts:
- [`cbom-openagents.cdx.json`](cbom-openagents.cdx.json)
- [`cbom-coax.cdx.json`](cbom-coax.cdx.json)
