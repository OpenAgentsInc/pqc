# Phase 5 & Program Closeout — NIST PQC Triad (`FIPS 202 / 203 / 204 / 205`), Zero-Survivor Mutation Sweep & CBOM Hardening

**Date:** 2026-12-03  
**Issues:** [`OpenAgentsInc/coax#3`](https://github.com/OpenAgentsInc/coax/issues/3), [`OpenAgentsInc/pqc#2`](https://github.com/OpenAgentsInc/pqc/issues/2) (Tracking Closeout)

---

## 1. Executive Summary

All five phases of the OpenAgents Post-Quantum Cryptography hardening program ([`OpenAgentsInc/pqc#2`](https://github.com/OpenAgentsInc/pqc/issues/2)) are shipped and verified across `OpenAgentsInc/coax`, `OpenAgentsInc/openagents`, and `OpenAgentsInc/pqc`:

| Phase | Scope | Issue | Verification Summary |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Hybrid PQ TLS 1.3 (`X25519MLKEM768`), `tls-native.c`, CBOM & local `hooks/pre-push` gate | [`pqc#1`](https://github.com/OpenAgentsInc/pqc/issues/1) | `15/15` production domains negotiate `X25519MLKEM768`; OpenSSL 4.x + Apple `Network.framework` ASan/UBSan PQ TLS tests pass |
| **Phase 2** | FIPS 202 Streaming Sponge + FIPS 203 `ML-KEM-512/768/1024` + Hybrid KEM Envelope (`pqc_envelope.coax`) | [`coax#1`](https://github.com/OpenAgentsInc/coax/issues/1) | `683/683` FIPS 202 + `240/240` FIPS 203 NIST ACVP vectors; `1,240+` OpenSSL 4.x differential & implicit-rejection checks; `wasm32` |
| **Phase 3** | FIPS 204 `ML-DSA-44/65/87` + Hybrid Release Signing (`openagents.desktop.update.v2`) | [`coax#2`](https://github.com/OpenAgentsInc/coax/issues/2) | `480/480` FIPS 204 NIST ACVP vectors; live `2.5.0` hybrid `Ed25519 + ML-DSA-65` host-update packaging & verification |
| **Phase 4** | COSE/WebAuthn AKP Passkeys (`-48/-49/-50`), Agile JWKS, 16 KB Token Cap, `OA-Device-Proof: v2` & PQ Custody/Recovery | [`openagents#14312`](https://github.com/OpenAgentsInc/openagents/issues/14312) | `0` surviving mutants on `cose.coax`, `webauthn.coax`, `fi-jwks.coax`; `1,622/1,622` `#authority` checks across auth/recovery/custody |
| **Phase 5** | FIPS 205 `SLH-DSA` (`SHA2/SHAKE 128s/256s`), Zero-Survivor Mutation Sweep, Reference Oracle & Boundary CBOM | [`coax#3`](https://github.com/OpenAgentsInc/coax/issues/3) | `264/264` FIPS 205 NIST ACVP vectors (`1,667/1,667` total ACVP); `0` surviving mutants across FIPS 202/203/204/205; `reference/` C11+`wasm32` |

---

## 2. Official NIST ACVP & Differential Verification Matrix (`1,667 / 1,667` Vectors)

Verified continuously via `./tools/ci-check.sh` and `hooks/pre-push` (zero GitHub Actions; all gates run locally and in git hooks):

| Standard | Algorithms Verified | Official NIST ACVP Vectors | Independent Differential Oracle | `coax mutate` Survivors |
| :--- | :--- | ---: | :--- | ---: |
| **FIPS 202** | `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` (AFT + VOT) | `683 / 683` | OpenSSL 4.1.0 EVP | **`0`** (`370` mutants: `365` killed, `5` eq) |
| **FIPS 203** | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (`KeyGen`, `Encap`, `Decap`, implicit rejection) | `240 / 240` | OpenSSL 4.1.0 EVP + Go 1.24 `crypto/mlkem` | **`0`** (`655` mutants: `644` killed, `11` eq) |
| **FIPS 204** | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (`KeyGen`, pure/internal/external-$\mu$ `SigGen`, `SigVer`) | `480 / 480` | OpenSSL 4.1.0 EVP (`ASan/UBSan`) | **`0`** (`1,000` mutants: `980` killed, `20` eq) |
| **FIPS 205** | `SLH-DSA-SHA2-128s/128f/256s`, `SLH-DSA-SHAKE-128s/128f/256s` (`KeyGen`, pure/internal `SigGen`, `SigVer`) | `264 / 264` | OpenSSL 4.1.0 EVP (`ASan/UBSan`) + `wasm32` | **`0`** (`1,384` mutants: `1,349` killed, `35` eq) |
| **Total** | **Full NIST PQC Triad + Keccak Sponge** | **`1,667 / 1,667`** | **OpenSSL 4.1.0 + Go `crypto/mlkem` + `wasm32`** | **`0` survivors (`3,409` mutants)** |

> **Notable bug caught by `coax mutate` during Phase 5:** Mutation testing on `ml_kem.coax` (`mlkem_mod_q` boundary `3328 -> 3329`) exposed that `MLKEM_BARRETT_MUL` had been rounded up to `20642679` instead of `floor(2^36 / 3329) = 20642678`, which could overestimate `q_est` by `1` for inputs above `41,522,340`. Fixing `MLKEM_BARRETT_MUL` to `20642678` made Barrett reduction exact across the entire `[0, 2^27)` domain and killed the surviving boundary mutants.

---

## 3. Before / After CycloneDX 1.6 CBOM & Protocol-Pinned External Boundaries

### Before vs. After First-Party Footprint (`tools/repo-audit.sh`)

| Category | `openagents` (Phase 1) | `openagents` (Phase 5) | `coax` (Phase 1) | `coax` (Phase 5) | Final Disposition & Boundary Policy |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **PQC Present (`ML-KEM` / `ML-DSA` / `SLH-DSA`)** | `1` | `27` | `5` | `24` | Native FIPS 202/203/204/205 + hybrid envelopes/proofs shipped across TLS, release updates, passkeys, auth proofs, and custody (`coax@5e9df70`, `openagents@d5df125a7f`) |
| **RSA (key exchange / signing)** | `42` | `47` | `44` | `44` | Verify-only external OIDC JWKS (`fi-jwks.coax` agile selector prefers `ML-DSA` when advertised); zero new RSA key generation |
| **ECC / ECDSA (`P-256` / `P-384`)** | `77` | `81` | `91` | `92` | WebAuthn passkeys support COSE AKP `ML-DSA-44/65/87` (`-48/-49/-50`); device proofs upgraded to hybrid `OA-Device-Proof: v2` (`P-256 + ML-DSA-65`) |
| **Ed25519 / X25519 / Curve25519** | `37` | `54` | `29` | `35` | Wrapped in hybrid `X25519 + ML-KEM-768` (`pqc_envelope.coax`) and dual-signed `openagents.desktop.update.v2` (`Ed25519 + ML-DSA-65`) |
| **`secp256k1` (Bitcoin / Nostr L1)** | `267` | `276` | `232` | `232` | **`protocol-pinned-external-l1`** (see Section 3.1 below) |

### 3.1 Protocol-Pinned External L1 Boundary (`crypto-secp256k1`)

Bitcoin (`BIP-340` Schnorr / `BIP-341` Taproot) and Nostr (`NIP-01` event signatures) mandate `secp256k1` by external network consensus; OpenAgents cannot unilaterally substitute another curve on L1 wire events without breaking consensus interoperability. In [`cbom-openagents.cdx.json`](cbom-openagents.cdx.json) and [`cbom-coax.cdx.json`](cbom-coax.cdx.json), `crypto-secp256k1` is explicitly tagged with:

- `openagents:migrationPolicy = protocol-pinned-external-l1`
- `openagents:boundaryScope = external-consensus-protocol`
- `openagents:externalProtocols = Bitcoin BIP-340/BIP-341 Taproot, Nostr NIP-01`
- `openagents:localCustodyProtection = 256-bit symmetric AEAD (XChaCha20-Poly1305 / AES-256-GCM) at rest; hybrid X25519+ML-KEM-768 wrapping (openagents.nostr.custody-pq.v2) across OpenAgents channels`

All local key storage/backups use 256-bit symmetric AEAD (~128-bit post-quantum Grover security), and all OpenAgents-to-OpenAgents custody/recovery envelopes (`openagents.auth.recovery-notice.v2`, `openagents.nostr.custody-pq.v2`) wrap payloads in hybrid `X25519 + ML-KEM-768` to defeat *"harvest now, decrypt later"* capture of encrypted backups or sync channels.

---

## 4. Live Production Hybrid PQ TLS Proof (`15 / 15` Endpoints)

Verified live via `./tools/tls-check.sh --strict --timeout 10 --file hardening/prod-domains.txt`:

- All **15 / 15** active OpenAgents & Coax production domains (`openagents.com`, `www.openagents.com`, `auth.openagents.com`, `convex.openagents.com`, `convex-http.openagents.com`, `convex-staging.openagents.com`, `convex-http-staging.openagents.com`, `docs.openagents.com`, `voice.openagents.com`, `blog.openagents.com`, `coder.openagents.com`, `staging.openagents.com`, `testflight.openagents.com`, `coax.dev`, `www.coax.dev`) negotiate **`TLSv1.3` with `X25519MLKEM768` (`0x11ec`)**.
