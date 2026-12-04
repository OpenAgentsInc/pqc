# Reference Implementations & Differential Test Oracle

> **Production note:** For production deployments, always use vetted mainstream libraries (OpenSSL 3.5+/4.x, BoringSSL, AWS-LC, Go `crypto/mlkem`, JDK JCA). See [`../SECURITY.md`](../SECURITY.md).

This directory publishes the auditable, zero-survivor mutation-tested **[Coax](https://github.com/OpenAgentsInc/coax)** reference implementations (and their standalone generated `C11` / `wasm32` translation units) across all four NIST post-quantum standards:

| Module | Coax Source | Generated C11 / Header | Standard & Scope | `coax mutate` | NIST ACVP Vectors |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FIPS 202** | [`coax/sha3.coax`](coax/sha3.coax) | [`c11/sha3.c`](c11/sha3.c), [`c11/sha3.h`](c11/sha3.h) | Streaming `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` sponge | `0` survivors | `683 / 683` |
| **FIPS 203** | [`coax/ml_kem.coax`](coax/ml_kem.coax) | [`c11/ml_kem.c`](c11/ml_kem.c), [`c11/ml_kem.h`](c11/ml_kem.h) | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` + implicit rejection | `0` survivors | `240 / 240` |
| **Hybrid KEM** | [`coax/pqc_envelope.coax`](coax/pqc_envelope.coax) | [`c11/pqc_envelope.c`](c11/pqc_envelope.c), [`c11/pqc_envelope.h`](c11/pqc_envelope.h) | `X25519 + ML-KEM-768` + `HKDF-SHA256` + `XChaCha20-Poly1305` | `#authority` verified | Interop w/ OpenSSL 4.x |
| **FIPS 204** | [`coax/ml_dsa.coax`](coax/ml_dsa.coax) | [`c11/ml_dsa.c`](c11/ml_dsa.c), [`c11/ml_dsa.h`](c11/ml_dsa.h) | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (pure, internal, external-$\mu$) | `0` survivors | `480 / 480` |
| **FIPS 205** | [`coax/slh_dsa.coax`](coax/slh_dsa.coax), [`coax/slh_dsa-kernel.coax`](coax/slh_dsa-kernel.coax) | [`c11/slh_dsa.c`](c11/slh_dsa.c), [`c11/slh_dsa.h`](c11/slh_dsa.h) | `SLH-DSA-SHA2-128s/128f/256s` & `SLH-DSA-SHAKE-128s/128f/256s` + resumable stepping | `0` survivors | `264 / 264` |

---

## Quick Verification

Compile all five standalone zero-dependency `C11` (and `wasm32` when `wasi-sdk`/LLVM is installed) reference translation units and run the full **1,667-vector** NIST ACVP + OpenSSL 4.x differential test suite:

```sh
./reference/verify-reference.sh
```

To run the direct Coax C11 ctypes harnesses against a local `OpenAgentsInc/coax` checkout as well:

```sh
COAX_REPO=/path/to/coax ./tools/ci-check.sh
```

---

## Security & Host Properties

- **`#authority;` & zero surviving mutants:** Every core PQC module carries `#authority;` compile-time verification and passes `coax mutate --root-only --native --library` with **0 surviving mutants**.
- **Division-free & constant-time on secret paths:** Exact Barrett/Solinas reductions without secret-dependent hardware division (`UDIV`/`SDIV`), `value_barrier`-guarded implicit rejection (`ML-KEM`), constant-time tag/root/challenge equality (`cb_ct_equal`), and `defer secure_zero` workspace erasure.
- **Zero heap allocation & `wasm32`-ready:** Large polynomial matrices (`MlDsaWork`) and resumable Merkle state (`SlhDsaWork`) live in caller-owned workspaces so native embedded C11 and browser `wasm32` hosts never overflow small stacks or stall event loops.
