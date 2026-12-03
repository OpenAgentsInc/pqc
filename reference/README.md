# Reference Implementations & Differential Test Oracle

> **Production note:** For production deployments, always use vetted mainstream libraries (OpenSSL 3.5+/4.x, BoringSSL, AWS-LC, Go `crypto/mlkem`, JDK JCA). See [`../SECURITY.md`](../SECURITY.md).

This directory is the roadmap and home for clean, minimal, auditable reference implementations written in **[Coax](https://github.com/OpenAgentsInc/coax)** (compiled to native `C11` and `wasm32`) with:

- `#authority;` policy annotations and zero-survivor mutation testing (`coax mutate`)
- Deterministic wrapping arithmetic (`add_wrap`, `sub_wrap`, `mul_wrap`), `rotl`/`rotr`, `value_barrier`, and `defer secure_zero`
- 100% NIST ACVP Known-Answer Test (KAT) verification
- Differential cross-checking against OpenSSL 4.x and Go standard library

## Planned Build Order

1. **FIPS 202 — Streaming SHA-3 & SHAKE (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`)**
   - Extending `coax/lib/crypto/sha3.coax` (which already contains Keccak-f[1600] `sha3_permute` and one-shot `sha3_256`) into a caller-owned streaming sponge with incremental XOF squeeze.
2. **FIPS 203 — ML-KEM (`ML-KEM-512`, `768`, `1024`)**
   - Ring $\mathbb{Z}_{3329}[X]/(X^{256}+1)$ over `s16`/`s32`, constant-time Montgomery/Barrett reductions, 7-layer NTT/INTT, and constant-time implicit rejection.
3. **FIPS 204 — ML-DSA (`ML-DSA-44`, `65`, `87`)**
   - Ring $\mathbb{Z}_{8380417}[X]/(X^{256}+1)$ over `s32`/`s64`, 8-layer NTT/INTT, caller-owned workspace, context-string domain separation.
4. **FIPS 205 — SLH-DSA (`SHAKE` & `SHA2` parameter sets)**
   - Stateless hash-based signatures (`WOTS+`, `XMSS`, `Hypertree`, `FORS`) with resumable caller-owned workspace stepping for `wasm32` / browser hosts.

## Why Build a Reference Oracle?

When migrating real multi-language systems (Go, Rust, Java, TypeScript, C++) to PQC, having an independent, tiny, zero-dependency, ACVP-verified `C11`/`wasm32` oracle lets automated migration harnesses verify **byte-for-byte interoperability** and **strict malformed-input rejection** across every boundary.
