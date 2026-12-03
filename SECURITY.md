# Security Policy

## Production Guidance

- **Use vetted, mainstream cryptographic libraries in production** (OpenSSL 3.5+/4.x, BoringSSL, AWS-LC, Go standard library `crypto/mlkem`, JDK 24+ JCA, BouncyCastle, `aws-lc-rs`, Cloudflare CIRCL).
- Code under `reference/` is intended as a clean, auditable reference and differential test oracle against official NIST ACVP vectors — **not** a drop-in replacement for FIPS 140-3 validated modules in regulated production environments.
- Prefer **hybrid modes** (e.g., `X25519 + ML-KEM-768`) during transition so security remains at least as strong as the stronger underlying primitive.

## Reporting a Vulnerability

If you find a security issue in any script, example, configuration, or reference implementation in this repository:

1. Please do **not** open a public issue with exploit details.
2. Use GitHub Private Vulnerability Reporting on `OpenAgentsInc/pqc`, or email `security@openagents.com` with steps to reproduce.
3. We aim to acknowledge reports within 48 hours and publish fixes promptly with credit to the reporter unless anonymity is requested.
