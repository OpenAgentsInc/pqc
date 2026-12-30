# Enabling & Verifying Hybrid Post-Quantum TLS (`X25519MLKEM768`)

Enabling hybrid PQ key exchange on your public TLS endpoints is the **highest-ROI Day-1 step** in PQC migration: it immediately blocks *"harvest now, decrypt later"* without changing your certificate authority or breaking legacy clients.

## 1. Check What You Already Have

If your site sits behind Cloudflare, Fastly, Google Cloud Load Balancing, or AWS CloudFront/ALB (with PQ policy enabled), you may already negotiate `X25519MLKEM768` today. Check right now:

```sh
../../tools/tls-check.sh yourdomain.com
```

You want to see:

```text
TARGET                           STATUS   GROUP                  ...
yourdomain.com:443               PQ-OK    X25519MLKEM768         ...
```

## 2. Verify in Chrome DevTools

1. Open your site in Chrome / Chromium.
2. Open DevTools (`Cmd+Opt+I` / `F12`) $\to$ **Security** tab.
3. Under **Connection**, confirm:
   - Protocol: `TLS 1.3`
   - Key exchange: `X25519MLKEM768`

## 3. Self-Hosted Edge (`nginx`)

See [`nginx.conf`](nginx.conf). Ensure `nginx` is compiled against **OpenSSL 3.5+ / 4.x** (or BoringSSL), set:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1;
```

*(Placing `SecP384r1MLKEM1024` and `secp384r1` ahead of classical 256-bit curves aligns fallback behavior with the [Dec 30, 2026 USG/NIST interim P-384 guidance](../../101/DEC-30-2026-ADVISORY.md) while keeping `X25519MLKEM768` as the default modern PQ group.)*

and test both a modern client (`tools/tls-check.sh --strict yourdomain.com`) and a classical-only client (`openssl s_client -groups X25519 ...`) to confirm clean fallback.
