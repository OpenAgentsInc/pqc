#!/usr/bin/env bash
# End-to-end FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65), and FIPS 205
# (SLH-DSA-SHAKE-128f) demonstration using OpenSSL 3.5+ / 4.x CLI.
set -euo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1; then
  echo "error: '$OPENSSL_BIN' not found" >&2
  exit 1
fi

if ! "$OPENSSL_BIN" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768'; then
  echo "error: $("$OPENSSL_BIN" version) lacks native ML-KEM/ML-DSA/SLH-DSA support." >&2
  echo "       Install OpenSSL 3.5+ or 4.x (macOS: brew install openssl)." >&2
  exit 1
fi

TMPDIR_DEMO="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_DEMO"' EXIT

echo "Using: $("$OPENSSL_BIN" version)"
echo "Workspace: $TMPDIR_DEMO (auto-cleaned on exit)"
echo ""

printf 'OpenAgents PQC 101 demo payload\n' > "$TMPDIR_DEMO/msg.txt"

echo "=== 1. FIPS 203 — ML-KEM-768 (Key Encapsulation) ==="
"$OPENSSL_BIN" genpkey -algorithm ML-KEM-768 -out "$TMPDIR_DEMO/mlkem.sk.pem"
"$OPENSSL_BIN" pkey -in "$TMPDIR_DEMO/mlkem.sk.pem" -pubout -out "$TMPDIR_DEMO/mlkem.pk.pem"
"$OPENSSL_BIN" pkeyutl -encap -inkey "$TMPDIR_DEMO/mlkem.pk.pem" -pubin \
  -out "$TMPDIR_DEMO/mlkem.ct.bin" -secret "$TMPDIR_DEMO/mlkem.ss1.bin"
"$OPENSSL_BIN" pkeyutl -decap -inkey "$TMPDIR_DEMO/mlkem.sk.pem" \
  -in "$TMPDIR_DEMO/mlkem.ct.bin" -out "$TMPDIR_DEMO/mlkem.ss2.bin"
cmp "$TMPDIR_DEMO/mlkem.ss1.bin" "$TMPDIR_DEMO/mlkem.ss2.bin"
echo "  Ciphertext bytes:    $(wc -c < "$TMPDIR_DEMO/mlkem.ct.bin" | tr -d ' ')"
echo "  Shared secret bytes: $(wc -c < "$TMPDIR_DEMO/mlkem.ss1.bin" | tr -d ' ') (sender == receiver: OK)"
echo ""

echo "=== 2. FIPS 204 — ML-DSA-65 (Primary Lattice Signature) ==="
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$TMPDIR_DEMO/mldsa.sk.pem"
"$OPENSSL_BIN" pkey -in "$TMPDIR_DEMO/mldsa.sk.pem" -pubout -out "$TMPDIR_DEMO/mldsa.pk.pem"
"$OPENSSL_BIN" pkeyutl -sign -inkey "$TMPDIR_DEMO/mldsa.sk.pem" \
  -in "$TMPDIR_DEMO/msg.txt" -out "$TMPDIR_DEMO/mldsa.sig.bin"
"$OPENSSL_BIN" pkeyutl -verify -pubin -inkey "$TMPDIR_DEMO/mldsa.pk.pem" \
  -in "$TMPDIR_DEMO/msg.txt" -sigfile "$TMPDIR_DEMO/mldsa.sig.bin"
echo "  ML-DSA-65 signature bytes: $(wc -c < "$TMPDIR_DEMO/mldsa.sig.bin" | tr -d ' ')"
echo ""

echo "=== 3. FIPS 205 — SLH-DSA-SHAKE-128f (Hash-Only Signature) ==="
"$OPENSSL_BIN" genpkey -algorithm SLH-DSA-SHAKE-128f -out "$TMPDIR_DEMO/slh.sk.pem"
"$OPENSSL_BIN" pkey -in "$TMPDIR_DEMO/slh.sk.pem" -pubout -out "$TMPDIR_DEMO/slh.pk.pem"
"$OPENSSL_BIN" pkeyutl -sign -inkey "$TMPDIR_DEMO/slh.sk.pem" \
  -in "$TMPDIR_DEMO/msg.txt" -out "$TMPDIR_DEMO/slh.sig.bin"
"$OPENSSL_BIN" pkeyutl -verify -pubin -inkey "$TMPDIR_DEMO/slh.pk.pem" \
  -in "$TMPDIR_DEMO/msg.txt" -sigfile "$TMPDIR_DEMO/slh.sig.bin"
echo "  SLH-DSA-SHAKE-128f signature bytes: $(wc -c < "$TMPDIR_DEMO/slh.sig.bin" | tr -d ' ')"
echo ""
echo "All 3 NIST PQC standards verified end-to-end."
