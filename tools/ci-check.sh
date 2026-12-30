#!/usr/bin/env bash
# Continuous verification gate for OpenAgentsInc/pqc:
#   1. repo-audit.sh nested node_modules/.pnpm-store exclusion & CycloneDX 1.6 CBOM check
#   2. CBOM JSON validity & schema assertions (cbom-openagents.cdx.json, cbom-coax.cdx.json)
#   3. Live Hybrid PQ TLS 1.3 strict check across active production endpoints (unless --offline)
#   4. Go hybrid X25519 + ML-KEM-768 example unit tests (when Go >= 1.24 is installed)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OFFLINE=0
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE=1
fi

echo "==> [0/5] Verifying zero GitHub Actions workflows exist"
if [[ -d "$ROOT/.github/workflows" ]] && [[ -n "$(ls -A "$ROOT/.github/workflows" 2>/dev/null)" ]]; then
  echo "FAIL: .github/workflows/ is prohibited (checks run manually or via hooks/pre-push)" >&2
  exit 1
fi

echo "==> [1/5] Verifying repo-audit.sh monorepo exclusions & CycloneDX 1.6 output"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pqc-ci.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/repo/src" "$TMP/repo/apps/web/node_modules/fake-pkg" "$TMP/repo/.pnpm-store/v3/files"
printf 'const k = "ed25519 secp256k1";\n' > "$TMP/repo/src/app.ts"
printf 'const t1 = "ssh-dss modp2048s256 bls12-381";\n' > "$TMP/repo/src/tier1.ts"
printf 'const interim = "secp384r1";\n' > "$TMP/repo/src/interim.ts"
printf 'const polluted = "RSA_generate_key";\n' > "$TMP/repo/apps/web/node_modules/fake-pkg/index.js"
printf 'const store = "RSA_generate_key prime256v1";\n' > "$TMP/repo/.pnpm-store/v3/files/doc.md"

AUDIT_OUT="$("$ROOT/tools/repo-audit.sh" --cbom "$TMP/out.cdx.json" --timestamp "2026-12-30T00:00:00Z" "$TMP/repo")"
if printf '%s\n' "$AUDIT_OUT" | grep -E "(RSA |P-256 ).* [1-9][0-9]*$"; then
  echo "FAIL: repo-audit.sh leaked matches from nested node_modules or .pnpm-store" >&2
  exit 1
fi
python3 - "$TMP/out.cdx.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
by_ref = {c["bom-ref"]: c for c in doc["components"]}
expected = {
    "crypto-dsa",
    "crypto-dh-deprecated",
    "crypto-ecc-pairings",
    "crypto-secp256k1",
    "crypto-curve25519",
    "crypto-ecc-p384-p521",
}
assert set(by_ref.keys()) == expected, f"unexpected refs: {set(by_ref.keys())}"
for ref in ("crypto-dsa", "crypto-dh-deprecated", "crypto-ecc-pairings"):
    p = {x["name"]: x["value"] for x in by_ref[ref]["properties"]}
    assert p["openagents:usgDec30Tier"] == "tier1-immediate-mitigation", f"bad tier for {ref}: {p}"
p384 = {x["name"]: x["value"] for x in by_ref["crypto-ecc-p384-p521"]["properties"]}
assert p384["openagents:usgDec30Tier"] == "interim-approved-cnsa1"
props = {p["name"]: p["value"] for p in by_ref["crypto-secp256k1"]["properties"]}
assert props["openagents:usgDec30Tier"] == "tier2-accelerated-pqc"
assert props["openagents:migrationPolicy"] == "protocol-pinned-external-l1"
assert "BIP-340" in props["openagents:externalProtocols"]
assert "P2WPKH" in props["openagents:bitcoinUtxoGuidance"]
assert "XChaCha20-Poly1305" in props["openagents:localCustodyProtection"]
PY
echo "PASS: nested node_modules/.pnpm-store excluded, Dec 30 USG tiers detected, and CBOM valid"

echo "==> [2/5] Validating committed CycloneDX 1.6 CBOM artifacts & drift check"
for f in "$ROOT/hardening/cbom-openagents.cdx.json" "$ROOT/hardening/cbom-coax.cdx.json" "$ROOT/tools/cbom-template.json"; do
  python3 - "$f" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["bomFormat"] == "CycloneDX", f"bad bomFormat in {sys.argv[1]}"
assert doc["specVersion"] == "1.6", f"bad specVersion in {sys.argv[1]}"
assert isinstance(doc.get("components"), list) and len(doc["components"]) > 0
PY
done

if [[ -n "${OPENAGENTS_REPO:-}" && -d "${OPENAGENTS_REPO:-}" ]]; then
  "$ROOT/tools/repo-audit.sh" --cbom "$TMP/check-oa.cdx.json" --timestamp "2026-12-03T16:25:00Z" "$OPENAGENTS_REPO" >/dev/null
  python3 - "$ROOT/hardening/cbom-openagents.cdx.json" "$TMP/check-oa.cdx.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["components"]
b = json.load(open(sys.argv[2]))["components"]
if a != b:
    print("FAIL: CBOM drift detected against OPENAGENTS_REPO; re-run repo-audit.sh --cbom", file=sys.stderr)
    sys.exit(1)
PY
  echo "PASS: CBOM matches OPENAGENTS_REPO with zero drift"
fi

if [[ -n "${COAX_REPO:-}" && -d "${COAX_REPO:-}" ]]; then
  "$ROOT/tools/repo-audit.sh" --cbom "$TMP/check-coax.cdx.json" --timestamp "2026-12-03T18:15:00Z" "$COAX_REPO" >/dev/null
  python3 - "$ROOT/hardening/cbom-coax.cdx.json" "$TMP/check-coax.cdx.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["components"]
b = json.load(open(sys.argv[2]))["components"]
if a != b:
    print("FAIL: CBOM drift detected against COAX_REPO; re-run repo-audit.sh --cbom", file=sys.stderr)
    sys.exit(1)
PY
  echo "PASS: CBOM matches COAX_REPO with zero drift"
fi

echo "==> [3/5] Building C11/wasm32 reference oracle & verifying 1,667 NIST ACVP FIPS 202/203/204/205 vectors"
"$ROOT/reference/verify-reference.sh"

echo "==> [4/5] Running Go hybrid KEM & ACVP ML-KEM-768/1024 test suite"
if command -v go >/dev/null 2>&1; then
  (cd "$ROOT/examples/go-hybrid-kem" && go test -count=1 ./...)
fi

if [[ $OFFLINE -eq 0 ]]; then
  echo "==> [5/5] Enforcing strict Hybrid PQ TLS 1.3 (X25519MLKEM768) across production domains"
  "$ROOT/tools/tls-check.sh" --strict --timeout 10 --file "$ROOT/hardening/prod-domains.txt"
else
  echo "==> [5/5] Skipping live network TLS probe (--offline)"
fi

echo "ALL PQC GATE CHECKS PASSED"
