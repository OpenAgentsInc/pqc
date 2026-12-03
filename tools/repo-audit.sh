#!/usr/bin/env bash
# Fast, read-only crypto footprint scanner for any local repository or directory.
# Finds classical public-key cryptography references (RSA, ECDSA, ECDH, Ed25519,
# secp256k1, X25519, JWT RS256/ES256, PEM keys, TLS group configs) and optionally
# writes a starter CycloneDX 1.6 CBOM JSON summary.
set -euo pipefail

CBOM_OUT=""
TARGET=""

usage() {
  cat <<'EOF'
Usage: repo-audit.sh [--cbom OUT.json] <directory>

Scans <directory> for classical public-key cryptography usage and prints a
grouped inventory to help start a PQC migration plan or CBOM.

Options:
  --cbom OUT.json   Write a starter CycloneDX 1.6 CBOM JSON file
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cbom) CBOM_OUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) TARGET="$1"; shift ;;
  esac
done

if [[ -z "$TARGET" || ! -d "$TARGET" ]]; then
  echo "error: please supply an existing directory to scan" >&2
  usage >&2
  exit 2
fi

if command -v rg >/dev/null 2>&1; then
  SEARCH_TOOL="rg"
else
  SEARCH_TOOL="grep"
fi

count_matches() {
  local pattern="$1"
  if [[ "$SEARCH_TOOL" == "rg" ]]; then
    rg -l -i --no-messages \
      --glob '!.git/**' \
      --glob '!node_modules/**' \
      --glob '!vendor/**' \
      --glob '!dist/**' \
      --glob '!build/**' \
      --glob '!target/**' \
      --glob '!*.lock' \
      --glob '!package-lock.json' \
      --glob '!pnpm-lock.yaml' \
      -e "$pattern" "$TARGET" 2>/dev/null || true
  else
    grep -rlIE \
      --exclude-dir=.git \
      --exclude-dir=node_modules \
      --exclude-dir=vendor \
      --exclude-dir=dist \
      --exclude-dir=build \
      --exclude-dir=target \
      "$pattern" "$TARGET" 2>/dev/null || true
  fi
}

CATEGORIES=(
  "RSA (key exchange / signing)|\\b(rsa[_-]?(1024|2048|3072|4096|pss|oaep)|RS256|RS384|RS512|PS256|BEGIN RSA (PRIVATE|PUBLIC) KEY|crypto/rsa|RSA_generate_key)\\b"
  "ECC / ECDSA / P-256 / P-384|\\b(ecdsa|prime256v1|secp256r1|secp384r1|ES256|ES384|ES512|BEGIN EC PRIVATE KEY|crypto/ecdsa|P-256|P-384)\\b"
  "secp256k1 (Bitcoin / Nostr / EVM)|\\b(secp256k1|bip340|bip32|schnorr)\\b"
  "Ed25519 / X25519 / Curve25519|\\b(ed25519|x25519|curve25519|EdDSA)\\b"
  "Diffie-Hellman (DH / ECDH)|\\b(ecdh|diffie[_-]?hellman|DH_generate_key|X448)\\b"
  "TLS Group / Cipher Configs|\\b(ssl_ecdh_curve|ssl_conf_command|CurvePreferences|MinVersion|TLSv1\\.2|TLS_ECDHE_)\\b"
  "PQC Already Present (ML-KEM/ML-DSA/SLH-DSA)|\\b(ml[_-]?kem|ml[_-]?dsa|slh[_-]?dsa|X25519MLKEM768|fips.?20[345]|kyber|dilithium|sphincs)\\b"
)

echo "PQC Crypto Footprint Audit"
echo "Target: $(cd "$TARGET" && pwd)"
echo "Scanner: $SEARCH_TOOL"
echo ""
printf "%-44s %s\n" "CATEGORY" "MATCHING FILES"
printf "%-44s %s\n" "--------" "--------------"

FOUND_NAMES=()
for entry in "${CATEGORIES[@]}"; do
  label="${entry%%|*}"
  pat="${entry#*|}"
  files="$(count_matches "$pat")"
  if [[ -z "$files" ]]; then
    n=0
  else
    n="$(printf '%s\n' "$files" | wc -l | tr -d ' ')"
  fi
  printf "%-44s %s\n" "$label" "$n"
  if [[ "$n" -gt 0 ]]; then
    FOUND_NAMES+=("${label}|${n}")
    printf '%s\n' "$files" | head -n 5 | sed 's/^/    - /'
    if [[ "$n" -gt 5 ]]; then
      echo "    ... (+$((n - 5)) more)"
    fi
  fi
done

if [[ -n "$CBOM_OUT" ]]; then
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  target_abs="$(cd "$TARGET" && pwd)"
  {
    printf '{\n'
    printf '  "bomFormat": "CycloneDX",\n'
    printf '  "specVersion": "1.6",\n'
    printf '  "version": 1,\n'
    printf '  "metadata": {\n'
    printf '    "timestamp": "%s",\n' "$ts"
    printf '    "component": {\n'
    printf '      "type": "application",\n'
    printf '      "name": "%s"\n' "$(basename "$target_abs")"
    printf '    }\n'
    printf '  },\n'
    printf '  "components": [\n'
    idx=0
    total=${#FOUND_NAMES[@]}
    for item in "${FOUND_NAMES[@]}"; do
      lbl="${item%%|*}"
      cnt="${item#*|}"
      comma=","
      idx=$((idx + 1))
      if [[ $idx -eq $total ]]; then comma=""; fi
      printf '    {\n'
      printf '      "type": "cryptographic-asset",\n'
      printf '      "name": "%s",\n' "$lbl"
      printf '      "description": "Detected in %s file(s) during static scan; verify runtime usage and library version.",\n' "$cnt"
      printf '      "cryptoProperties": {\n'
      printf '        "assetType": "algorithm"\n'
      printf '      }\n'
      printf '    }%s\n' "$comma"
    done
    printf '  ]\n'
    printf '}\n'
  } > "$CBOM_OUT"
  echo ""
  echo "Wrote starter CycloneDX 1.6 CBOM to: $CBOM_OUT"
fi
