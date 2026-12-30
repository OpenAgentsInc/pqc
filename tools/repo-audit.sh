#!/usr/bin/env bash
# Fast, read-only crypto footprint scanner for any local repository or directory.
# Flags Dec 30, 2026 USG Tier 1 immediate-mitigation targets (DSA, deprecated
# IKE DH groups 22-24 / RFC 5114, elliptic-curve pairings BN254 / BLS12-381),
# Tier 2 sub-384-bit prime-field ECC (P-256, secp256k1, Ed25519/X25519),
# interim-approved P-384/P-521, RSA, DH/ECDH, TLS group configs, and NIST PQC
# (ML-KEM, ML-DSA, SLH-DSA, SHRINCS), and optionally writes a CycloneDX 1.6 CBOM.
set -euo pipefail

CBOM_OUT=""
CBOM_TIMESTAMP=""
INCLUDE_VENDOR=0
TARGET=""

usage() {
  cat <<'EOF'
Usage: repo-audit.sh [--cbom OUT.json] [--timestamp ISO8601] [--include-vendor] <directory>

Scans <directory> for public-key cryptography usage (excluding nested node_modules,
.pnpm-store, dist, build, target, lockfiles, and vendor unless --include-vendor is set)
and prints a grouped inventory to support PQC migration planning and CBOM tracking.

Options:
  --cbom OUT.json      Write a CycloneDX 1.6 CBOM JSON file
  --timestamp ISO8601  Fixed metadata.timestamp for reproducible CBOM comparisons
  --include-vendor     Include vendor/ submodules in scan counts
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cbom) CBOM_OUT="$2"; shift 2 ;;
    --timestamp) CBOM_TIMESTAMP="$2"; shift 2 ;;
    --include-vendor) INCLUDE_VENDOR=1; shift ;;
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
    local globs=(
      --glob '!**/.git/**'
      --glob '!**/node_modules/**'
      --glob '!**/.pnpm-store/**'
      --glob '!**/dist/**'
      --glob '!**/build/**'
      --glob '!**/target/**'
      --glob '!**/.next/**'
      --glob '!**/.turbo/**'
      --glob '!*.lock'
      --glob '!**/package-lock.json'
      --glob '!**/pnpm-lock.yaml'
    )
    if [[ $INCLUDE_VENDOR -eq 0 ]]; then
      globs+=(--glob '!**/vendor/**')
    fi
    (cd "$target_abs" && rg -l -i --no-messages "${globs[@]}" -e "$pattern" . 2>/dev/null) | sed 's|^\./||' | LC_ALL=C sort || true
  else
    local excludes=(
      --exclude-dir=.git
      --exclude-dir=node_modules
      --exclude-dir=.pnpm-store
      --exclude-dir=dist
      --exclude-dir=build
      --exclude-dir=target
      --exclude-dir=.next
      --exclude-dir=.turbo
      --exclude='*.lock'
      --exclude='package-lock.json'
      --exclude='pnpm-lock.yaml'
    )
    if [[ $INCLUDE_VENDOR -eq 0 ]]; then
      excludes+=(--exclude-dir=vendor)
    fi
    (cd "$target_abs" && grep -rlIE "${excludes[@]}" "$pattern" . 2>/dev/null) | sed 's|^\./||' | LC_ALL=C sort || true
  fi
}

# Format: bom_ref|label|primitive|quantum_level|policy|usg_tier|regex
CATEGORIES=(
  "crypto-dsa|DSA [Tier 1: Immediate Mitigation]|signature|0|mitigate-immediately-remove-dsa|tier1-immediate-mitigation|\\b(ssh-dss|DSA_generate_key|DSA_do_sign|crypto/dsa|BEGIN DSA (PRIVATE|PUBLIC) KEY|SHA(1|224|256)withDSA|dsa-with-sha(1|256)|EVP_PKEY_DSA|nid_dsa)\\b"
  "crypto-dh-deprecated|Deprecated DH Groups (IKE 22-24) [Tier 1]|key-agree|0|mitigate-immediately-disable-deprecated-dh|tier1-immediate-mitigation|\\b(rfc5114|modp1024s160|modp2048s224|modp2048s256|OAKLEY_GROUP_2[234]|ike[_ -]?group[_ -]?2[234]|dh[_-]?group[_-]?2[234]|DH_get_1024_160|DH_get_2048_224|DH_get_2048_256|modp768|modp1024|dh1024)\\b"
  "crypto-ecc-pairings|ECC Pairings (BN254 / BLS12-381) [Tier 1]|other|0|mitigate-immediately-replace-pairings|tier1-immediate-mitigation|\\b(bls12[_-]?381|bls12[_-]?377|bn254|alt_bn128|bn128|bw6[_-]?761|groth16|plonk|kzg[_-]?(commit|proof|verify|setup)|ate_pairing|weil_pairing|tate_pairing|mclBn|ark[_-]bls12|py_ecc)\\b"
  "crypto-ecc-p256|Prime-Field ECC < P-384 (P-256 / ECDSA) [Tier 2]|signature|0|hybrid-p256-ml-dsa-65-or-interim-p384|tier2-accelerated-pqc|\\b(prime256v1|secp256r1|ES256|P-256|ecdsa|BEGIN EC PRIVATE KEY|crypto/ecdsa)\\b"
  "crypto-secp256k1|secp256k1 (Bitcoin / Nostr L1) [Tier 2]|signature|0|protocol-pinned-external-l1|tier2-accelerated-pqc|\\b(secp256k1|bip340|bip32|schnorr)\\b"
  "crypto-curve25519|Ed25519 / X25519 / Curve25519 [Tier 2]|key-agree|0|hybrid-x25519-mlkem768-and-ed25519-mldsa65|tier2-accelerated-pqc|\\b(ed25519|x25519|curve25519|EdDSA)\\b"
  "crypto-ecc-p384-p521|Prime-Field ECC P-384 / P-521 [Interim CNSA 1.0]|signature|0|interim-approved-migrate-to-pqc|interim-approved-cnsa1|\\b(secp384r1|secp521r1|ES384|ES512|P-384|P-521)\\b"
  "crypto-rsa|RSA (key exchange / signing)|signature|0|migrate-to-ml-dsa|legacy-migrate-to-pqc|\\b(rsa[_-]?(1024|2048|3072|4096|pss|oaep)|RS256|RS384|RS512|PS256|BEGIN RSA (PRIVATE|PUBLIC) KEY|crypto/rsa|RSA_generate_key)\\b"
  "crypto-dh-ecdh|Diffie-Hellman (DH / ECDH)|key-agree|0|hybrid-ml-kem-768|legacy-migrate-to-pqc|\\b(ecdh|diffie[_-]?hellman|DH_generate_key|X448)\\b"
  "crypto-tls-config|TLS Group / Cipher Configs|protocol|3|enforce-x25519mlkem768|pqc-target|\\b(ssl_ecdh_curve|ssl_conf_command|SSL_CTX_set1_groups_list|CurvePreferences|MinVersion|TLSv1\\.2|TLS_ECDHE_)\\b"
  "crypto-pqc-nist|PQC Present (ML-KEM/ML-DSA/SLH-DSA/SHRINCS)|kem|3|nist-fips-203-204-205|pqc-target|\\b(ml[_-]?kem|ml[_-]?dsa|slh[_-]?dsa|shrincs|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|fips.?20[345]|kyber|dilithium|sphincs)\\b"
)

target_abs="$(cd "$TARGET" && pwd)"
echo "PQC Crypto Footprint Audit (Dec 30, 2026 USG Advisory Tiers)"
echo "Target: $target_abs"
echo "Scanner: $SEARCH_TOOL"
echo ""
printf "%-50s %s\n" "CATEGORY" "MATCHING FILES"
printf "%-50s %s\n" "--------" "--------------"

FOUND_ITEMS=()
for entry in "${CATEGORIES[@]}"; do
  IFS='|' read -r bref label prim qlevel policy usg_tier pat <<< "$entry"
  files="$(count_matches "$pat")"
  if [[ -z "$files" ]]; then
    n=0
  else
    n="$(printf '%s\n' "$files" | wc -l | tr -d ' ')"
  fi
  printf "%-50s %s\n" "$label" "$n"
  if [[ "$n" -gt 0 ]]; then
    FOUND_ITEMS+=("${bref}|${label}|${prim}|${qlevel}|${policy}|${usg_tier}|${n}")
    printf '%s\n' "$files" | head -n 5 | sed "s|^${target_abs}/||; s|^|    - |"
    if [[ "$n" -gt 5 ]]; then
      echo "    ... (+$((n - 5)) more)"
    fi
  fi
done

if [[ -n "$CBOM_OUT" ]]; then
  if [[ -n "$CBOM_TIMESTAMP" ]]; then
    ts="$CBOM_TIMESTAMP"
  else
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  fi
  mkdir -p "$(dirname "$CBOM_OUT")"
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
    total=${#FOUND_ITEMS[@]}
    for item in "${FOUND_ITEMS[@]}"; do
      IFS='|' read -r bref lbl prim qlevel policy usg_tier cnt <<< "$item"
      comma=","
      idx=$((idx + 1))
      if [[ $idx -eq $total ]]; then comma=""; fi
      printf '    {\n'
      printf '      "type": "cryptographic-asset",\n'
      printf '      "bom-ref": "%s",\n' "$bref"
      printf '      "name": "%s",\n' "$lbl"
      printf '      "description": "Detected in %s first-party file(s) during static scan.",\n' "$cnt"
      printf '      "cryptoProperties": {\n'
      if [[ "$prim" == "protocol" ]]; then
        printf '        "assetType": "protocol"\n'
      else
        printf '        "assetType": "algorithm",\n'
        printf '        "algorithmProperties": {\n'
        printf '          "primitive": "%s",\n' "$prim"
        printf '          "nistQuantumSecurityLevel": %s\n' "$qlevel"
        printf '        }\n'
      fi
      printf '      },\n'
      printf '      "properties": [\n'
      printf '        { "name": "openagents:matchedFiles", "value": "%s" },\n' "$cnt"
      printf '        { "name": "openagents:usgDec30Tier", "value": "%s" },\n' "$usg_tier"
      if [[ "$bref" == "crypto-secp256k1" ]]; then
        printf '        { "name": "openagents:migrationPolicy", "value": "protocol-pinned-external-l1" },\n'
        printf '        { "name": "openagents:boundaryScope", "value": "external-consensus-protocol" },\n'
        printf '        { "name": "openagents:externalProtocols", "value": "Bitcoin BIP-340/BIP-341 Taproot, Nostr NIP-01" },\n'
        printf '        { "name": "openagents:bitcoinUtxoGuidance", "value": "Prefer fresh single-use P2WPKH (bc1q) / P2WSH over P2TR (bc1p) for cold storage; zero address reuse; track BIP-360 and hash-based PQ signatures (SLH-DSA / SHRINCS)" },\n'
        printf '        { "name": "openagents:localCustodyProtection", "value": "256-bit symmetric AEAD (XChaCha20-Poly1305 / AES-256-GCM) at rest; hybrid X25519+ML-KEM-768 wrapping (openagents.nostr.custody-pq.v2) across OpenAgents channels" }\n'
      else
        printf '        { "name": "openagents:migrationPolicy", "value": "%s" }\n' "$policy"
      fi
      printf '      ]\n'
      printf '    }%s\n' "$comma"
    done
    printf '  ]\n'
    printf '}\n'
  } > "$CBOM_OUT"
  echo ""
  echo "Wrote CycloneDX 1.6 CBOM to: $CBOM_OUT"
fi
