#!/usr/bin/env bash
# Probe one or more TLS endpoints for Hybrid Post-Quantum TLS 1.3 key exchange
# (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024).
#
# Requires OpenSSL 3.5+ or 4.x (on macOS: `brew install openssl`).
set -euo pipefail

OPENSSL_BIN_EXPLICIT="${OPENSSL_BIN:-}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
TIMEOUT_SECS="${TIMEOUT_SECS:-10}"
STRICT=0
TLS_GROUPS="X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1"

usage() {
  cat <<'EOF'
Usage: tls-check.sh [--strict] [--timeout SEC] [--file HOSTS.txt] [host[:port] ...]

Checks whether each TLS endpoint negotiates a hybrid Post-Quantum TLS 1.3 group
(X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024).

Options:
  --strict        Exit non-zero if any endpoint does not negotiate a PQ group
  --timeout SEC   Per-host connection timeout in seconds (default: 10)
  --file PATH     Read targets (one per line; '#' comments allowed) from PATH
  -h, --help      Show this help

Environment:
  OPENSSL_BIN     Override OpenSSL binary (auto-discovers Homebrew OpenSSL 3.5+/4.x on macOS)
EOF
}

HOSTS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=1; shift ;;
    --timeout) TIMEOUT_SECS="$2"; shift 2 ;;
    --file)
      if [[ ! -f "$2" ]]; then
        echo "error: host file not found: $2" >&2
        exit 2
      fi
      while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | tr -d '[:space:]')"
        [[ -n "$line" ]] && HOSTS+=("$line")
      done < "$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) HOSTS+=("$1"); shift ;;
  esac
done

if [[ ${#HOSTS[@]} -eq 0 ]]; then
  usage >&2
  exit 2
fi

supports_mlkem() {
  local bin="$1"
  command -v "$bin" >/dev/null 2>&1 && "$bin" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768'
}

if [[ -z "$OPENSSL_BIN_EXPLICIT" ]] && ! supports_mlkem "$OPENSSL_BIN"; then
  for cand in \
    /opt/homebrew/opt/openssl/bin/openssl \
    /opt/homebrew/opt/openssl@4/bin/openssl \
    /opt/homebrew/opt/openssl@3/bin/openssl \
    /usr/local/opt/openssl/bin/openssl \
    /usr/local/opt/openssl@4/bin/openssl \
    /usr/local/opt/openssl@3/bin/openssl; do
    if supports_mlkem "$cand"; then
      OPENSSL_BIN="$cand"
      break
    fi
  done
fi

if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1; then
  echo "error: '$OPENSSL_BIN' not found in PATH" >&2
  exit 1
fi

# Verify local OpenSSL actually supports ML-KEM groups.
if ! supports_mlkem "$OPENSSL_BIN"; then
  echo "error: $("$OPENSSL_BIN" version) does not support ML-KEM-768." >&2
  echo "       Install OpenSSL 3.5+ / 4.x (macOS: brew install openssl) or set OPENSSL_BIN." >&2
  exit 1
fi

run_with_timeout() {
  if command -v timeout >/dev/null 2>&1; then
    timeout "$TIMEOUT_SECS" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$TIMEOUT_SECS" "$@"
  else
    "$@"
  fi
}

echo "Using: $("$OPENSSL_BIN" version)"
echo ""
printf "%-36s %-8s %-22s %-28s %s\n" "TARGET" "STATUS" "GROUP" "CERT SIG" "TLS / CIPHER"
printf "%-36s %-8s %-22s %-28s %s\n" "------" "------" "-----" "--------" "------------"

FAILS=0
for target in "${HOSTS[@]}"; do
  host="${target%:*}"
  port="${target##*:}"
  if [[ "$host" == "$port" ]]; then
    port="443"
  fi

  out="$(run_with_timeout "$OPENSSL_BIN" s_client \
    -connect "${host}:${port}" \
    -servername "${host}" \
    -groups "$TLS_GROUPS" \
    -brief </dev/null 2>&1 || true)"

  proto="$(printf '%s\n' "$out" | awk -F': ' '/Protocol version:/ {print $2; exit}')"
  cipher="$(printf '%s\n' "$out" | awk -F': ' '/Ciphersuite:/ {print $2; exit}')"
  group="$(printf '%s\n' "$out" | awk -F': ' '/Negotiated TLS1\.3 group:/ {print $2; exit}')"
  if [[ -z "$group" ]]; then
    group="$(printf '%s\n' "$out" | awk -F': ' '/(Peer|Server) Temp Key:/ {sub(/,.*/, "", $2); print $2; exit}')"
  fi
  sig="$(printf '%s\n' "$out" | awk -F': ' '/Signature type:/ {print $2; exit}')"

  if [[ -z "$proto" ]]; then
    printf "%-36s %-8s %-22s %-28s %s\n" "${host}:${port}" "ERROR" "-" "-" "handshake failed or timed out"
    FAILS=$((FAILS + 1))
    continue
  fi

  group="${group:-classical/none}"
  sig="${sig:-unknown}"

  if [[ "$group" == *"MLKEM"* ]]; then
    status="PQ-OK"
  else
    status="CLASSIC"
    FAILS=$((FAILS + 1))
  fi

  printf "%-36s %-8s %-22s %-28s %s / %s\n" "${host}:${port}" "$status" "$group" "$sig" "$proto" "$cipher"
done

echo ""
if [[ $STRICT -eq 1 && $FAILS -gt 0 ]]; then
  echo "FAIL: ${FAILS} endpoint(s) did not negotiate hybrid post-quantum TLS." >&2
  exit 1
fi
