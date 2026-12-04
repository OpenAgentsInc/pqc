#!/usr/bin/env bash
# Build and verify the standalone C11 / wasm32 reference oracle bundle in reference/c11/
# against the official NIST ACVP vectors in ../vectors/acvp/.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CC="${CC:-cc}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pqc-ref.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SHARED_EXT="so"
if [[ "$(uname -s)" == "Darwin" ]]; then
  SHARED_EXT="dylib"
fi

echo "==> Compiling standalone zero-dependency C11 reference oracle libraries (-std=c11 -O3)"
for mod in sha3 ml_kem pqc_envelope ml_dsa slh_dsa; do
  "$CC" -std=c11 -O3 -shared -fPIC "$HERE/c11/${mod}.c" -lm -o "$WORK/${mod}.${SHARED_EXT}"
  echo "  OK  reference/c11/${mod}.c -> ${mod}.${SHARED_EXT}"
done

wasm_clang="/opt/homebrew/opt/llvm/bin/clang"
wasi_sys="/opt/homebrew/opt/wasi-libc/share/wasi-sysroot"
wasi_rt="/opt/homebrew/opt/wasi-runtimes/share/wasi-runtimes"
if [[ -x "$wasm_clang" && -d "$wasi_sys" ]]; then
  export PATH="/opt/homebrew/opt/lld/bin:$PATH"
  echo "==> Verifying wasm32 compilation across all 5 PQC reference modules"
  for mod in sha3 ml_kem pqc_envelope ml_dsa slh_dsa; do
    "$wasm_clang" --target=wasm32-wasip1 --sysroot="$wasi_sys" -resource-dir="$wasi_rt" \
      -std=c11 -O2 -mexec-model=reactor -Wl,--export-memory -Wl,-z,stack-size=1048576 \
      "$HERE/c11/${mod}.c" -lm -o "$WORK/${mod}.wasm"
    echo "  OK  reference/c11/${mod}.c -> ${mod}.wasm"
  done
fi

echo "==> Running NIST ACVP + OpenSSL 4.x verification suite"
python3 "$ROOT/vectors/verify_fips202_203.py"
python3 "$ROOT/vectors/verify_fips204.py"
python3 "$ROOT/vectors/verify_fips205.py"
echo "PASS reference oracle C11/wasm32 build & NIST ACVP verification"
