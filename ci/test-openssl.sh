#!/usr/bin/env bash
# =============================================================================
# Tests the OpenSSL backend against an OpenSSL built by ci/build-openssl-fips.sh:
#   1. default OpenSSL configuration;
#   2. FIPS provider enforced (default_properties = fips=yes);
#   3. optionally (VALGRIND=1), under Valgrind with the FIPS provider enforced, the tests that reach
#      every function in src/ffi.rs: any invalid read or write, use of uninitialized memory, or
#      definite leak fails the run. This is the memory-error check required for crates that
#      contain `unsafe` code (engineering standards, Section 3.2).
#
#   ci/test-openssl.sh            (from the repository root; OPENSSL_PREFIX defaults to /opt/openssl-fips)
#
# Cargo itself also uses OpenSSL, so the OpenSSL configuration and library path apply only to
# the test binary, never to cargo.
# =============================================================================
set -euo pipefail
PREFIX=${OPENSSL_PREFIX:-/opt/openssl-fips}
export OPENSSL_DIR="$PREFIX"

BIN=$(cargo test --locked -p pqc-agility-provider-openssl --test openssl --no-run --message-format=json \
  | grep -o '"executable":"[^"]*"' | tail -1 | cut -d'"' -f4)
[ -x "$BIN" ] || { echo "test binary not found"; exit 1; }

run() { env LD_LIBRARY_PATH="$PREFIX/lib" "$@"; }

echo "== OpenSSL backend: default configuration"
OPENSSL_CONF="$PREFIX/ssl/openssl-default.cnf" run "$BIN"

echo "== OpenSSL backend: FIPS provider enforced"
OPENSSL_CONF="$PREFIX/ssl/openssl-fips.cnf" PQCA_EXPECT_FIPS=1 run "$BIN"

if [ "${VALGRIND:-0}" = "1" ]; then
  # Tests that together reach every function in src/ffi.rs. The cross-provider interop test is
  # left out: it spends its time in pure-Rust SLH-DSA signing, which needs no memory checking.
  FFI_TESTS=(
    reports_fips_mode
    symmetric_known_answers
    conformance_vectors
    acvp_ml_kem
    acvp_ml_dsa_and_slh_dsa
    rfc10073_composites
    slh_dsa_generated_by_openssl
  )
  echo "== OpenSSL backend under Valgrind (FIPS provider enforced): ${FFI_TESTS[*]}"
  OPENSSL_CONF="$PREFIX/ssl/openssl-fips.cnf" PQCA_EXPECT_FIPS=1 run valgrind \
    --error-exitcode=1 --leak-check=full --show-possibly-lost=no --errors-for-leak-kinds=definite --quiet \
    "$BIN" --test-threads=1 "${FFI_TESTS[@]}"
fi
