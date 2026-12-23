#!/usr/bin/env bash
# =============================================================================
# Engineering standards, Section 3.2: `unsafe` code is permitted only in
#   crates/pqc-agility-provider-openssl/src/ffi.rs   (OpenSSL functions without a safe API)
#   crates/pqc-agility-ffi/src/abi.rs                 (the C ABI)
# and in the C ABI crate's own tests and its fuzz target (fuzz/fuzz_targets/c_abi.rs), which call
# its C functions. Fails if `unsafe` code appears
# anywhere else; reports the amount in the permitted files.
#
#   ci/check-unsafe.sh            (from the repository root)
# =============================================================================
set -euo pipefail
PATTERN='unsafe \{|unsafe fn|unsafe extern|unsafe impl|unsafe trait|#\[unsafe\('
ALLOWED='^(crates/pqc-agility-provider-openssl/src/ffi\.rs|crates/pqc-agility-ffi/src/abi\.rs|crates/pqc-agility-ffi/tests/[a-z_]+\.rs|fuzz/fuzz_targets/c_abi\.rs)$'

found=$(grep -rlE "$PATTERN" --include='*.rs' crates fuzz 2>/dev/null | sort || true)
outside=$(printf '%s\n' "$found" | grep -vE "$ALLOWED" | grep -v '^$' || true)
if [ -n "$outside" ]; then
  echo "unsafe code outside the permitted modules:"
  printf '  %s\n' $outside
  exit 1
fi

echo "unsafe code in the permitted modules:"
for f in crates/pqc-agility-provider-openssl/src/ffi.rs crates/pqc-agility-ffi/src/abi.rs; do
  blocks=$(grep -cE 'unsafe \{' "$f" || true)
  fns=$(grep -cE 'unsafe extern|unsafe fn' "$f" || true)
  lines=$(wc -l < "$f")
  printf '  %-55s %4s unsafe blocks, %3s unsafe functions, %5s lines\n' "$f" "$blocks" "$fns" "$lines"
done
