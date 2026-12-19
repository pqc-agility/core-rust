#!/usr/bin/env bash
# =============================================================================
# Builds OpenSSL with its FIPS provider for testing the OpenSSL backend.
#
#   ci/build-openssl-fips.sh <prefix>          (default prefix: /opt/openssl-fips)
#
# Version 3.5.9 is the release of the OpenSSL FIPS Provider validated under CMVP certificate
# #5586. Building from source exercises the same code; a deployment is compliant only when it
# uses a FIPS provider built and installed as its security policy requires.
#
# Produces:
#   <prefix>/lib/libcrypto.so, libssl.so, ossl-modules/fips.so
#   <prefix>/ssl/fipsmodule.cnf     (written by `make install_fips`, which runs fipsinstall)
#   <prefix>/ssl/openssl-fips.cnf   (activates the fips and base providers; fips=yes)
#   <prefix>/ssl/openssl-default.cnf (default provider; FIPS not enforced)
# =============================================================================
set -euo pipefail
VERSION=3.5.9
PREFIX=${1:-/opt/openssl-fips}
WORK=$(mktemp -d)
# Run the installed tools against the installed libraries, not the system OpenSSL.
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
trap 'rm -rf "$WORK"' EXIT

if [ -x "$PREFIX/bin/openssl" ] && "$PREFIX/bin/openssl" version | grep -q "$VERSION"; then
  echo "OpenSSL $VERSION already installed in $PREFIX"
else
  cd "$WORK"
  BASE=https://github.com/openssl/openssl/releases/download/openssl-$VERSION
  curl -fsSLO "$BASE/openssl-$VERSION.tar.gz"
  curl -fsSLO "$BASE/openssl-$VERSION.tar.gz.sha256"
  # The .sha256 file holds the digest (optionally followed by the file name).
  expected=$(cut -d' ' -f1 "openssl-$VERSION.tar.gz.sha256")
  actual=$(sha256sum "openssl-$VERSION.tar.gz" | cut -d' ' -f1)
  [ "$expected" = "$actual" ] || { echo "SHA-256 mismatch for openssl-$VERSION.tar.gz"; exit 1; }
  tar xzf "openssl-$VERSION.tar.gz"
  cd "openssl-$VERSION"
  ./Configure enable-fips --prefix="$PREFIX" --openssldir="$PREFIX/ssl" --libdir=lib shared no-docs
  make -j"$(nproc)" >/dev/null
  make install_sw install_ssldirs install_fips >/dev/null
fi

cat > "$PREFIX/ssl/openssl-fips.cnf" <<EOF
config_diagnostics = 1
openssl_conf = openssl_init

.include $PREFIX/ssl/fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
EOF

cat > "$PREFIX/ssl/openssl-default.cnf" <<EOF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect

[default_sect]
activate = 1
EOF

"$PREFIX/bin/openssl" version -a | head -3
OPENSSL_CONF="$PREFIX/ssl/openssl-fips.cnf" "$PREFIX/bin/openssl" list -providers
