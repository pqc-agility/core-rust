#!/usr/bin/env bash
# =============================================================================
# A disposable CA and a server certificate for 127.0.0.1 (ECDSA P-384), so the CI PostgreSQL
# accepts verified TLS. Writes /tmp/pg-tls/{ca.crt,server.crt,server.key}; the key is owned by
# the container's postgres user (uid 999) as PostgreSQL requires.
# =============================================================================
set -euo pipefail
d=/tmp/pg-tls
rm -rf "$d" && mkdir -p "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 2 \
  -subj "/CN=pqc-agility CI database CA" -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -subj "/CN=127.0.0.1" -keyout "$d/server.key" -out "$d/server.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$d/ext.cnf"
openssl x509 -req -in "$d/server.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial \
  -days 2 -extfile "$d/ext.cnf" -out "$d/server.crt" 2>/dev/null
rm -f "$d/ca.key" "$d/server.csr" "$d/ext.cnf" "$d/ca.srl"
sudo chown 999:999 "$d/server.key" "$d/server.crt"
sudo chmod 600 "$d/server.key"
echo "PostgreSQL TLS certificate ready"
