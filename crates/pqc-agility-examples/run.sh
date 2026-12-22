#!/usr/bin/env bash
# Runs the examples against PostgreSQL 19 over TLS, in containers on this machine.
# Usage: crates/pqc-agility-examples/run.sh [example ...]   (default: all)
# RUNTIME=nerdctl uses nerdctl instead of docker.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
rt=${RUNTIME:-docker} rust=rust:1-bookworm net=pqca-bench pw=local-test-only
here=$(pwd -W 2>/dev/null || pwd)
work=$here/target/bench
mkdir -p target/bench/{target,cargo,tls}
db=pqca-bench-db
clean() { "$rt" rm -f $db >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true

. benchmarks/databases.sh
PACKAGE=pqc-agility-examples EXAMPLES=--examples build
start "PostgreSQL 19.0"
# One database user per part: policy administration, provisioning, erasure, and the application (the
# test users of ci/postgres-test-users.sql). manual_setup reads PQCA_PG_*.
connections=(-e PQCA_PG_HOST=$db -e PQCA_PG_CA_FILE=/tls/ca.crt)
for role in POL:pqca_pol:pol PROV:pqca_prov:prov ERASE:pqca_erase:erase DB:pqca_rt:rt; do
  IFS=: read -r prefix user word <<<"$role"
  connections+=(-e "PQCA_${prefix}_HOST=$db" -e "PQCA_${prefix}_USER=$user" -e "PQCA_${prefix}_PASSWORD=$word-test-only"
    -e "PQCA_${prefix}_CA_FILE=/tls/ca.crt" -e "PQCA_${prefix}_APP_SCHEMA=app_service_example"
    -e "PQCA_${prefix}_ACTOR_ID=0190f1a2-0000-7000-8000-000000000001")
done
examples=("$@")
[ ${#examples[@]} -gt 0 ] || examples=($(ls crates/pqc-agility-examples/examples | sed -n 's/\.rs$//p'))
for example in "${examples[@]}"; do
  echo "== $example"
  "$rt" run --rm --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" -v "$here:/src:ro" \
    "${connections[@]}" $rust /target/release/examples/$example
done
