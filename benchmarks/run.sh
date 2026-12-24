#!/usr/bin/env bash
# Runs the benchmark in containers on this machine: one database at a time, over TLS.
# Usage: benchmarks/run.sh [seconds per measurement] [repetitions]   (see benchmarks/README.md)
# RUNTIME=nerdctl uses nerdctl instead of docker; OUT names another results file; SETS=a,b measures
# only the sets of algorithms named (see examples/bench.rs). More options:
#   THREADS="1 4 16 64"      the thread counts (one database connection per thread)
#   DATABASES="PostgreSQL 19.0,MySQL 8.4,MariaDB 12.3.3"   the databases, comma-separated
#   PG_SSL_GROUPS=X25519:prime256v1   PostgreSQL's key exchange groups (default: hybrid first)
#   SECRETS=vault_kv          keys in OpenBao (KV version 2, over TLS) instead of the database
#   KEY_TTL=0                 seconds keys stay cached in the engine (default 300)
#   CONNECT=200               instead, time a new engine and its first open, 200 times
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
seconds=${1:-3} repetitions=${2:-3} rt=${RUNTIME:-docker}
rust=rust:1-bookworm net=pqca-bench pw=local-test-only
here=$(pwd -W 2>/dev/null || pwd)
out=${OUT:-benchmarks/results.csv}
# Build cache and test certificates, in a folder that git ignores.
work=$here/target/bench
mkdir -p target/bench/{target,cargo,tls}
db=pqca-bench-db vault=pqca-bench-vault
clean() { "$rt" rm -f $db $vault >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true

. benchmarks/databases.sh
build bench

echo "database,keys,operation,threads,repetition,per_second,median_us,p95_us,p99_us" >$out
IFS=, read -r -a databases <<<"${DATABASES:-PostgreSQL 19.0,MySQL 8.4,MariaDB 12.3.3}"
for database in "${databases[@]}"; do
  clean
  start "$database"
  [ "${SECRETS:-}" = vault_kv ] && start_vault
  for n in $(seq 1 "$repetitions"); do
    echo "$database, repetition $n" >&2
    counts=${THREADS:-1 4 16 64}; [ -n "${CONNECT:-}" ] && counts=1
    for threads in $counts; do
      "$rt" run --rm --name pqca-bench-client --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
        "${settings[@]}" -e PQCA_DB_POOL_MAX=$threads -e PQCA_BENCH_SETS=${SETS:-} \
        -e PQCA_BENCH_SECRETS=${SECRETS:-} -e PQCA_BENCH_KEY_TTL=${KEY_TTL:-300} ${CONNECT:+-e PQCA_BENCH_CONNECT=$CONNECT} \
        $rust /target/release/examples/bench "$database" "$seconds" "$n" "$threads" | tee -a $out
    done
  done
done
