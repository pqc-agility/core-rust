#!/usr/bin/env bash
# Runs the benchmark in containers on this machine: one database at a time, over TLS.
# Usage: benchmarks/run.sh [seconds per measurement] [repetitions]   (see benchmarks/README.md)
# RUNTIME=nerdctl uses nerdctl instead of docker; OUT names another results file; SETS=a,b measures
# only the sets of algorithms named (see examples/bench.rs).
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
db=pqca-bench-db
clean() { "$rt" rm -f $db >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true

. benchmarks/databases.sh
build bench

echo "database,keys,operation,threads,repetition,per_second,median_us,p95_us,p99_us" >$out
for database in "PostgreSQL 19.0" "MySQL 8.4" "MariaDB 12.3.3"; do
  clean
  start "$database"
  for n in $(seq 1 "$repetitions"); do
    echo "$database, repetition $n" >&2
    for threads in 1 4 16 64; do
      "$rt" run --rm --name pqca-bench-client --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
        "${settings[@]}" -e PQCA_DB_POOL_MAX=$threads -e PQCA_BENCH_SETS=${SETS:-} $rust \
        /target/release/examples/bench "$database" "$seconds" "$n" "$threads" | tee -a $out
    done
  done
done
