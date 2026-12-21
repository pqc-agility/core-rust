#!/usr/bin/env bash
# Runs the benchmark in containers on this machine: one database at a time, over TLS.
# Usage: benchmarks/run.sh [seconds per measurement] [repetitions]   (see benchmarks/README.md)
# RUNTIME=nerdctl uses nerdctl instead of docker; OUT names another results file.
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
clean() { "$rt" rm -f pqca-bench-db >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true

echo "building..." >&2
"$rt" run --rm -v "$here:/src:ro" -v "$work/target:/target" -v "$work/cargo:/usr/local/cargo/registry" \
  -w /src -e CARGO_TARGET_DIR=/target $rust \
  cargo build --locked -q --release -p pqc-agility-ffi --example bench
# A certificate authority and a server certificate for this test only.
"$rt" run --rm -v "$work/tls:/tls" $rust sh -ec '
  cd /tls; new="openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
  $new -x509 -days 7 -keyout ca.key -out ca.crt -subj "/CN=benchmark CA"
  $new -keyout server.key -out server.csr -subj "/CN=pqca-bench-db"
  echo "subjectAltName=DNS:pqca-bench-db" > ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile ext -out server.crt' 2>/dev/null

sql() { "$rt" exec -i pqca-bench-db "$@"; }
start() { # name
  clean
  own='mkdir -p /certs; cp /tls/ca.crt /tls/server.* /certs/; chmod 600 /certs/server.key; chown -R'
  case $1 in
    PostgreSQL*)
      port=5432 client="psql -qAt -v ON_ERROR_STOP=1 -h127.0.0.1 -Upostgres -dpqca"
      "$rt" run -d --name pqca-bench-db --network $net -v "$work/tls:/tls:ro" -e POSTGRES_PASSWORD=$pw \
        -e POSTGRES_DB=pqca --entrypoint sh postgres:19.0 -c "$own postgres /certs; exec docker-entrypoint.sh \
        postgres -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key" >/dev/null
      schema=postgresql pack=pack.postgresql.sql users=ci/postgres-test-users.sql ;;
    MySQL*)
      port=3306 client="mysql -h127.0.0.1 -uroot -p$pw"
      "$rt" run -d --name pqca-bench-db --network $net -v "$work/tls:/tls:ro" -e MYSQL_ROOT_PASSWORD=$pw \
        --entrypoint sh mysql:8.4 -c "$own mysql /certs; exec docker-entrypoint.sh mysqld \
        --ssl-ca=/certs/ca.crt --ssl-cert=/certs/server.crt --ssl-key=/certs/server.key" >/dev/null
      schema=mysql pack=pack.mysql.sql users=ci/mysql-test-users.sql ;;
    MariaDB*)
      port=3306 client="mariadb -h127.0.0.1 -uroot -p$pw"
      "$rt" run -d --name pqca-bench-db --network $net -v "$work/tls:/tls:ro" -e MARIADB_ROOT_PASSWORD=$pw \
        --entrypoint sh mariadb:12.3.3 -c "$own mysql /certs; exec docker-entrypoint.sh mariadbd \
        --ssl-ca=/certs/ca.crt --ssl-cert=/certs/server.crt --ssl-key=/certs/server.key" >/dev/null
      schema=mariadb pack=pack.mysql.sql users=ci/mysql-test-users.sql ;;
  esac
  for _ in $(seq 1 60); do echo "SELECT 1;" | sql $client >/dev/null 2>&1 && break; sleep 1; done
  for f in spec/schema/$schema/0*.sql spec/policy-packs/core/2026.12.4/$pack $users; do
    # MariaDB writes SET DEFAULT ROLE ... FOR user (MySQL: TO user).
    if [ $schema = mariadb ]; then sed 's/^SET DEFAULT ROLE \(.*\) TO /SET DEFAULT ROLE \1 FOR /' "$f"; else cat "$f"; fi |
      sql $client 2>&1 >/dev/null | grep -iE "^(psql.*)?error" >&2 && exit 1 || true
  done
}

echo "database,keys,operation,threads,repetition,per_second,median_us,p95_us,p99_us" >$out
for database in "PostgreSQL 19.0" "MySQL 8.4" "MariaDB 12.3.3"; do
  start "$database"
  settings=()
  for role in PROV:pqca_prov:prov DB:pqca_rt:rt; do
    IFS=: read -r prefix user word <<<"$role"
    settings+=(-e "PQCA_${prefix}_HOST=pqca-bench-db" -e "PQCA_${prefix}_PORT=$port" -e "PQCA_${prefix}_USER=$user"
      -e "PQCA_${prefix}_PASSWORD=$word-test-only" -e "PQCA_${prefix}_CA_FILE=/tls/ca.crt"
      -e "PQCA_${prefix}_ACTOR_ID=0190f1a2-0000-7000-8000-000000000001")
  done
  for n in $(seq 1 "$repetitions"); do
    echo "$database, repetition $n" >&2
    "$rt" run --rm --name pqca-bench-client --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
      "${settings[@]}" $rust /target/release/examples/bench "$database" "$seconds" "$n" | tee -a $out
  done
done
