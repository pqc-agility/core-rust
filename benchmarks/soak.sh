#!/usr/bin/env bash
# Starts a long run in the background: PostgreSQL, MySQL, and MariaDB at the same time, each with a
# client at a steady rate. All connections of the clients are ended every hour (or as given).
# Usage: benchmarks/soak.sh [minutes] [minutes between ending the connections]
# Results: target/bench/soak/*.csv and *.err. Stop and remove: benchmarks/soak.sh stop
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
rt=${RUNTIME:-docker} rust=rust:1-bookworm net=pqca-soak pw=local-test-only
here=$(pwd -W 2>/dev/null || pwd) work=$here/target/bench
kinds="postgresql mysql mariadb"
stop() {
  for k in $kinds; do "$rt" rm -f pqca-soak-$k-client pqca-soak-$k >/dev/null 2>&1 || true; done
  "$rt" network rm $net >/dev/null 2>&1 || true
}
stop
[ "${1:-}" = stop ] && exit
minutes=${1:-480} pause=${2:-60}
. benchmarks/databases.sh
rm -rf target/bench/soak
mkdir -p target/bench/{target,cargo,tls,soak}
"$rt" network create $net >/dev/null
build soak
for k in $kinds; do
  db=pqca-soak-$k
  case $k in
    postgresql) name="PostgreSQL 19.0" shell="psql -qAt -Upostgres -dpqca"
      end="SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'pqca_rt'" ;;
    mysql) name="MySQL 8.4" shell="mysql -N -uroot -p$pw" ;;
    mariadb) name="MariaDB 12.3.3" shell="mariadb -N -uroot -p$pw" ;;
  esac
  [ $k = postgresql ] || end="SELECT CONCAT('KILL ', id, ';') FROM information_schema.processlist WHERE user = 'pqca_rt'"
  start "$name"
  again=cat
  [ $k = postgresql ] || again="$shell"
  "$rt" exec -d $db sh -c "while sleep $((pause * 60)); do echo \"$end\" | $shell 2>/dev/null | $again; done" 2>/dev/null
  "$rt" run -d --name $db-client --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
    -v "$work/soak:/out" "${settings[@]}" $rust sh -c \
    "exec /target/release/examples/soak '$name' $minutes 8 ${RATE:-60} >/out/$k.csv 2>/out/$k.err" >/dev/null
  echo "$name started"
done
