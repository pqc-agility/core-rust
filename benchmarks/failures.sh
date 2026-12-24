#!/usr/bin/env bash
# Failure tests: one Engine under steady load (examples/failures.rs) while the database, OpenBao or
# the network between them fails. The engine reaches each service through Toxiproxy 2.12.0, which
# can cut, reset, hold or delay its connections; containers are also restarted and frozen.
# Usage: benchmarks/failures.sh [database ...]         the database timeline, for each database
#        RESTART=1 benchmarks/failures.sh [database ...] restarts, connecting directly
#        BINDING=python|php BINDING_DIR=... benchmarks/failures.sh   the package, with PostgreSQL
#        SECRETS=vault_kv benchmarks/failures.sh        the OpenBao timeline, with PostgreSQL
#        benchmarks/failures.sh rotation                a key rotation with every call under faults
#        benchmarks/failures.sh openbao-reads           OpenBao requests per call (its audit log)
#                                                       (examples/faults/rotation_faults.rs)
# Options: THREADS (8), RATE (rounds a second per thread, 40), TIMEOUT_MS (the library's timeout
# for the database and OpenBao, 2000), KEY_TTL (300), OUT (a CSV to append the per-second lines to).
# RUNTIME=nerdctl uses nerdctl instead of docker. Raw lines: target/bench/failures/.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
rt=${RUNTIME:-docker} rust=rust:1-bookworm net=pqca-bench pw=local-test-only
here=$(pwd -W 2>/dev/null || pwd) work=$here/target/bench
db=pqca-bench-db vault=pqca-bench-vault proxy=pqca-bench-proxy loader=pqca-bench-client
threads=${THREADS:-8} rate=${RATE:-40} timeout=${TIMEOUT_MS:-2000} ttl=${KEY_TTL:-300}
clean() { "$rt" rm -f $loader $proxy $vault $db >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true

# Toxiproxy 2.12.0 (18 March 2025), checked against its published SHA-256.
tp_dir=target/bench/tools/toxiproxy tp_file=toxiproxy_2.12.0_linux_amd64.tar.gz
tp_sha=65e042d3fc2290c099527bc506446a6fd863a09f113b8944b636ece70221c2b3
if [ ! -f $tp_dir/x/toxiproxy-server ]; then
  mkdir -p $tp_dir/x
  curl -sSfL -o $tp_dir/$tp_file https://github.com/Shopify/toxiproxy/releases/download/v2.12.0/$tp_file
  echo "$tp_sha  $tp_dir/$tp_file" | sha256sum -c --quiet
  tar -xzf $tp_dir/$tp_file -C $tp_dir/x toxiproxy-server toxiproxy-cli
fi

# Stops before starting if this computer is short of memory or disk (Windows: free memory, drive C).
guard() {
  command -v powershell >/dev/null || return 0
  local free disk
  free=$(powershell -NoProfile -Command '[int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1024)' | tr -d '\r')
  disk=$(powershell -NoProfile -Command '[int]((Get-PSDrive C).Free/1GB)' | tr -d '\r')
  if [ "$free" -lt 2500 ] || [ "$disk" -lt 8 ]; then echo "stopped: $free MB memory, $disk GB disk free" >&2; exit 1; fi
}
guard
. benchmarks/databases.sh
mkdir -p target/bench/{target,cargo,tls,failures}
build failures
phase() { echo "$1" > target/bench/failures/phase.new && mv -f target/bench/failures/phase.new target/bench/failures/phase; }
tp() { "$rt" exec $proxy /tp/toxiproxy-cli "$@" >/dev/null; }

start_proxy() { # name listen-port upstream
  if ! "$rt" ps --format '{{.Names}}' | grep -qx $proxy; then
    "$rt" run -d --name $proxy --network $net -v "$work/tools/toxiproxy/x:/tp:ro" $rust \
      /tp/toxiproxy-server -host 0.0.0.0 >/dev/null
    for _ in $(seq 1 20); do tp list && break; sleep 1; done
  fi
  tp create -l 0.0.0.0:$2 -u $3 $1
}

# OpenBao 2.7.3 with integrated (Raft) storage, so its keys survive a restart, over TLS; KV version 2 at secret/.
start_openbao() {
  "$rt" run -d --name $vault --network $net -v "$work/tls:/tls:ro" --user 0 -e AUDIT=${AUDIT:-} --entrypoint sh \
    openbao/openbao:2.7.3 -c 'mkdir -p /certs /bao; cp /tls/ca.crt /tls/server.* /certs/
      printf "%s\n" "storage \"raft\" {" "  path = \"/bao\"" "  node_id = \"bench\"" "}" \
        "api_addr = \"https://127.0.0.1:8200\"" "cluster_addr = \"https://127.0.0.1:8201\"" "listener \"tcp\" {" \
        "  address = \"0.0.0.0:8200\"" "  tls_cert_file = \"/certs/server.crt\"" "  tls_key_file = \"/certs/server.key\"" "}" > /certs/bao.hcl
      # OpenBao 2.7 accepts audit devices only in its configuration.
      [ -z "$AUDIT" ] || printf "%s\n" "audit \"file\" \"to-file\" {" "  options {" \
        "    file_path = \"/bao/audit.log\"" "  }" "}" >> /certs/bao.hcl
      exec bao server -config=/certs/bao.hcl' >/dev/null
  wait_sealed
  init=$(bao "" operator init -key-shares=1 -key-threshold=1)
  unseal_key=$(echo "$init" | sed -n 's/^Unseal Key 1: //p')
  root=$(echo "$init" | sed -n 's/^Initial Root Token: //p')
  unseal
  bao "$root" secrets enable -path=secret kv-v2 >/dev/null
  # The engine reads with its own token, so it can be revoked; provisioning writes with root.
  engine_token=$(bao "$root" token create -field=token -period=24h)
  start_proxy secrets 18200 $vault:8200
  settings+=(-e "PQCA_VAULT_ADDR=https://$vault:8200" -e "PQCA_VAULT_TOKEN=$root" -e "PQCA_VAULT_CA_FILE=/tls/ca.crt"
    -e "PQCA_VAULTRT_ADDR=https://$proxy:18200" -e "PQCA_VAULTRT_TOKEN=$engine_token"
    -e "PQCA_VAULTRT_CA_FILE=/tls/ca.crt" -e "PQCA_VAULTRT_TIMEOUT_MS=$timeout")
}
bao() { "$rt" exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_SKIP_VERIFY=true ${1:+-e BAO_TOKEN=$1} $vault bao "${@:2}"; }
wait_sealed() { for _ in $(seq 1 60); do rc=0; bao "" status >/dev/null 2>&1 || rc=$?; [ $rc = 2 ] && return; sleep 1; done; }
unseal() {
  bao "" operator unseal "$unseal_key" >/dev/null
  for _ in $(seq 1 30); do bao "$root" status >/dev/null 2>&1 && return || sleep 1; done
}

# The same steps for each service: $1 is the proxy, $2 the container.
faults() {
  local p=$1 c=$2
  phase baseline; sleep 20
  phase freeze; "$rt" pause $c >/dev/null; sleep 15; "$rt" unpause $c >/dev/null
  phase after-freeze; sleep 20
  phase reset; tp toxic add -t reset_peer -a timeout=0 -n reset $p; sleep 3; tp toxic remove -n reset $p
  phase after-reset; sleep 15
  phase unreachable; tp toggle $p; sleep 10; tp toggle $p
  phase after-unreachable; sleep 15
  phase no-answer; tp toxic add -t timeout -a timeout=0 -n hole $p; sleep 15; tp toxic remove -n hole $p
  phase after-no-answer; sleep 20
  for ms in 1 10 50; do
    phase delay-${ms}ms; tp toxic add -t latency -a latency=$ms -n delay $p; sleep 30; tp toxic remove -n delay $p
  done
  phase after-delay; sleep 15
}

run() { # database name, output name, seconds, timeline function
  rm -f target/bench/failures/$2.csv
  "$rt" run -d --name $loader --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
    -v "$work/failures:/out" "${settings[@]}" -e PQCA_DB_HOST=${DB_HOST:-$proxy} -e PQCA_DB_PORT=${DB_PORT:-15432} \
    -e PQCA_DB_TIMEOUT_MS=$timeout -e PQCA_DB_POOL_MAX=$threads -e PQCA_BENCH_PHASE=/out/phase \
    -e PQCA_BENCH_KEY_TTL=$ttl ${SECRETS:+-e PQCA_BENCH_SECRETS=$SECRETS} $rust \
    sh -c "exec /target/release/examples/failures '$1' $3 $threads $rate >/out/$2.csv 2>/out/$2.err" >/dev/null
  phase setup
  for _ in $(seq 1 120); do [ -s target/bench/failures/$2.csv ] && break; sleep 1; done
  $4
  phase ${END_PHASE:-end}
  status=$("$rt" wait $loader)
  "$rt" logs $loader 2>&1 | tail -5 >&2 || true
  "$rt" rm -f $loader >/dev/null
  [ "$status" = 0 ] || { echo "$2: the client stopped with status $status" >&2; cat target/bench/failures/$2.err >&2; exit 1; }
  if [ -n "${OUT:-}" ]; then
    [ -s "$OUT" ] || echo "run,database,secrets,key_ttl,timeout_ms,second,phase,ok,failed,reasons,p99_ms,slowest_ms,memory_kib,files,threads" > "$OUT"
    sed "s/^/$2,/; s/^\([^,]*\),\([^,]*\),/\1,\2,${SECRETS:-dev_database},$ttl,$timeout,/" target/bench/failures/$2.csv >> "$OUT"
  fi
  echo "$2 done" >&2
}

if [ "${1:-}" = openbao-reads ]; then
  # How many OpenBao requests each call makes: OpenBao's audit log counted per operation, with the
  # key cache off (KEY_TTL=0) and on (300 s).
  start "PostgreSQL 19.0"
  start_proxy store 15432 $db:5432
  SECRETS=vault_kv
  AUDIT=1 start_openbao
  rm -f target/bench/failures/openbao-reads.csv
  for ttl in 0 300; do
    "$rt" run --rm --name $loader --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
      "${settings[@]}" -e PQCA_DB_HOST=$proxy -e PQCA_DB_PORT=15432 -e PQCA_BENCH_SECRETS=vault_kv \
      -e PQCA_BENCH_KEY_TTL=$ttl -e PQCA_BENCH_COUNT=100 $rust \
      /target/release/examples/failures "PostgreSQL 19.0" 0 1 1 | sed "s/^/$ttl,/" >> target/bench/failures/openbao-reads.csv
  done
  "$rt" exec $vault cat /bao/audit.log > target/bench/failures/openbao-audit.log
  python3 -I benchmarks/openbao_reads.py target/bench/failures/openbao-reads.csv target/bench/failures/openbao-audit.log
elif [ "${1:-}" = rotation ]; then
  PACKAGE=pqc-agility-examples EXAMPLES="--example rotation_faults" build rotation_faults
  start "PostgreSQL 19.0"
  start_proxy store 15432 $db:5432
  # Every user of the examples through the proxy.
  connections=()
  for role in POL:pqca_pol:pol PROV:pqca_prov:prov DB:pqca_rt:rt; do
    IFS=: read -r prefix user word <<<"$role"
    connections+=(-e "PQCA_${prefix}_HOST=$proxy" -e "PQCA_${prefix}_PORT=15432" -e "PQCA_${prefix}_USER=$user"
      -e "PQCA_${prefix}_PASSWORD=$word-test-only" -e "PQCA_${prefix}_CA_FILE=/tls/ca.crt"
      -e "PQCA_${prefix}_APP_SCHEMA=app_service_example" -e "PQCA_${prefix}_TIMEOUT_MS=$timeout"
      -e "PQCA_${prefix}_ACTOR_ID=0190f1a2-0000-7000-8000-000000000001")
  done
  "$rt" run --rm --name $loader --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
    "${connections[@]}" $rust /target/release/examples/rotation_faults | tee target/bench/failures/rotation.csv
  grep -q '^result,passed' target/bench/failures/rotation.csv
elif [ -n "${BINDING:-}" ]; then
  # The Python or PHP package (BINDING=python or php; BINDING_DIR: its repository) in one process,
  # with PostgreSQL behind the proxy: the failures must reach the application as reason codes.
  case $BINDING in
    python) image=pqca-bench-python run_it="python -I benchmarks/bench.py" ;;
    php) image=pqca-bench-php run_it="php benchmarks/bench.php" ;;
  esac
  repo=$(cd "${BINDING_DIR:?BINDING_DIR: the repository of the package}" && (pwd -W 2>/dev/null || pwd))
  start "PostgreSQL 19.0"
  start_proxy store 15432 $db:5432
  rm -f target/bench/failures/$BINDING.csv
  "$rt" run -d --name $loader --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
    -v "$work/failures:/out" -v "$repo:/app:ro" -w /app -e PQCA_LIBRARY=/target/release/libpqc_agility.so \
    "${settings[@]}" -e PQCA_DB_HOST=$proxy -e PQCA_DB_PORT=15432 -e PQCA_DB_TIMEOUT_MS=$timeout \
    -e PQCA_BENCH_PHASE=/out/phase -e FAILURES=110 -e RATE=${RATE:-50} $image \
    sh -c "exec $run_it 'PostgreSQL 19.0' 0 1 1 >/out/$BINDING.csv 2>/out/$BINDING.err" >/dev/null
  phase setup
  for _ in $(seq 1 120); do [ -s target/bench/failures/$BINDING.csv ] && break; sleep 1; done
  phase baseline; sleep 10
  phase freeze; "$rt" pause $db >/dev/null; sleep 10; "$rt" unpause $db >/dev/null
  phase after-freeze; sleep 15
  phase unreachable; tp toggle store; sleep 10; tp toggle store
  phase after-unreachable; sleep 15
  phase no-answer; tp toxic add -t timeout -a timeout=0 -n hole store; sleep 10; tp toxic remove -n hole store
  phase after-no-answer; sleep 15
  phase end
  status=$("$rt" wait $loader)
  "$rt" rm -f $loader >/dev/null
  [ "$status" = 0 ] || { echo "$BINDING: stopped with status $status" >&2; cat target/bench/failures/$BINDING.err >&2; exit 1; }
  cat target/bench/failures/$BINDING.csv
elif [ "${SECRETS:-}" = vault_kv ]; then
  start "PostgreSQL 19.0"
  start_proxy store 15432 $db:5432
  start_openbao
  openbao_timeline() {
    faults secrets $vault
    phase restart; "$rt" restart $vault >/dev/null; wait_sealed; sleep 5
    phase sealed; sleep 10; unseal
    phase after-restart; sleep 20
    phase seal; bao "$root" operator seal >/dev/null; sleep 15; unseal
    phase after-seal; sleep 20
    phase token-revoked; bao "$root" token revoke "$engine_token" >/dev/null
  }
  END_PHASE=token-revoked run "PostgreSQL 19.0" openbao-ttl$ttl 420 openbao_timeline
else
  for name in "${@:-PostgreSQL 19.0}"; do
    clean
    start "$name"
    case $name in PostgreSQL*) port=5432 ;; *) port=3306 ;; esac
    start_proxy store 15432 $db:$port
    short=$(echo "$name" | cut -d' ' -f1 | tr 'A-Z' 'a-z')
    if [ -n "${RESTART:-}" ]; then
      # Restarts without the proxy: Toxiproxy dials the database in the loop that accepts
      # connections, so one dial to the old address would hold up every new connection.
      restart_timeline() {
        phase baseline; sleep 20
        phase restart; "$rt" restart $db >/dev/null
        phase after-restart; sleep 60
      }
      DB_HOST=$db DB_PORT=$port run "$name" $short-restart 100 restart_timeline
    else
      database_timeline() { faults store $db; }
      run "$name" $short 260 database_timeline
    fi
  done
fi
