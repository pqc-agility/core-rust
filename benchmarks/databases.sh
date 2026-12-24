# Shared by run.sh and soak.sh. Uses $rt, $rust, $net, $pw, $here, $work, and $db (the container).

build() { # example (or PACKAGE and EXAMPLES=--examples)
  echo "building..." >&2
  "$rt" run --rm -v "$here:/src:ro" -v "$work/target:/target" -v "$work/cargo:/usr/local/cargo/registry" \
    -w /src -e CARGO_TARGET_DIR=/target $rust \
    cargo build --locked -q --release -p "${PACKAGE:-pqc-agility-ffi}" ${EXAMPLES:---lib --example "$1"}
  # A certificate authority and a server certificate for this test only.
  "$rt" run --rm -v "$work/tls:/tls" $rust sh -ec '
    cd /tls; new="openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    $new -x509 -days 7 -keyout ca.key -out ca.crt -subj "/CN=benchmark CA"
    $new -keyout server.key -out server.csr -subj "/CN=pqca databases"
    echo "subjectAltName=DNS:pqca-bench-db,DNS:pqca-bench-vault,DNS:pqca-bench-proxy,DNS:pqca-soak-postgresql,DNS:pqca-soak-mysql,DNS:pqca-soak-mariadb" > ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile ext -out server.crt' 2>/dev/null
}

sql() { "$rt" exec -i $db "$@"; }
start() { # database name; sets `settings`, the connection settings of the clients
  own='mkdir -p /certs; cp /tls/ca.crt /tls/server.* /certs/; chmod 600 /certs/server.key; chown -R'
  case $1 in
    PostgreSQL*)
      port=5432 client="psql -qAt -v ON_ERROR_STOP=1 -h127.0.0.1 -Upostgres -dpqca"
      "$rt" run -d --name $db --network $net -v "$work/tls:/tls:ro" -e POSTGRES_PASSWORD=$pw \
        -e POSTGRES_DB=pqca --entrypoint sh postgres:19.0 -c "$own postgres /certs; exec docker-entrypoint.sh \
        postgres -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key \
        -c ssl_groups=${PG_SSL_GROUPS:-X25519MLKEM768:X25519:prime256v1} -c max_connections=600" >/dev/null
      schema=postgresql pack=pack.postgresql.sql users=ci/postgres-test-users.sql ;;
    MySQL*)
      port=3306 client="mysql -h127.0.0.1 -uroot -p$pw"
      "$rt" run -d --name $db --network $net -v "$work/tls:/tls:ro" -e MYSQL_ROOT_PASSWORD=$pw \
        --entrypoint sh mysql:8.4 -c "$own mysql /certs; exec docker-entrypoint.sh mysqld \
        --ssl-ca=/certs/ca.crt --ssl-cert=/certs/server.crt --ssl-key=/certs/server.key --max-connections=600" >/dev/null
      schema=mysql pack=pack.mysql.sql users=ci/mysql-test-users.sql ;;
    MariaDB*)
      port=3306 client="mariadb -h127.0.0.1 -uroot -p$pw"
      "$rt" run -d --name $db --network $net -v "$work/tls:/tls:ro" -e MARIADB_ROOT_PASSWORD=$pw \
        --entrypoint sh mariadb:12.3.3 -c "$own mysql /certs; exec docker-entrypoint.sh mariadbd \
        --ssl-ca=/certs/ca.crt --ssl-cert=/certs/server.crt --ssl-key=/certs/server.key --max-connections=600" >/dev/null
      schema=mariadb pack=pack.mysql.sql users=ci/mysql-test-users.sql ;;
  esac
  for _ in $(seq 1 60); do echo "SELECT 1;" | sql $client >/dev/null 2>&1 && break; sleep 1; done
  for f in spec/schema/$schema/0*.sql spec/policy-packs/core/2026.12.4/$pack $users; do
    # MariaDB writes SET DEFAULT ROLE ... FOR user (MySQL: TO user).
    if [ $schema = mariadb ]; then sed 's/^SET DEFAULT ROLE \(.*\) TO /SET DEFAULT ROLE \1 FOR /' "$f"; else cat "$f"; fi |
      sql $client 2>&1 >/dev/null | grep -iE "^(psql.*)?error" >&2 && exit 1 || true
  done
  settings=()
  for role in PROV:pqca_prov:prov DB:pqca_rt:rt; do
    IFS=: read -r prefix user word <<<"$role"
    settings+=(-e "PQCA_${prefix}_HOST=$db" -e "PQCA_${prefix}_PORT=$port" -e "PQCA_${prefix}_USER=$user"
      -e "PQCA_${prefix}_PASSWORD=$word-test-only" -e "PQCA_${prefix}_CA_FILE=/tls/ca.crt"
      -e "PQCA_${prefix}_ACTOR_ID=0190f1a2-0000-7000-8000-000000000001")
  done
}

start_vault() { # OpenBao 2.7.3 over TLS with KV version 2 at secret/; adds its settings to `settings`
  "$rt" run -d --name $vault --network $net -v "$work/tls:/tls:ro" --user 0 --entrypoint sh \
    openbao/openbao:2.7.3 -c 'mkdir -p /certs; cp /tls/ca.crt /tls/server.* /certs/
      printf "%s\n" "storage \"inmem\" {}" "disable_mlock = true" "listener \"tcp\" {" \
        "  address = \"0.0.0.0:8200\"" "  tls_cert_file = \"/certs/server.crt\"" "  tls_key_file = \"/certs/server.key\"" "}" > /certs/bao.hcl
      exec bao server -config=/certs/bao.hcl' >/dev/null
  bao() { "$rt" exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_SKIP_VERIFY=true ${1:+-e BAO_TOKEN=$1} $vault bao "${@:2}"; }
  for _ in $(seq 1 30); do rc=0; bao "" status >/dev/null 2>&1 || rc=$?; [ $rc = 2 ] && break; sleep 1; done # 2: sealed
  init=$(bao "" operator init -key-shares=1 -key-threshold=1)
  bao "" operator unseal "$(echo "$init" | sed -n 's/^Unseal Key 1: //p')" >/dev/null
  root=$(echo "$init" | sed -n 's/^Initial Root Token: //p')
  for _ in $(seq 1 30); do bao "$root" status >/dev/null 2>&1 && break || sleep 1; done
  bao "$root" secrets enable -path=secret kv-v2 >/dev/null
  # This benchmark only: the root token, for writing (provisioning) and reading (the engine).
  settings+=(-e "PQCA_VAULT_ADDR=https://$vault:8200" -e "PQCA_VAULT_TOKEN=$root" -e "PQCA_VAULT_CA_FILE=/tls/ca.crt")
}
