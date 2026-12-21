#!/usr/bin/env bash
# =============================================================================
# CI setup for the production-profile tests (used by pqc-agility-python's CI through its `rust`
# submodule): an OpenBao dev server with TLS (host network,
# https://127.0.0.1:18210) holding
#   * KV version 2 at secret/ (key material, secrets.kind = vault_kv);
#   * the database secrets engine at database/, issuing short-lived PostgreSQL users
#     (authentication = vault_dynamic) in the library's roles:
#       pqca-runtime -> pqca_runtime, pqca-provisioning -> pqca_provisioning,
#       pqca-policy -> pqca_policy_admin; 60-second TTL, so the tests exercise renewal.
#
# Needs PQCA_CI_PG_ROOT_PW (the disposable PostgreSQL superuser password, port 15432). Writes
# PQCA_TEST_VAULT_TLS_ADDR, PQCA_TEST_VAULT_TOKEN, and PQCA_TEST_VAULT_CA_FILE to $GITHUB_ENV.
# =============================================================================
set -euo pipefail
: "${PQCA_CI_PG_ROOT_PW:?set PQCA_CI_PG_ROOT_PW}"
TOKEN=$(openssl rand -hex 16)
echo "::add-mask::$TOKEN"

# Dev TLS mode generates a CA and server certificate and logs the CA file's path.
docker run -d --name openbao-tls --network host openbao/openbao:2.7.3 server -dev -dev-tls \
  -dev-root-token-id="$TOKEN" -dev-listen-address=127.0.0.1:18210
for i in $(seq 1 30); do curl -skf https://127.0.0.1:18210/v1/sys/health >/dev/null && break; sleep 2; done
ca=$(docker logs openbao-tls 2>&1 | grep -oE '/[^ "]*ca[^ "]*[.]pem' | head -1)
if [ -z "$ca" ] || ! curl -skf https://127.0.0.1:18210/v1/sys/health >/dev/null; then
  docker logs openbao-tls
  exit 1
fi
docker cp "openbao-tls:$ca" /tmp/openbao-ca.pem

api() {
  curl -sf --cacert /tmp/openbao-ca.pem -H "X-Vault-Token: $TOKEN" -X "$1" \
    "https://127.0.0.1:18210/v1/$2" --data "$3" >/dev/null
}
api POST sys/mounts/database '{"type": "database"}'
python3 - "$PQCA_CI_PG_ROOT_PW" > /tmp/openbao-db-config.json <<'EOF'
import json, sys
print(json.dumps({
    "plugin_name": "postgresql-database-plugin",
    "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:15432/pqca?sslmode=disable",
    "username": "postgres",
    "password": sys.argv[1],
    "allowed_roles": "pqca-runtime,pqca-provisioning,pqca-policy",
}))
EOF
api POST database/config/pqca @/tmp/openbao-db-config.json
rm -f /tmp/openbao-db-config.json
for pair in pqca-runtime:pqca_runtime pqca-provisioning:pqca_provisioning pqca-policy:pqca_policy_admin; do
  name=${pair%%:*}
  group=${pair##*:}
  python3 - "$group" > /tmp/openbao-role.json <<'EOF'
import json, sys
statement = ("CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
             "VALID UNTIL '{{expiration}}' IN ROLE " + sys.argv[1] + ";")
print(json.dumps({"db_name": "pqca", "creation_statements": [statement],
                  "default_ttl": "60s", "max_ttl": "60s"}))
EOF
  api POST "database/roles/$name" @/tmp/openbao-role.json
done
rm -f /tmp/openbao-role.json

{
  echo "PQCA_TEST_VAULT_TOKEN=$TOKEN"
  echo "PQCA_TEST_VAULT_CA_FILE=/tmp/openbao-ca.pem"
  echo "PQCA_TEST_VAULT_TLS_ADDR=https://127.0.0.1:18210"
} >> "${GITHUB_ENV:-/dev/null}"
echo "OpenBao with TLS, KV, and the database secrets engine ready"
