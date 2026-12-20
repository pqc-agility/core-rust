#!/usr/bin/env bash
# =============================================================================
# CI setup for the Kubernetes authentication test: a disposable kind cluster and an OpenBao dev
# server whose Kubernetes auth method verifies service-account tokens against that cluster.
#
#   * namespace pqca; service accounts pqca-app (bound to the role) and pqca-other (not bound);
#   * OpenBao (host network, 127.0.0.1:18220) with auth/kubernetes configured from the cluster's
#     API address and CA, and a token reviewer bound to system:auth-delegator;
#   * role pqca-app: tokens with policy pqca-kv (create/read under secret/data/pqc-agility-k8s/*,
#     delete under secret/metadata/pqc-agility-k8s/*) and a 60-second TTL, so the test also
#     exercises renewal.
#
# Writes service-account tokens to /tmp/pqca-app.jwt and /tmp/pqca-other.jwt and the test
# variables to $GITHUB_ENV. Uses the kind and kubectl preinstalled on GitHub's Ubuntu runners.
# =============================================================================
set -euo pipefail
kind version
kubectl version --client

kind create cluster --name pqca --wait 180s
kubectl create namespace pqca
kubectl -n pqca create serviceaccount pqca-app
kubectl -n pqca create serviceaccount pqca-other
kubectl -n pqca create serviceaccount openbao-reviewer
kubectl create clusterrolebinding openbao-reviewer --clusterrole=system:auth-delegator \
  --serviceaccount=pqca:openbao-reviewer

REVIEWER=$(kubectl -n pqca create token openbao-reviewer --duration=2h)
echo "::add-mask::$REVIEWER"
kubectl -n pqca create token pqca-app --duration=1h > /tmp/pqca-app.jwt
kubectl -n pqca create token pqca-other --duration=1h > /tmp/pqca-other.jwt
API=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > /tmp/k8s-ca.pem

TOKEN=$(openssl rand -hex 16)
echo "::add-mask::$TOKEN"
docker run -d --name openbao-k8s --network host openbao/openbao:2.7.3 server -dev \
  -dev-root-token-id="$TOKEN" -dev-listen-address=127.0.0.1:18220
for i in $(seq 1 30); do curl -sf http://127.0.0.1:18220/v1/sys/health >/dev/null && break; sleep 2; done

api() { curl -sf -H "X-Vault-Token: $TOKEN" -X "$1" "http://127.0.0.1:18220/v1/$2" --data "$3" >/dev/null; }
api POST sys/auth/kubernetes '{"type":"kubernetes"}'
python3 -c 'import json,sys; print(json.dumps({"kubernetes_host": sys.argv[1], "kubernetes_ca_cert": open("/tmp/k8s-ca.pem").read(), "token_reviewer_jwt": sys.argv[2]}))' \
  "$API" "$REVIEWER" > /tmp/k8s-auth-config.json
api POST auth/kubernetes/config @/tmp/k8s-auth-config.json
rm -f /tmp/k8s-auth-config.json
api PUT sys/policies/acl/pqca-kv '{"policy": "path \"secret/data/pqc-agility-k8s/*\" { capabilities = [\"create\", \"read\"] }\npath \"secret/metadata/pqc-agility-k8s/*\" { capabilities = [\"delete\"] }"}'
api POST auth/kubernetes/role/pqca-app '{"bound_service_account_names": ["pqca-app"], "bound_service_account_namespaces": ["pqca"], "token_policies": ["pqca-kv"], "token_ttl": "60s", "token_max_ttl": "60s"}'

{
  echo "PQCA_TEST_K8S_VAULT_ADDR=http://127.0.0.1:18220"
  echo "PQCA_TEST_K8S_ROLE=pqca-app"
  echo "PQCA_TEST_K8S_JWT_FILE=/tmp/pqca-app.jwt"
  echo "PQCA_TEST_K8S_OTHER_JWT_FILE=/tmp/pqca-other.jwt"
} >> "${GITHUB_ENV:-/dev/null}"
echo "kind cluster and OpenBao Kubernetes auth ready"
