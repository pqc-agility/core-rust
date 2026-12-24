//! Kubernetes authentication against a real cluster: OpenBao verifies the service-account
//! tokens with the cluster's API (TokenReview) and grants the role's policy. CI creates a kind
//! cluster and configures OpenBao with `ci/kind-openbao.sh`; without its variables
//! (`PQCA_TEST_K8S_VAULT_ADDR`, `PQCA_TEST_K8S_ROLE`, `PQCA_TEST_K8S_JWT_FILE`,
//! `PQCA_TEST_K8S_OTHER_JWT_FILE`) the test is skipped.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::sync::Arc;
use std::time::Duration;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::{SecretKeyStore, SecretKeyWriter};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_secrets_vault::{KubernetesAuth, TokenSource, VaultError};
use pqc_agility_secrets_vault::{VaultConfig, VaultKvConfig, VaultKvStore};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn store(server: &VaultConfig, prefix: &str, auth: Arc<dyn TokenSource>) -> VaultKvStore {
    let mut c = VaultKvConfig::new(server.clone());
    c.path_prefix = prefix.into();
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    VaultKvStore::new(&c, auth, chain).unwrap()
}

#[test]
fn service_account_authentication_against_a_real_cluster() {
    let (Some(addr), Some(role), Some(jwt), Some(other_jwt)) = (
        var("PQCA_TEST_K8S_VAULT_ADDR"),
        var("PQCA_TEST_K8S_ROLE"),
        var("PQCA_TEST_K8S_JWT_FILE"),
        var("PQCA_TEST_K8S_OTHER_JWT_FILE"),
    ) else {
        eprintln!("skipped: the kind cluster and OpenBao Kubernetes auth are not configured");
        return;
    };
    let mut server = VaultConfig::new(&addr);
    server.allow_plain_http = true; // disposable dev server on the runner
    let auth: Arc<dyn TokenSource> =
        Arc::new(KubernetesAuth::new(&server, "kubernetes", &role, &jwt).unwrap());

    // The service account's role grants create/read/delete under its prefix only.
    let kv = store(&server, "pqc-agility-k8s", auth.clone());
    let r = kv.store("symmetric_key", "AES-256-CTR", &[9; 32]).unwrap();
    assert_eq!(*kv.load(&r).unwrap(), [9; 32]);
    let outside = store(&server, "pqc-agility-elsewhere", auth.clone());
    let e = outside
        .store("symmetric_key", "AES-256-CTR", &[1; 32])
        .unwrap_err();
    assert!(
        e.message().contains("HTTP 403")
            && e.kind() == pqc_agility_core::engine::StoreErrorKind::Refused,
        "{e:?}"
    );

    // The Vault token lives 60 seconds; after 45 seconds the source has logged in again, and
    // requests keep working without any token on disk.
    std::thread::sleep(Duration::from_secs(45));
    assert_eq!(*kv.load(&r).unwrap(), [9; 32]);
    kv.destroy(&r).unwrap();
    assert!(kv.load(&r).unwrap_err().message().contains("not found"));

    // A service account not bound to the role cannot log in.
    let other = KubernetesAuth::new(&server, "kubernetes", &role, &other_jwt).unwrap();
    assert!(
        matches!(other.token(), Err(VaultError::Refused(_))),
        "an unbound service account must be refused"
    );
    // Nor can a forged token.
    let forged = std::env::temp_dir().join(format!("pqca-forged-{}", std::process::id()));
    std::fs::write(&forged, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln").unwrap();
    let f = KubernetesAuth::new(&server, "kubernetes", &role, &forged).unwrap();
    assert!(f.token().is_err());
    std::fs::remove_file(forged).ok();
}
