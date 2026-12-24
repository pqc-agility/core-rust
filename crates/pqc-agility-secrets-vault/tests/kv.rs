//! Integration tests against live KV version 2 engines (OpenBao and HashiCorp Vault dev servers,
//! which mount KV version 2 at `secret/`).
//!
//! Set `PQCA_TEST_TRANSIT_ADDRS` (comma-separated `http://host:port`) and
//! `PQCA_TEST_TRANSIT_TOKEN` (a root token of those disposable servers); CI starts both servers
//! for the Transit and KV adapters. Without them the tests are skipped.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::{SecretKeyStore, SecretKeyWriter};
use pqc_agility_core::memory::generate_key_material;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_secrets_vault::{
    PROVIDER_ID, StaticToken, TokenFile, VaultConfig, VaultKvConfig, VaultKvStore,
};

fn servers() -> Option<(Vec<String>, String)> {
    let addrs = std::env::var("PQCA_TEST_TRANSIT_ADDRS").ok()?;
    let token = std::env::var("PQCA_TEST_TRANSIT_TOKEN").ok()?;
    Some((
        addrs.split(',').map(|s| s.trim().to_owned()).collect(),
        token,
    ))
}

fn chain() -> Arc<ProviderChain> {
    Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ))
}

fn kv(
    addr: &str,
    prefix: &str,
    token: Arc<dyn pqc_agility_secrets_vault::TokenSource>,
) -> VaultKvStore {
    let mut server = VaultConfig::new(addr);
    server.allow_plain_http = true; // disposable dev servers
    let mut c = VaultKvConfig::new(server);
    c.path_prefix = prefix.into();
    VaultKvStore::new(&c, token, chain()).unwrap()
}

#[test]
fn store_load_destroy_on_openbao_and_vault() {
    let Some((addrs, token)) = servers() else {
        eprintln!("skipped: PQCA_TEST_TRANSIT_ADDRS / PQCA_TEST_TRANSIT_TOKEN not set");
        return;
    };
    let ch = chain();
    for addr in &addrs {
        let store = kv(
            addr,
            "pqc-agility-test",
            Arc::new(StaticToken::new(token.clone())),
        );
        assert_eq!(store.provider_id(), PROVIDER_ID);

        // Every kind of material round-trips exactly.
        for (kind, alg) in [
            ("symmetric_key", "AES-256-CTR"),
            ("private_key", "ML-DSA-65"),
            ("private_key", "ML-KEM-768"),
        ] {
            let (secret, public) = generate_key_material(&ch, alg).unwrap();
            let r = store.store(kind, alg, &secret).unwrap();
            assert!(r.starts_with("pqc-agility-test/"), "{r}");
            assert_eq!(*store.load(&r).unwrap(), *secret, "{addr} {alg}");
            if !public.is_empty() {
                let rp = store.store("public_key", alg, &public).unwrap();
                assert_eq!(*store.load(&rp).unwrap(), public);
                store.destroy(&rp).unwrap();
            }
            // Destruction removes every version; a second destruction is not an error.
            store.destroy(&r).unwrap();
            store.destroy(&r).unwrap();
            let e = store.load(&r).unwrap_err();
            assert!(
                e.message().contains("not found")
                    && e.kind() == pqc_agility_core::engine::StoreErrorKind::Data,
                "{addr}: {e:?}"
            );
        }

        // References outside the prefix are never read, even if the entry exists.
        let other = kv(
            addr,
            "other-team",
            Arc::new(StaticToken::new(token.clone())),
        );
        let foreign = other
            .store("symmetric_key", "AES-256-CTR", &[7; 32])
            .unwrap();
        let e = store.load(&foreign).unwrap_err();
        assert!(
            e.message().contains("prefix")
                && e.kind() == pqc_agility_core::engine::StoreErrorKind::InvalidInput
        );
        assert!(store.destroy(&foreign).is_err());
        assert_eq!(*other.load(&foreign).unwrap(), [7; 32]);
        other.destroy(&foreign).unwrap();

        // A wrong token is refused; the error carries no secret.
        let wrong = kv(
            addr,
            "pqc-agility-test",
            Arc::new(StaticToken::new("not-the-token")),
        );
        let e = wrong
            .store("symmetric_key", "AES-256-CTR", &[1; 32])
            .unwrap_err();
        assert!(
            e.message().contains("HTTP 403")
                && e.kind() == pqc_agility_core::engine::StoreErrorKind::Refused,
            "{addr}: {e:?}"
        );
        assert!(!e.message().contains(&token));

        // A token file is re-read on every request (Vault Agent / OpenBao Agent sinks).
        let dir = std::env::temp_dir().join(format!("pqca-kv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "stale").unwrap();
        let via_file = kv(addr, "pqc-agility-test", Arc::new(TokenFile::new(&file)));
        assert!(
            via_file
                .store("symmetric_key", "AES-256-CTR", &[2; 32])
                .is_err()
        );
        std::fs::write(&file, format!("{token}\n")).unwrap();
        let r = via_file
            .store("symmetric_key", "AES-256-CTR", &[2; 32])
            .unwrap();
        via_file.destroy(&r).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn unreachable_server_fails_closed_within_the_timeout() {
    let mut server = VaultConfig::new("http://127.0.0.1:9");
    server.allow_plain_http = true;
    server.retries = 1;
    server.timeout = std::time::Duration::from_millis(500);
    let store = VaultKvStore::new(
        &VaultKvConfig::new(server),
        Arc::new(StaticToken::new("t")),
        chain(),
    )
    .unwrap();
    let started = std::time::Instant::now();
    let e = store
        .load("pqc-agility/0190f1a2-0000-7000-8000-000000000001")
        .unwrap_err();
    assert!(
        e.message().contains("unavailable")
            && e.kind() == pqc_agility_core::engine::StoreErrorKind::Unavailable,
        "{e:?}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
