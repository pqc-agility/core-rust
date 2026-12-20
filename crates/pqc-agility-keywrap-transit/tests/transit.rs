//! Integration tests against live Transit servers (OpenBao and HashiCorp Vault dev servers).
//!
//! Set `PQCA_TEST_TRANSIT_ADDRS` (comma-separated `http://host:port`) and
//! `PQCA_TEST_TRANSIT_TOKEN` (a root token of those disposable servers). Without them the tests
//! are skipped. CI starts both servers (see `.github/workflows/ci.yml`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus, Reason};
use pqc_agility_core::engine::{
    BlindIndexMode, Clock, Engine, FieldPolicy, KeyMetadataRepository, SubjectPorts,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::subject::{DataSubjectKeyRepository, ErasureOutcome, KekBinding, KeyWrapper};
use pqc_agility_keywrap_transit::{
    ALGORITHM, StaticToken, TransitConfig, TransitError, TransitKeyWrapper,
};
use pqc_agility_provider_aws_lc::AwsLcProvider;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ALICE: &str = "0190f1a2-8a00-7b11-9c22-00000000a11c";
const LABEL: &str = "patient-pii";

struct ManualClock(AtomicU64);
impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn servers() -> Option<(Vec<String>, String)> {
    let addrs = std::env::var("PQCA_TEST_TRANSIT_ADDRS").ok()?;
    let token = std::env::var("PQCA_TEST_TRANSIT_TOKEN").ok()?;
    Some((
        addrs.split(',').map(|s| s.trim().to_owned()).collect(),
        token,
    ))
}

/// Administrative calls with the root token (test setup only).
fn admin(addr: &str, token: &str, method: &str, path: &str, body: &str) -> String {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("{addr}/v1/{path}");
    let mut resp = match method {
        "POST" => agent
            .post(&url)
            .header("X-Vault-Token", token)
            .send(body)
            .unwrap(),
        _ => agent
            .put(&url)
            .header("X-Vault-Token", token)
            .send(body)
            .unwrap(),
    };
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    assert!(
        status < 300 || text.contains("path is already in use"),
        "{path}: {status} {text}"
    );
    text
}

fn setup_server(addr: &str, token: &str, keys: &[&str]) {
    admin(
        addr,
        token,
        "POST",
        "sys/mounts/pqca-transit",
        r#"{"type":"transit"}"#,
    );
    for k in keys {
        admin(
            addr,
            token,
            "POST",
            &format!("pqca-transit/keys/{k}"),
            r#"{"type":"aes256-gcm96"}"#,
        );
    }
}

fn chain() -> Arc<ProviderChain> {
    Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ))
}

fn config(addr: &str) -> TransitConfig {
    let mut c = TransitConfig::new(addr);
    c.allow_plain_http = true;
    c
}

fn b(version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: LABEL.into(),
        key_version: version,
    }
}

/// Provisions a lock-step key set and points its KEK at a Transit key.
fn provision(store: &MemoryStore, chain: &ProviderChain, version: u32, transit_key: &str) {
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: false,
    };
    store.provision(chain, &b(version), &spec).unwrap();
    let mut enc = store.encryption_key(&b(version)).unwrap().unwrap();
    enc.subject_kek_ref = Some(format!("pqca-transit/{transit_key}"));
    let sig = store.signature_key(&b(version)).unwrap().unwrap();
    store.put_records(enc, sig, None);
}

fn ctx() -> FieldContext {
    FieldContext {
        table: "patients".into(),
        column: "date_of_birth".into(),
        record_pk: vec!["0190f1a2-7c00-7a11-9b22-00000000000a".into()],
        row_version: None,
    }
}

#[test]
fn mode_c_with_transit() {
    let Some((addrs, token)) = servers() else {
        eprintln!("skipped: PQCA_TEST_TRANSIT_ADDRS / PQCA_TEST_TRANSIT_TOKEN not set");
        return;
    };
    for addr in &addrs {
        let run = format!("{}", std::process::id());
        let (k1, k2) = (format!("pii-v1-{run}"), format!("pii-v2-{run}"));
        setup_server(addr, &token, &[&k1, &k2]);
        let chain = chain();
        let store = Arc::new(MemoryStore::new());
        let clock = Arc::new(ManualClock(AtomicU64::new(1_000_000)));
        store.put_policy(
            "clinic",
            "patients",
            "date_of_birth",
            FieldPolicy {
                key_label: LABEL.into(),
                data_subject_scope: true,
                blind_index: BlindIndexMode::None,
                normalization_rule: None,
                compound_columns: Vec::new(),
                active: true,
            },
        );
        provision(&store, &chain, 1, &k1);
        let wrapper = Arc::new(
            TransitKeyWrapper::new(
                &config(addr),
                Arc::new(StaticToken::new(token.clone())),
                chain.clone(),
            )
            .unwrap(),
        );
        let engine = |w: Arc<TransitKeyWrapper>| {
            Engine::new(
                "clinic",
                chain.clone(),
                store.clone(),
                store.clone(),
                store.clone(),
                clock.clone(),
                300,
            )
            .with_data_subjects(SubjectPorts {
                keys: store.clone(),
                wrapper: w,
            })
        };
        let e = engine(wrapper.clone());

        // Protect and open; the wrapped key is a Transit ciphertext.
        let v = e
            .protect_subject_field(&ctx(), b"1990-04-01", ALICE, Some(ORG))
            .unwrap();
        let rec = store.find(Some(ORG), ALICE, LABEL).unwrap().unwrap();
        assert_eq!(rec.wrap_algorithm, ALGORITHM);
        assert!(rec.wrapped_key.starts_with(b"vault:v1:"), "{addr}");
        assert_eq!(
            *engine(wrapper.clone())
                .open_subject_field(&ctx(), &v, ALICE)
                .unwrap(),
            b"1990-04-01"
        );

        // The wrapped key is bound to its purpose key version (associated data) and authenticated.
        let kek1 = KekBinding {
            binding: &b(1),
            kek_ref: &format!("pqca-transit/{k1}"),
        };
        let as_v2 = KekBinding {
            binding: &b(2),
            kek_ref: kek1.kek_ref,
        };
        assert!(
            wrapper
                .unwrap(&kek1, &rec.wrapped_key, "AES-256-CTR")
                .is_ok()
        );
        assert_eq!(
            wrapper
                .unwrap(&as_v2, &rec.wrapped_key, "AES-256-CTR")
                .unwrap_err()
                .reason(),
            Reason::DecryptionFailed
        );
        let mut tampered = rec.wrapped_key.clone();
        let last = tampered.len() - 3;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            wrapper
                .unwrap(&kek1, &tampered, "AES-256-CTR")
                .unwrap_err()
                .reason(),
            Reason::DecryptionFailed
        );

        // Rotation: version 2 uses another Transit key; re-wrap moves every subject key to it.
        provision(&store, &chain, 2, &k2);
        store.set_status(&b(1), KeyStatus::VerifyDecryptOnly);
        e.resolver().invalidate(&b(1));
        assert_eq!(e.rewrap_subject_keys(Some(ORG), LABEL, 10).unwrap(), 1);
        assert_eq!(
            store
                .find(Some(ORG), ALICE, LABEL)
                .unwrap()
                .unwrap()
                .wrapping_key_version,
            2
        );
        assert_eq!(
            *engine(wrapper.clone())
                .open_subject_field(&ctx(), &v, ALICE)
                .unwrap(),
            b"1990-04-01"
        );

        // Erasure.
        assert_eq!(
            e.erase_data_subject(Some(ORG), ALICE).unwrap(),
            ErasureOutcome::Executed { deleted: 1 }
        );
        assert_eq!(
            engine(wrapper.clone())
                .open_subject_field(&ctx(), &v, ALICE)
                .unwrap_err()
                .reason(),
            Reason::KeyNotFound
        );

        // Least privilege: a token allowed to use only k2 is refused for k1.
        let policy = format!(
            r#"{{"policy":"path \"pqca-transit/encrypt/{k2}\" {{ capabilities = [\"update\"] }}\npath \"pqca-transit/decrypt/{k2}\" {{ capabilities = [\"update\"] }}"}}"#
        );
        admin(
            addr,
            &token,
            "PUT",
            &format!("sys/policies/acl/pqca-{run}"),
            &policy,
        );
        let created = admin(
            addr,
            &token,
            "POST",
            "auth/token/create",
            &format!(r#"{{"policies":["pqca-{run}"],"ttl":"10m"}}"#),
        );
        let limited: serde_json::Value = serde_json::from_str(&created).unwrap();
        let limited = limited["auth"]["client_token"].as_str().unwrap().to_owned();
        let lw = TransitKeyWrapper::new(
            &config(addr),
            Arc::new(StaticToken::new(limited)),
            chain.clone(),
        )
        .unwrap();
        let key = AwsLcProvider::new()
            .unwrap()
            .generate_key("AES-256-CTR")
            .unwrap()
            .handle;
        let kek2 = KekBinding {
            binding: &b(2),
            kek_ref: &format!("pqca-transit/{k2}"),
        };
        let wrapped = lw.wrap(&kek2, &key).unwrap();
        assert!(lw.unwrap(&kek2, &wrapped, "AES-256-CTR").is_ok());
        assert_eq!(
            lw.wrap(&kek1, &key).unwrap_err().reason(),
            Reason::StoreUnavailable
        );
        eprintln!("{addr}: passed");
    }
}

#[test]
fn unreachable_server_fails_closed_and_fast() {
    let mut c = config("http://127.0.0.1:9");
    c.timeout = Duration::from_millis(500);
    c.retries = 1;
    let w = TransitKeyWrapper::new(&c, Arc::new(StaticToken::new("t")), chain()).unwrap();
    let key = AwsLcProvider::new()
        .unwrap()
        .generate_key("AES-256-CTR")
        .unwrap()
        .handle;
    let started = std::time::Instant::now();
    let err = w
        .wrap(
            &KekBinding {
                binding: &b(1),
                kek_ref: "transit/k",
            },
            &key,
        )
        .unwrap_err();
    assert_eq!(err.reason(), Reason::StoreUnavailable);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(
        TransitError::from(TransitConfig::from_env("PQCA_UNSET_PREFIX").unwrap_err()),
        TransitError::Config("ADDR is required")
    );
}
