//! Security events and correlation identifiers (Blueprint Section 9.6).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, CryptoError, FieldContext, Reason};
use pqc_agility_core::engine::{BlindIndexMode, Engine, FieldPolicy, SubjectPorts, SystemClock};
use pqc_agility_core::ids::is_canonical_uuid;
use pqc_agility_core::logging::{JsonLinesSink, MemorySink, Outcome};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ALICE: &str = "0190f1a2-8a00-7b11-9c22-00000000a11c";
const SECRET: &[u8] = b"alice@example.com";

fn setup() -> (Arc<MemoryStore>, Arc<ProviderChain>) {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    store
        .provision(
            &chain,
            &Binding {
                org_id: Some(ORG.into()),
                key_label: "pii".into(),
                key_version: 1,
            },
            &KeySetSpec {
                cipher: "AES-256-CTR".into(),
                kem: None,
                ds_algorithm: "HMAC-SHA512".into(),
                blind_index: Some("HMAC-SHA512".into()),
                subject_kek: true,
            },
        )
        .unwrap();
    for (column, subject) in [("email", false), ("dob", true)] {
        store.put_policy(
            "crm",
            "customers",
            column,
            FieldPolicy {
                key_label: "pii".into(),
                data_subject_scope: subject,
                blind_index: BlindIndexMode::Standalone,
                normalization_rule: Some("nfc_trim_lower".into()),
                compound_columns: Vec::new(),
                active: true,
            },
        );
    }
    (store, chain)
}

fn engine(store: &Arc<MemoryStore>, chain: &Arc<ProviderChain>) -> Engine {
    Engine::new(
        "crm",
        chain.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        Arc::new(SystemClock),
        300,
    )
    .with_data_subjects(SubjectPorts {
        keys: store.clone(),
        wrapper: Arc::new(LocalKeyWrapper::new(chain.clone(), store.clone())),
    })
}

fn ctx(column: &str, row: &str) -> FieldContext {
    FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![row.into()],
        row_version: None,
    }
}

#[test]
fn failures_are_recorded_under_the_callers_correlation_id() {
    let (store, chain) = setup();
    let sink = Arc::new(MemorySink::new());
    let e = engine(&store, &chain).with_events(sink.clone());

    // Routine successes record nothing.
    let v = e
        .protect_field(&ctx("email", "1"), SECRET, Some(ORG))
        .unwrap();
    assert_eq!(*e.open_field(&ctx("email", "1"), &v).unwrap(), SECRET);
    assert!(sink.events().is_empty());

    // A value moved to another record: the caller gets the uniform error and an identifier.
    let err: CryptoError = e.open_field(&ctx("email", "2"), &v).unwrap_err();
    assert_eq!(err.to_string(), "CRYPTO_OPERATION_FAILED");
    let id = err.correlation_id().expect("correlation identifier");
    assert!(is_canonical_uuid(&id));
    let events = sink.events();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(
        (
            ev.operation,
            ev.outcome,
            ev.reason,
            ev.correlation_id.as_deref(),
            ev.service.as_str()
        ),
        (
            "open_field",
            Outcome::Failure,
            Some(Reason::MacInvalid),
            Some(id.as_str()),
            "crm"
        )
    );

    // Each failure gets its own identifier.
    let again = e.open_field(&ctx("email", "2"), &v).unwrap_err();
    assert_ne!(again.correlation_id(), Some(id));

    // Changes of protection state are recorded on success.
    e.protect_subject_field(&ctx("dob", "1"), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    e.erase_data_subject(Some(ORG), ALICE).unwrap();
    let last = sink.events().pop().unwrap();
    assert_eq!(
        (last.operation, last.outcome, last.reason),
        ("erase_data_subject", Outcome::Success, None)
    );
}

#[test]
fn json_lines_carry_no_plaintext_or_values() {
    let (store, chain) = setup();
    let sink = Arc::new(JsonLinesSink::new(Vec::<u8>::new()));
    let e = engine(&store, &chain).with_events(sink.clone());
    let v = e
        .protect_field(&ctx("email", "1"), SECRET, Some(ORG))
        .unwrap();
    let mut tampered = v.clone();
    tampered.signature[0] ^= 1;
    let err = e.open_field(&ctx("email", "1"), &tampered).unwrap_err();
    assert!(
        e.protect_field(&ctx("email", "1"), &vec![b'a'; 5 * 1024 * 1024], Some(ORG))
            .is_err()
    );
    drop(e);
    let text = String::from_utf8(Arc::into_inner(sink).unwrap().into_inner()).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["reason"], "mac_invalid");
    assert_eq!(lines[0]["correlation_id"], err.correlation_id().unwrap());
    assert_eq!(lines[1]["reason"], "invalid_input");
    for forbidden in [
        "alice",
        "customers",
        "email",
        &hex::encode(&v.signature),
        &hex::encode(&v.stored_ciphertext),
    ] {
        assert!(!text.contains(forbidden), "{forbidden} in {text}");
    }
}
