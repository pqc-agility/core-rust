//! Size limits (Blueprint Section 9.9) through the public API.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::{BlindIndexMode, Engine, FieldPolicy, SystemClock};
use pqc_agility_core::ids::validate_key_label;
use pqc_agility_core::limits::{
    MAX_FIELD_PLAINTEXT, MAX_NAME, MAX_POLICY_PACK, MAX_RECORD_PK_PARTS, MAX_SIGNATURE,
    MAX_WIRE_ENVELOPE,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::policy::PolicySnapshot;
use pqc_agility_core::storage::record_pk_string;
use pqc_agility_core::wire::{EnvelopeError, WireEnvelope};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";

fn engine() -> Engine {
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
                key_label: "notes".into(),
                key_version: 1,
            },
            &KeySetSpec {
                cipher: "AES-256-CTR".into(),
                kem: None,
                ds_algorithm: "HMAC-SHA512".into(),
                blind_index: Some("HMAC-SHA512".into()),
                subject_kek: false,
            },
        )
        .unwrap();
    let policy = FieldPolicy {
        key_label: "notes".into(),
        data_subject_scope: false,
        blind_index: BlindIndexMode::Standalone,
        normalization_rule: Some("exact".into()),
        compound_columns: Vec::new(),
        active: true,
    };
    for column in ["note", &"c".repeat(MAX_NAME + 1)] {
        store.put_policy("svc", "t", column, policy.clone());
    }
    Engine::new(
        "svc",
        chain,
        store.clone(),
        store.clone(),
        store,
        Arc::new(SystemClock),
        300,
    )
}

fn ctx(column: &str, pk: Vec<String>) -> FieldContext {
    FieldContext {
        table: "t".into(),
        column: column.into(),
        record_pk: pk,
        row_version: None,
    }
}

#[test]
fn field_limits() {
    let e = engine();
    let c = ctx("note", vec!["1".into()]);
    // The largest plaintext round-trips; one byte more is refused before encryption.
    let max = vec![b'a'; MAX_FIELD_PLAINTEXT];
    let v = e.protect_field(&c, &max, Some(ORG)).unwrap();
    assert_eq!(*e.open_field(&c, &v).unwrap(), max);
    let over = vec![b'a'; MAX_FIELD_PLAINTEXT + 1];
    assert_eq!(
        e.protect_field(&c, &over, Some(ORG)).unwrap_err().reason(),
        Reason::InvalidInput
    );
    assert_eq!(
        e.blind_index_query_values("t", "note", std::str::from_utf8(&over).unwrap(), Some(ORG))
            .unwrap_err()
            .reason(),
        Reason::InvalidInput
    );

    // Contexts: names and record keys.
    let long_column = "c".repeat(MAX_NAME + 1);
    assert_eq!(
        e.protect_field(&ctx(&long_column, vec!["1".into()]), b"x", Some(ORG))
            .unwrap_err()
            .reason(),
        Reason::InvalidInput
    );
    let many = vec!["1".to_owned(); MAX_RECORD_PK_PARTS + 1];
    assert_eq!(
        e.protect_field(&ctx("note", many.clone()), b"x", Some(ORG))
            .unwrap_err()
            .reason(),
        Reason::InvalidInput
    );
    assert!(record_pk_string(&many).is_none());

    // Stored text is checked before it is decoded.
    let mut stored = e.to_stored(&v).unwrap();
    stored.signature = "A".repeat(2 * MAX_SIGNATURE + 4);
    assert_eq!(
        e.from_stored(&stored).unwrap_err().reason(),
        Reason::ValueMalformed
    );
    // A decoded value that is too large fails as malformed, before verification.
    let mut big = v.clone();
    big.signature = vec![0; MAX_SIGNATURE + 1];
    assert_eq!(
        e.open_field(&c, &big).unwrap_err().reason(),
        Reason::ValueMalformed
    );
}

#[test]
fn input_document_limits() {
    let huge = " ".repeat(MAX_WIRE_ENVELOPE + 1);
    assert_eq!(
        WireEnvelope::parse(&huge).unwrap_err(),
        EnvelopeError::Invalid("envelope size")
    );
    assert!(PolicySnapshot::from_pack_json(&" ".repeat(MAX_POLICY_PACK + 1)).is_err());
    assert!(validate_key_label(&"a".repeat(200)).is_ok());
    assert!(validate_key_label(&"a".repeat(201)).is_err());
}
