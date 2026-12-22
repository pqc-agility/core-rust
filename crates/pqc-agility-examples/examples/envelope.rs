//! The public-key envelope: a customer's date of birth protected for a reader.
//!
//! Each value gets its own data key by X25519MLKEM768 key encapsulation (a post-quantum hybrid),
//! is encrypted with AES-256-CTR, and is signed with ML-DSA-65. Protecting needs only the
//! public key and the signing key; opening needs the private key.
//!
//! So a writer, such as an ingestion service, can be refused the private key by the secrets store
//! (a Vault, OpenBao, or AWS access policy on its path) and still protect values. If the writer is
//! broken into, the stored values cannot be read with what it holds. The development secrets
//! store used here is one table, so this example runs writer and reader as one service.
//!
//! The key encapsulation and the signature are independent choices: `ds_algorithm` may be
//! `HMAC-SHA512` instead (Blueprint Section 9.2).
//!
//! Run: `crates/pqc-agility-examples/run.sh envelope` (see the README).

use std::error::Error;

use pqc_agility::{
    ActorContext, AssignmentSubject, Engine, FieldContext, FieldPolicySpec, FromConfig,
    KeyVersionRequest, Provisioning,
};
use uuid::Uuid;

fn main() -> Result<(), Box<dyn Error>> {
    let config = std::fs::read_to_string(config_file())?;
    let org = Uuid::now_v7().to_string();
    let actor = ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some("CHG-1002".into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Setup (once)
    Provisioning::from_config(&with_database(&config, "PQCA_POL")?)?.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor,
    )?;
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV")?)?;
    provisioning.add_key_version(
        &KeyVersionRequest {
            org_id: Some(org.clone()),
            key_label: "customer-intake".into(),
            encryption_algorithm: "AES-256-CTR".into(),
            // The public-key envelope: a key pair instead of a shared encryption key.
            kem_algorithm: Some("X25519MLKEM768".into()),
            ds_algorithm: "ML-DSA-65".into(),
            blind_index_algorithm: None,
            subject_kek: false,
        },
        &actor,
    )?;
    provisioning.upsert_field_policy(
        &FieldPolicySpec {
            service_name: "customer-service".into(),
            table_name: "customers_example".into(),
            column_name: "date_of_birth".into(),
            classification: "sensitive".into(),
            key_label: "customer-intake".into(),
            data_subject_scope: false,
            blind_index_mode: "none".into(),
            normalization_rule: None,
            compound_columns: vec![],
            active: true,
        },
        &actor,
    )?;

    // ---- Protect (what the writer does) and open (what the reader does)
    let engine = Engine::from_config(&config)?;
    let field = FieldContext {
        table: "customers_example".into(),
        column: "date_of_birth".into(),
        record_pk: vec![Uuid::now_v7().to_string()],
        row_version: None,
    };
    let protected = engine.protect_field(&field, b"1990-04-17", Some(&org))?;
    let stored = engine.to_stored(&protected)?;
    // The stored value carries its key encapsulation (1,120 bytes for X25519MLKEM768) and the
    // ML-DSA-65 signature (3,309 bytes), encoded as text.
    println!(
        "stored: value {} characters, signature {} characters",
        stored.ciphertext.len(),
        stored.signature.len()
    );
    let opened = engine.open_field(&field, &engine.from_stored(&stored)?)?;
    println!("date of birth: {}", String::from_utf8_lossy(&opened));

    // Every value has its own data key: the same date protected twice looks different.
    let again = engine.to_stored(&engine.protect_field(&field, b"1990-04-17", Some(&org))?)?;
    println!(
        "same date, different stored value: {}",
        again.ciphertext != stored.ciphertext
    );
    Ok(())
}

/// The configuration file: `PQCA_CONFIG`, or the development example in this crate.
fn config_file() -> String {
    std::env::var("PQCA_CONFIG").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/config/development.json").to_owned()
    })
}

/// The same configuration, connecting under another environment prefix (another database user).
/// In a deployment, the provisioning service has its own configuration file.
fn with_database(config: &str, prefix: &str) -> Result<String, Box<dyn Error>> {
    let mut c: serde_json::Value = serde_json::from_str(config)?;
    c["database"]["env_prefix"] = prefix.into();
    Ok(c.to_string())
}
