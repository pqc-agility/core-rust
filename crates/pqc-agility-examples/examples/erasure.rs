//! Erasure with per-data-subject keys (Mode C): a customer asks to be forgotten.
//!
//! Each customer's values are protected under their own key, wrapped by a key-encryption key.
//! Destroying the customer's key makes every copy of those values unreadable, including copies in
//! backups and replicas, without finding and deleting each one.
//!
//! Retention rules come first: here the marketing email can be erased at once, while the tax ID
//! must be kept for anti-money-laundering record keeping until 2031. The erasure request erases
//! what it can now and defers the rest; a scheduled job (`process_due`) completes it later.
//!
//! The erasure service runs under its own database user (`PQCA_ERASE`). Running services hold
//! resolved keys for `cache.key_ttl_seconds` (default 300), so an erasure takes effect in them
//! within that time; this example sets 0 so the effect shows at once.
//!
//! Run: `crates/pqc-agility-examples/run.sh erasure` (see the README).

use std::error::Error;

use pqc_agility::pqc_agility_core::retention::RetentionRule;
use pqc_agility::{
    ActorContext, AssignmentSubject, CryptoSettings, Engine, FieldContext, FieldPolicySpec,
    FromConfig, KeyVersionRequest, Provisioning,
};
use pqc_agility_store_postgres::PgConfig;
use pqc_agility_store_postgres::erasure::PgErasureService;
use uuid::Uuid;

fn main() -> Result<(), Box<dyn Error>> {
    let mut config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(config_file())?)?;
    config["cache"] = serde_json::json!({ "key_ttl_seconds": 0 });
    let org = Uuid::now_v7().to_string();
    let actor = |reference: &str| ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some(reference.into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Setup (once): one label per category of personal data, each with a key-encryption key
    Provisioning::from_config(&with_database(&config, "PQCA_POL"))?.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor("CHG-1003"),
    )?;
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV"))?;
    for (label, column) in [("marketing-pii", "newsletter_email"), ("kyc-pii", "tax_id")] {
        provisioning.add_key_version(
            &KeyVersionRequest {
                org_id: Some(org.clone()),
                key_label: label.into(),
                encryption_algorithm: "AES-256-CTR".into(),
                kem_algorithm: None,
                ds_algorithm: "HMAC-SHA512".into(),
                blind_index_algorithm: None,
                subject_kek: true, // wraps each customer's own key
            },
            &actor("CHG-1003"),
        )?;
        provisioning.upsert_field_policy(
            &FieldPolicySpec {
                service_name: "customer-service".into(),
                table_name: "customers".into(),
                column_name: column.into(),
                classification: "sensitive".into(),
                key_label: label.into(),
                data_subject_scope: true, // one key per customer
                blind_index_mode: "none".into(),
                normalization_rule: None,
                compound_columns: vec![],
                active: true,
            },
            &actor("CHG-1003"),
        )?;
    }

    // ---- The application protects the customer's values under the customer's own keys
    let engine = Engine::from_config(&config.to_string())?;
    let customer = Uuid::now_v7().to_string(); // the data subject
    let field = |column: &str| FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![customer.clone()],
        row_version: None,
    };
    let email = engine.protect_subject_field(
        &field("newsletter_email"),
        b"alice@example.com",
        &customer,
        Some(&org),
    )?;
    let tax_id =
        engine.protect_subject_field(&field("tax_id"), b"ABCDE1234F", &customer, Some(&org))?;

    // ---- The erasure service: retention first, then the customer's request
    let erasure = PgErasureService::new(
        PgConfig::from_env("PQCA_ERASE")?.pool()?,
        "security_keys",
        "security_subject_keys",
        CryptoSettings::parse(&config)?.chain()?,
    )?;
    erasure.set_retention(
        Some(&org),
        &customer,
        Some("kyc-pii"),
        "AML record keeping",
        &RetentionRule::Until("2031-12-31".into()),
        &actor("RET-1"),
    )?;
    let decision = erasure.request_erasure(
        Some(&org),
        &customer,
        None, // every label
        "DSR-2026-001",
        "2026-12-22",
        &actor("DSR-2026-001"),
    )?;
    println!("erased now: {:?}", decision.erased);
    for d in &decision.deferred {
        println!(
            "kept: {} until {}",
            d.key_label,
            d.until.as_deref().unwrap_or("its retention ends")
        );
    }

    // The marketing email no longer opens; the tax ID still does.
    match engine.open_subject_field(&field("newsletter_email"), &email, &customer) {
        Err(e) => println!("newsletter email: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("an erased value opened".into()),
    }
    let kept = engine.open_subject_field(&field("tax_id"), &tax_id, &customer)?;
    println!("tax ID: {}", String::from_utf8_lossy(&kept));

    // The scheduled job, run on the first day after the retention ends, erases the rest and
    // reports the labels, so the application can clear their blind indexes.
    let done = erasure.process_due("2032-01-01", 100, &actor("JOB"))?;
    let labels: Vec<&str> = done
        .iter()
        .filter(|e| e.data_subject_id == customer)
        .map(|e| e.key_label.as_str())
        .collect();
    println!("erased on 2032-01-01: {labels:?}");
    match engine.open_subject_field(&field("tax_id"), &tax_id, &customer) {
        Err(e) => println!("tax ID: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("an erased value opened".into()),
    }
    Ok(())
}

/// The configuration file: `PQCA_CONFIG`, or the development example in this crate.
fn config_file() -> String {
    std::env::var("PQCA_CONFIG").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/config/development.json").to_owned()
    })
}

/// The same configuration, connecting under another environment prefix (another database user).
/// In a deployment, each service has its own configuration file.
fn with_database(config: &serde_json::Value, prefix: &str) -> String {
    let mut c = config.clone();
    c["database"]["env_prefix"] = prefix.into();
    c.to_string()
}
