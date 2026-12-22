//! Key rotation: move a column's values from key version 1 to version 2, with a second person's
//! approval, checks before cutover, and version 1 disabled at the end.
//!
//! 1. The provisioning service adds version 2. New values are protected under it at once;
//!    version 1 moves to verify-and-decrypt only, so existing values still open.
//! 2. A rotation job is planned, approved by a second person (nobody approves their own job),
//!    and started.
//! 3. A worker re-protects the existing values under version 2, in batches. Here the rows are
//!    rotated in place, in the application table; the blueprint's main workflow (Section 11)
//!    reads from a replica and writes to a new database, and the same calls take a source and a
//!    target.
//! 4. Validation reads every value back, checks it is under version 2, verifies and opens it,
//!    compares it with the source, and checks that its blind index still finds the row. Rotated
//!    in place, source and target are the same table, so the comparison is with itself; from a
//!    replica to a new database it compares the two copies.
//! 5. The checks are recorded, validation is completed, and the job cuts over: version 1 becomes
//!    disabled, and a value still under it no longer opens.
//!
//! Running services hold resolved keys for `cache.key_ttl_seconds` (default 300), so a new
//! version or a cutover takes effect in them within that time; this example sets 0 so each step
//! shows at once.
//!
//! Run: `crates/pqc-agility-examples/run.sh rotation` (see the README).

use std::error::Error;
use std::sync::Arc;

use pqc_agility::pqc_agility_core::provisioning::ProvisioningError;
use pqc_agility::pqc_agility_core::storage::{InlineField, InlineTable, StorageBinding};
use pqc_agility::{
    ActorContext, AssignmentSubject, Engine, FieldContext, FieldPolicySpec, FromConfig,
    KeyVersionRequest, Provisioning, RotationBatch, ValidationReport,
};
use pqc_agility_store_postgres::PgConfig;
use pqc_agility_store_postgres::binding::PgInlineBinding;
use uuid::Uuid;

const TABLE: &str = "customers_example";
const EMAILS: [&str; 5] = [
    "alice@example.com",
    "bob@example.com",
    "carol@example.com",
    "dave@example.com",
    "erin@example.com",
];

fn main() -> Result<(), Box<dyn Error>> {
    let mut config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(config_file())?)?;
    config["cache"] = serde_json::json!({ "key_ttl_seconds": 0 });
    let org = Uuid::now_v7().to_string();
    let person = |reference: &str| ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some(reference.into()),
        correlation_id: Uuid::now_v7().to_string(),
    };
    let (planner, approver) = (person("CHG-2001"), person("CHG-2001"));

    // ---- Setup: version 1 of the key, the field policy, and five customers under version 1
    Provisioning::from_config(&with_database(&config, "PQCA_POL"))?.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &planner,
    )?;
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV"))?;
    let key = KeyVersionRequest {
        org_id: Some(org.clone()),
        key_label: "contact-pii".into(),
        encryption_algorithm: "AES-256-CTR".into(),
        kem_algorithm: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index_algorithm: Some("HMAC-SHA512".into()),
        subject_kek: false,
    };
    let v1 = provisioning.add_key_version(&key, &planner)?;
    provisioning.upsert_field_policy(
        &FieldPolicySpec {
            service_name: "customer-service".into(),
            table_name: TABLE.into(),
            column_name: "email".into(),
            classification: "sensitive_searchable".into(),
            key_label: "contact-pii".into(),
            data_subject_scope: false,
            blind_index_mode: "standalone".into(),
            normalization_rule: Some("nfc_trim_lower".into()),
            compound_columns: vec![],
            active: true,
        },
        &planner,
    )?;

    let engine = Engine::from_config(&config.to_string())?;
    let pool = PgConfig::from_env("PQCA_DB")?.pool()?;
    let mut conn = pool.get()?;
    let mut customers = Vec::new();
    for (i, email) in EMAILS.iter().enumerate() {
        let customer = Uuid::now_v7().to_string();
        let protected = engine.protect_field(&context(&customer), email.as_bytes(), Some(&org))?;
        let stored = engine.to_stored(&protected)?;
        conn.client()?.execute(
            "INSERT INTO app_service_example.customers_example (customer_id, org_id, \
             display_name, email, email_ds, email_bi, key_label, key_version, created_datetime, \
             created_datetime_epoch) VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, \
             $8, now(), 0)",
            &[
                &customer,
                &org,
                &format!("Customer {i}"),
                &stored.ciphertext,
                &stored.signature,
                &stored.blind_index,
                &stored.binding.key_label,
                &i64::from(stored.binding.key_version),
            ],
        )?;
        customers.push(customer);
    }
    println!(
        "{} customers under version {} of {}",
        customers.len(),
        v1.key_version,
        v1.key_label
    );

    // The application table as the library sees it: the email column and its key columns.
    let table: Arc<PgInlineBinding> = Arc::new(PgInlineBinding::new(
        pool.clone(),
        "app_service_example",
        vec![
            InlineTable::new(TABLE, &["customer_id"]).field(InlineField::new("email").searchable()),
        ],
    )?);
    // Kept to show at the end that a value still under version 1 no longer opens.
    let first = context(&customers[0]);
    let before = table.read(&first)?.ok_or("row not found")?;

    // ---- 1. Version 2
    let v2 = provisioning.add_key_version(&key, &planner)?;
    println!(
        "version {} added; version 1 is verify-and-decrypt only",
        v2.key_version
    );

    // ---- 2. The rotation job, approved by a second person
    let job = provisioning.plan_rotation(
        Some(&org),
        "contact-pii",
        v1.key_version,
        v2.key_version,
        "postgresql://customer-service",
        "postgresql://customer-service",
        &planner,
    )?;
    match provisioning.approve_rotation(&job, &planner) {
        Err(ProvisioningError::SameActor) => println!("approval by the planner: refused"),
        other => return Err(format!("self-approval was not refused: {other:?}").into()),
    }
    provisioning.approve_rotation(&job, &approver)?;
    provisioning.start_rotation(&job, &planner)?;
    println!("rotation job {job} approved and started");

    // ---- 3. Re-protect the values under version 2, two per batch
    let batch = |after| RotationBatch {
        table: TABLE.into(),
        column: "email".into(),
        org_id: Some(org.clone()),
        target_version: v2.key_version,
        after,
        limit: 2,
    };
    let (mut after, mut rotated) = (None, 0);
    loop {
        let progress = engine.rotate_batch(table.clone(), table.clone(), &batch(after))?;
        if !progress.failed.is_empty() {
            return Err(format!("not rotated: {:?}", progress.failed).into());
        }
        rotated += progress.rotated;
        if progress.done {
            break;
        }
        after = progress.next_after;
    }
    println!("{rotated} values rotated to version {}", v2.key_version);

    // ---- 4. Validate before cutover
    let (mut report, mut after) = (ValidationReport::default(), None);
    loop {
        let part = engine.validate_batch(table.clone(), table.clone(), &batch(after))?;
        let done = part.done;
        after = part.next_after.clone();
        report.merge(part);
        if done {
            break;
        }
    }
    let count = engine.count_values(table.clone(), TABLE, "email", Some(&org))?;
    let checks = report.checks(count, count);
    for check in &checks {
        println!(
            "check {}: expected {}, actual {}, {}",
            check.check_type,
            check.expected,
            check.actual,
            if check.passed { "passed" } else { "FAILED" }
        );
    }

    // ---- 5. Record the checks, complete validation, cut over
    provisioning.record_checks(&job, TABLE, &checks, &planner)?;
    if !provisioning.complete_validation(&job, &planner)? {
        return Err("validation failed; the job does not cut over".into());
    }
    provisioning.cut_over(&job, "validated rotation", &planner)?;
    println!("cut over: version 1 is disabled");

    // A rotated value opens under version 2, and is still found by its email.
    let now = table.read(&first)?.ok_or("row not found")?;
    let plaintext = engine.open_field(&first, &engine.from_stored(&now)?)?;
    let search =
        engine.blind_index_query_values(TABLE, "email", "Alice@Example.com", Some(&org))?;
    let found = table.find_by_blind_index(TABLE, "email", &search)?;
    println!(
        "version {}: {} (found by email: {})",
        now.binding.key_version,
        String::from_utf8_lossy(&plaintext),
        found == vec![vec![customers[0].clone()]]
    );
    // The copy taken under version 1 no longer opens.
    match engine.open_field(&first, &engine.from_stored(&before)?) {
        Err(e) => println!("version 1 value: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a value under the disabled version opened".into()),
    }
    Ok(())
}

/// The email field of one customer's row.
fn context(customer: &str) -> FieldContext {
    FieldContext {
        table: TABLE.into(),
        column: "email".into(),
        record_pk: vec![customer.to_owned()],
        row_version: None,
    }
}

/// The configuration file: `PQCA_CONFIG`, or the development example next to this file.
fn config_file() -> String {
    std::env::var("PQCA_CONFIG").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/config/development.json").to_owned()
    })
}

/// The same configuration, connecting under another environment prefix (another database user).
fn with_database(config: &serde_json::Value, prefix: &str) -> String {
    let mut c = config.clone();
    c["database"]["env_prefix"] = prefix.into();
    c.to_string()
}
