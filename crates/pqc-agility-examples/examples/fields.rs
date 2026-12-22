//! Protect, search, and open a field: a customer's email address in PostgreSQL.
//!
//! Setup, done once by the provisioning service: a policy profile for the tenant, a key version,
//! and a field policy. Then the application protects the email before it writes the row, finds
//! the row by email through the blind index, and opens the value it reads back.
//!
//! Everything starts from one configuration file (`config/development.json`). Each part reads
//! its database connection from the environment under its own prefix, so each connects as its
//! own database user with only the rights it needs: `PQCA_POL` (policy administration),
//! `PQCA_PROV` (provisioning), and `PQCA_DB` (the application).
//!
//! Run: `crates/pqc-agility-examples/run.sh fields` (see the README).

use std::error::Error;

use pqc_agility::{
    ActorContext, AssignmentSubject, Binding, Engine, FieldContext, FieldPolicySpec, FromConfig,
    KeyVersionRequest, Provisioning, StoredValue,
};
use pqc_agility_store_postgres::PgConfig;
use uuid::Uuid;

const TABLE: &str = "customers_example";

fn main() -> Result<(), Box<dyn Error>> {
    let config = std::fs::read_to_string(config_file())?;
    let org = Uuid::now_v7().to_string(); // the tenant
    let actor = ActorContext {
        actor_id: Uuid::now_v7().to_string(), // who makes the change, for the audit log
        request_ref: Some("CHG-1001".into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Setup (once): policy, key version, field policy

    // The policy administrator assigns a policy profile to the tenant.
    let admin = Provisioning::from_config(&with_database(&config, "PQCA_POL")?)?;
    admin.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor,
    )?;

    // The provisioning service creates the keys and says how the column is protected.
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV")?)?;
    let binding = provisioning.add_key_version(
        &KeyVersionRequest {
            org_id: Some(org.clone()),
            key_label: "customer-pii".into(),
            encryption_algorithm: "AES-256-CTR".into(),
            kem_algorithm: None,
            ds_algorithm: "HMAC-SHA512".into(),
            blind_index_algorithm: Some("HMAC-SHA512".into()),
            subject_kek: false,
        },
        &actor,
    )?;
    println!(
        "key version {} of {}",
        binding.key_version, binding.key_label
    );
    provisioning.upsert_field_policy(
        &FieldPolicySpec {
            service_name: "customer-service".into(),
            table_name: TABLE.into(),
            column_name: "email".into(),
            classification: "sensitive_searchable".into(),
            key_label: "customer-pii".into(),
            data_subject_scope: false,
            blind_index_mode: "standalone".into(),
            // Search ignores case and surrounding spaces.
            normalization_rule: Some("nfc_trim_lower".into()),
            compound_columns: vec![],
            active: true,
        },
        &actor,
    )?;

    // ---- The application: protect, write, search, read, open

    let engine = Engine::from_config(&config)?;

    // Protect the email before writing the row.
    let customer = Uuid::now_v7().to_string();
    let email = FieldContext {
        table: TABLE.into(),
        column: "email".into(),
        record_pk: vec![customer.clone()],
        row_version: None,
    };
    let protected = engine.protect_field(&email, b"alice@example.com", Some(&org))?;
    let stored = engine.to_stored(&protected)?; // text for the columns

    // The application writes the row with its own connection; here, a pool with the same
    // settings as the engine's.
    let pool = PgConfig::from_env("PQCA_DB")?.pool()?;
    let mut conn = pool.get()?;
    conn.client()?.execute(
        "INSERT INTO app_service_example.customers_example (customer_id, org_id, display_name, \
         email, email_ds, email_bi, key_label, key_version, created_datetime, \
         created_datetime_epoch) VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, \
         now(), 0)",
        &[
            &customer,
            &org,
            &"Alice",
            &stored.ciphertext,
            &stored.signature,
            &stored.blind_index,
            &stored.binding.key_label,
            &i64::from(stored.binding.key_version),
        ],
    )?;

    // Find the row by email: one blind index per usable key version.
    let search =
        engine.blind_index_query_values(TABLE, "email", " Alice@Example.com", Some(&org))?;
    let row = conn.client()?.query_one(
        "SELECT customer_id::text, email, email_ds, email_bi, key_label, key_version \
         FROM app_service_example.customers_example \
         WHERE org_id = $1::text::uuid AND email_bi = ANY($2)",
        &[&org, &search],
    )?;
    let found: String = row.get(0);
    println!("found customer {found} by email");

    // Open the value read back: the signature is checked before decryption.
    let value = StoredValue {
        binding: Binding {
            org_id: Some(org.clone()),
            key_label: row.get(4),
            key_version: u32::try_from(row.get::<_, i64>(5))?,
        },
        ciphertext: row.get(1),
        signature: row.get(2),
        blind_index: row.get(3),
        row_version: None,
    };
    let context = FieldContext {
        record_pk: vec![found],
        ..email
    };
    let plaintext = engine.open_field(&context, &engine.from_stored(&value)?)?;
    println!("email: {}", String::from_utf8_lossy(&plaintext));

    // A value moved to another row does not open: the row's key is part of what is signed.
    let other = FieldContext {
        record_pk: vec![Uuid::now_v7().to_string()],
        ..context
    };
    match engine.open_field(&other, &engine.from_stored(&value)?) {
        Err(e) => println!("moved to another row: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a moved value opened".into()),
    }
    Ok(())
}

/// The configuration file: `PQCA_CONFIG`, or the development example next to this file.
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
