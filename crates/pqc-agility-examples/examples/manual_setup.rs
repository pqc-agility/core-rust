//! The `fields` example without a configuration file: the provider chain, connection pools,
//! secrets store, and engine assembled by hand, for applications that need to choose each part.
//! Most applications start from a configuration file instead (`fields`).
//!
//! Run: `cargo run -p pqc-agility-examples --example manual_setup`, with `PQCA_PG_HOST`,
//! `PQCA_PG_PORT`, and `PQCA_PG_CA_FILE` set (see the README).

use std::error::Error;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::FieldContext;
use pqc_agility_core::engine::{Engine, SystemClock};
use pqc_agility_core::provisioning::{
    ActorContext, AssignmentSubject, FieldPolicySpec, KeyVersionRequest, ProvisioningConfig,
};
use pqc_agility_core::storage::StoredValue;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_postgres::dev::{DevSecretStore, DevSecretWriter};
use pqc_agility_store_postgres::provisioning::PgProvisioning;
use pqc_agility_store_postgres::{PgConfig, PgStore};

const SERVICE: &str = "customer-service";
const TABLE: &str = "customers_example";
const KEYS: &str = "security_keys";
// A development secrets store in the database. In production, use Vault, OpenBao, or AWS
// Secrets Manager (`pqc-agility-secrets-vault`, `pqc-agility-secrets-aws`).
const DEV_SECRETS: &str = "security_keys_dev";

fn main() -> Result<(), Box<dyn Error>> {
    // Cryptography: aws-lc-rs.
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new()?)],
        false,
    ));
    let new_id = || chain.new_uuid_v7(now_ms()).ok_or("no identifier");
    let org = new_id()?; // the tenant
    let person = new_id()?; // who makes the changes, for the audit log
    let actor = ActorContext {
        actor_id: person.clone(),
        request_ref: Some("CHG-1001".into()),
        correlation_id: new_id()?,
    };

    // ---- Setup (once): policy, key version, field policy

    // The policy administrator assigns a policy profile to the tenant.
    let admin = PgProvisioning::new(
        db("pqca_pol", "pol-test-only", &person)?.pool()?,
        KEYS,
        chain.clone(),
        dev_writer("pqca_prov", "prov-test-only", &person, &chain)?,
        ProvisioningConfig::default(),
    )?;
    admin.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor,
    )?;

    // The provisioning service creates the keys and says how the column is protected.
    let provisioning = PgProvisioning::new(
        db("pqca_prov", "prov-test-only", &person)?.pool()?,
        KEYS,
        chain.clone(),
        dev_writer("pqca_prov", "prov-test-only", &person, &chain)?,
        // The development secrets store is refused in production.
        ProvisioningConfig {
            production: false,
            ..ProvisioningConfig::default()
        },
    )?;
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
            service_name: SERVICE.into(),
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

    let config = db("pqca_rt", "rt-test-only", &person)?;
    let pool = config.pool()?;
    let secrets = Arc::new(DevSecretStore::new(pool.clone(), DEV_SECRETS)?);
    let store = Arc::new(PgStore::with_pool(pool.clone(), &config, secrets.clone())?);
    let engine = Engine::new(
        SERVICE,
        chain.clone(),
        store.clone(), // key metadata
        secrets,       // key material
        store,         // field policies
        Arc::new(SystemClock),
        300, // seconds a resolved key stays cached
    );

    // Protect the email before writing the row.
    let customer = new_id()?;
    let email = FieldContext {
        table: TABLE.into(),
        column: "email".into(),
        record_pk: vec![customer.clone()],
        row_version: None,
    };
    let protected = engine.protect_field(&email, b"alice@example.com", Some(&org))?;
    let stored = engine.to_stored(&protected)?; // text columns
    let mut conn = pool.get()?;
    conn.client()?.execute(
        "INSERT INTO app_service_example.customers_example (customer_id, org_id, display_name, \
         email, email_ds, email_bi, key_label, key_version, created_datetime, \
         created_datetime_epoch) VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, \
         now(), $9)",
        &[
            &customer,
            &org,
            &"Alice",
            &stored.ciphertext,
            &stored.signature,
            &stored.blind_index,
            &stored.binding.key_label,
            &i64::from(stored.binding.key_version),
            &i64::try_from(now_ms())?,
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
        binding: pqc_agility_core::crypto_core::Binding {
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
        record_pk: vec![new_id()?],
        ..context
    };
    match engine.open_field(&other, &engine.from_stored(&value)?) {
        Err(e) => println!("moved to another row: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a moved value opened".into()),
    }
    Ok(())
}

/// Connection settings for one database user. Passwords come from the environment; the defaults
/// are the test users of `ci/postgres-test-users.sql`.
fn db(user: &str, default_password: &str, actor: &str) -> Result<PgConfig, Box<dyn Error>> {
    let password_variable = format!("PQCA_PG_PASSWORD_{}", user.to_uppercase());
    let password = std::env::var(password_variable).unwrap_or_else(|_| default_password.into());
    let host = std::env::var("PQCA_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let mut config = PgConfig::new(&host, user, &password, actor);
    config.port = std::env::var("PQCA_PG_PORT")
        .unwrap_or_else(|_| "5432".into())
        .parse()?;
    config.database = std::env::var("PQCA_PG_DATABASE").unwrap_or_else(|_| "pqca".into());
    config.app_schema = Some("app_service_example".into());
    // TLS is required; the CA file names the certificate authority of a private server.
    config.ca_file = std::env::var("PQCA_PG_CA_FILE").ok().map(Into::into);
    Ok(config)
}

/// Writes new key material to the development secrets store.
fn dev_writer(
    user: &str,
    password: &str,
    actor: &str,
    chain: &Arc<ProviderChain>,
) -> Result<Arc<DevSecretWriter>, Box<dyn Error>> {
    let store = Arc::new(DevSecretStore::new(
        db(user, password, actor)?.pool()?,
        DEV_SECRETS,
    )?);
    Ok(Arc::new(DevSecretWriter::new(
        store,
        chain.clone(),
        DEV_SECRETS,
    )?))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
