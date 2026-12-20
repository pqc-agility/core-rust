//! Storage binding adapters against MySQL 8.4 (environment as in `tests/mysql.rs`): the sidecar
//! (`crypto_envelopes`) and an inline table (`customers_example`), driven through the engine.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::sync::Arc;

use mysql::prelude::Queryable;
use mysql::{TxOpts, Value};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::{Engine, SubjectPorts, SystemClock};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::storage::StorageBinding;
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_mysql::binding::{
    InlineField, InlineTable, MySqlInlineBinding, MySqlSidecarBinding,
};
use pqc_agility_store_mysql::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_mysql::{MySqlConfig, MySqlStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";
const APP: &str = "app_service_example";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn uuid() -> String {
    let r: [u8; 10] = AwsLcProvider::new()
        .unwrap()
        .random_bytes(10)
        .unwrap()
        .try_into()
        .unwrap();
    pqc_agility_core::ids::uuid_v7(now_ms(), &r)
}

fn config(host: &str, port: u16, user: &str, password: &str) -> MySqlConfig {
    let mut c = MySqlConfig::new(host, user, password, ACTOR);
    c.port = port;
    c.app_schema = Some(APP.into());
    c.require_tls = false; // disposable test server
    c
}

fn ctx(table: &str, column: &str, pk: &[&str]) -> FieldContext {
    FieldContext {
        table: table.into(),
        column: column.into(),
        record_pk: pk.iter().map(|p| (*p).to_owned()).collect(),
        row_version: None,
    }
}

#[test]
fn storage_binding_adapters() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return;
    };
    let port: u16 = port.parse().unwrap();
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let rt_cfg = config(&host, port, "pqca_rt", "rt-test-only");
    let rt_pool = rt_cfg.pool().unwrap();
    let rt_secrets = Arc::new(DevSecretStore::new(rt_pool.clone(), "security_keys_dev").unwrap());
    let rt = Arc::new(MySqlStore::with_pool(
        rt_pool.clone(),
        &rt_cfg,
        rt_secrets.clone(),
    ));
    let prov_cfg = config(&host, port, "pqca_prov", "prov-test-only");
    let prov_pool = prov_cfg.pool().unwrap();
    let prov_secrets =
        Arc::new(DevSecretStore::new(prov_pool.clone(), "security_keys_dev").unwrap());

    // A searchable contact label and a Mode C label for dates of birth.
    let (org, service) = (uuid(), format!("crm-{}", &uuid()[24..]));
    let dev = DevProvisioner::new(
        prov_pool,
        "security_keys",
        ACTOR,
        prov_secrets,
        chain.clone(),
    )
    .unwrap();
    let bind = |label: &str| Binding {
        org_id: Some(org.clone()),
        key_label: label.into(),
        key_version: 1,
    };
    dev.provision(
        &bind("contact-pii"),
        &KeySetSpec {
            cipher: "AES-256-CTR".into(),
            kem: None,
            ds_algorithm: "HMAC-SHA512".into(),
            blind_index: Some("HMAC-SHA512".into()),
            subject_kek: false,
        },
    )
    .unwrap();
    dev.provision(
        &bind("dob-pii"),
        &KeySetSpec {
            cipher: "AES-256-CTR".into(),
            kem: None,
            ds_algorithm: "HMAC-SHA512".into(),
            blind_index: None,
            subject_kek: true,
        },
    )
    .unwrap();
    for table in ["customers", "customers_example"] {
        dev.put_field_policy(
            &service,
            table,
            "email",
            "sensitive_searchable",
            "contact-pii",
            false,
            "standalone",
            Some("nfc_trim_lower"),
            &[],
        )
        .unwrap();
    }
    dev.put_field_policy(
        &service,
        "customers_example",
        "date_of_birth",
        "sensitive",
        "dob-pii",
        true,
        "none",
        None,
        &[],
    )
    .unwrap();
    let engine = Engine::new(
        &service,
        chain.clone(),
        rt.clone(),
        rt_secrets.clone(),
        rt.clone(),
        Arc::new(SystemClock),
        0,
    )
    .with_data_subjects(SubjectPorts {
        keys: rt.clone(),
        wrapper: Arc::new(LocalKeyWrapper::new(chain.clone(), rt_secrets.clone())),
    });
    let (alice, bob) = (uuid(), uuid());

    // ------------------------------------------------------------------ sidecar (Pattern B)
    let sidecar = MySqlSidecarBinding::new(
        rt_pool.clone(),
        &service,
        APP,
        "crypto_envelopes",
        chain.clone(),
    )
    .unwrap();
    let alice_row = uuid();
    let a_ctx = ctx("customers", "email", &[&alice_row]);
    // A brownfield composite key (integer parts) is stored as a JSON array.
    let b_ctx = ctx("customers", "email", &["42", "7"]);
    for (c, email, subject) in [
        (&a_ctx, "Alice@Example.com", &alice),
        (&b_ctx, "bob@example.com", &bob),
    ] {
        let v = engine
            .protect_field(c, email.as_bytes(), Some(&org))
            .unwrap();
        sidecar
            .write(c, &engine.to_stored(&v).unwrap(), Some(subject))
            .unwrap();
    }
    let stored = sidecar.read(&a_ctx).unwrap().unwrap();
    assert_eq!(stored.binding, bind("contact-pii"));
    let opened = engine
        .open_field(&a_ctx, &engine.from_stored(&stored).unwrap())
        .unwrap();
    assert_eq!(*opened, b"Alice@Example.com");

    // Search: normalized query value, encoded per key version.
    let q = engine
        .blind_index_query_values("customers", "email", "  ALICE@example.COM ", Some(&org))
        .unwrap();
    assert_eq!(
        sidecar
            .find_by_blind_index("customers", "email", &q)
            .unwrap(),
        vec![vec![alice_row.clone()]]
    );
    let q_bob = engine
        .blind_index_query_values("customers", "email", "bob@example.com", Some(&org))
        .unwrap();
    assert_eq!(
        sidecar
            .find_by_blind_index("customers", "email", &q_bob)
            .unwrap(),
        vec![vec!["42".to_owned(), "7".to_owned()]]
    );

    // Fail closed: a value moved to another record fails verification; malformed text fails.
    let bob_value = sidecar.read(&b_ctx).unwrap().unwrap();
    assert!(
        engine
            .open_field(&a_ctx, &engine.from_stored(&bob_value).unwrap())
            .is_err()
    );
    let mut garbled = stored.clone();
    garbled.signature.push('!');
    assert_eq!(
        engine.from_stored(&garbled).unwrap_err().reason(),
        Reason::ValueMalformed
    );

    // Same transaction as the business row: a rollback leaves no envelope.
    let t_ctx = ctx("customers", "email", &[&uuid()]);
    let v = engine
        .protect_field(&t_ctx, b"temp@example.com", Some(&org))
        .unwrap();
    {
        let mut conn = rt_pool.get_conn().unwrap();
        let mut tx = conn.start_transaction(TxOpts::default()).unwrap();
        sidecar
            .write_with(&mut tx, &t_ctx, &engine.to_stored(&v).unwrap(), None)
            .unwrap();
        tx.rollback().unwrap();
    }
    assert!(sidecar.read(&t_ctx).unwrap().is_none());

    // Erasure follow-through: only the erased label's blind indexes, only for that subject.
    assert_eq!(
        sidecar
            .clear_blind_indexes_for_subject(Some(&org), &alice, Some(&["dob-pii".to_owned()]))
            .unwrap(),
        0
    );
    assert_eq!(
        sidecar
            .clear_blind_indexes_for_subject(Some(&org), &alice, Some(&["contact-pii".to_owned()]))
            .unwrap(),
        1
    );
    assert!(
        sidecar
            .find_by_blind_index("customers", "email", &q)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        sidecar
            .find_by_blind_index("customers", "email", &q_bob)
            .unwrap()
            .len(),
        1
    );
    // The value itself stays readable under its Mode A key (the application erases it if due).
    let cleared = sidecar.read(&a_ctx).unwrap().unwrap();
    assert!(cleared.blind_index.is_none());
    assert!(
        engine
            .open_field(&a_ctx, &engine.from_stored(&cleared).unwrap())
            .is_ok()
    );
    assert_eq!(sidecar.delete(&a_ctx).unwrap(), 1);
    assert!(sidecar.read(&a_ctx).unwrap().is_none());

    // ------------------------------------------------------------------ inline (Pattern A)
    let inline = MySqlInlineBinding::new(
        rt_pool.clone(),
        APP,
        vec![
            InlineTable::new("customers_example", &["customer_id"])
                .subject_column("data_subject_id")
                .row_version_column("row_version")
                .field(InlineField::new("email").searchable())
                .field(
                    InlineField::new("date_of_birth")
                        .key_columns("date_of_birth_key_label", "date_of_birth_key_version"),
                ),
        ],
    )
    .unwrap();
    let customer = uuid();
    let e_ctx = ctx("customers_example", "email", &[&customer]);
    let d_ctx = ctx("customers_example", "date_of_birth", &[&customer]);

    // The application inserts the business row with the protected columns (or through its ORM).
    let email = engine
        .to_stored(
            &engine
                .protect_field(&e_ctx, b"carol@example.com", Some(&org))
                .unwrap(),
        )
        .unwrap();
    let mut cols: Vec<(String, Value)> = inline.columns(&e_ctx, &email).unwrap();
    let ms = now_ms();
    cols.extend([
        ("customer_id".to_owned(), Value::from(customer.as_str())),
        ("org_id".to_owned(), Value::from(org.as_str())),
        ("data_subject_id".to_owned(), Value::from(alice.as_str())),
        ("display_name".to_owned(), Value::from("Carol")),
        (
            "created_datetime".to_owned(),
            Value::from("2026-12-20 10:00:00.000000"),
        ),
        ("created_datetime_epoch".to_owned(), Value::from(ms)),
    ]);
    let names = cols
        .iter()
        .map(|(c, _)| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let marks = vec!["?"; cols.len()].join(", ");
    rt_pool
        .get_conn()
        .unwrap()
        .exec_drop(
            format!("INSERT INTO {APP}.customers_example ({names}) VALUES ({marks})"),
            cols.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        )
        .unwrap();

    // A Mode C field written later into the existing row, under its own key columns.
    let dob = engine
        .to_stored(
            &engine
                .protect_subject_field(&d_ctx, b"1990-04-01", &alice, Some(&org))
                .unwrap(),
        )
        .unwrap();
    inline.write(&d_ctx, &dob, Some(&alice)).unwrap();
    inline.write(&d_ctx, &dob, Some(&alice)).unwrap(); // identical rewrite
    let mut other_org = dob.clone();
    other_org.binding.org_id = Some(uuid());
    assert!(inline.write(&d_ctx, &other_org, Some(&alice)).is_err());
    assert!(inline.write(&d_ctx, &dob, Some(&bob)).is_err());

    let read_email = inline.read(&e_ctx).unwrap().unwrap();
    assert_eq!(read_email.row_version, Some(1));
    assert_eq!(
        *engine
            .open_field(&e_ctx, &engine.from_stored(&read_email).unwrap())
            .unwrap(),
        b"carol@example.com"
    );
    let read_dob = inline.read(&d_ctx).unwrap().unwrap();
    assert_eq!(read_dob.binding, bind("dob-pii"));
    assert_eq!(
        *engine
            .open_subject_field(&d_ctx, &engine.from_stored(&read_dob).unwrap(), &alice)
            .unwrap(),
        b"1990-04-01"
    );

    let q = engine
        .blind_index_query_values(
            "customers_example",
            "email",
            "Carol@Example.com",
            Some(&org),
        )
        .unwrap();
    assert_eq!(
        inline
            .find_by_blind_index("customers_example", "email", &q)
            .unwrap(),
        vec![vec![customer.clone()]]
    );
    assert!(
        inline
            .find_by_blind_index("customers_example", "date_of_birth", &q)
            .is_err()
    );
    assert_eq!(
        inline
            .clear_blind_indexes_for_subject(Some(&org), &alice, Some(&["dob-pii".to_owned()]))
            .unwrap(),
        0
    );
    assert_eq!(
        inline
            .clear_blind_indexes_for_subject(Some(&org), &alice, None)
            .unwrap(),
        1
    );
    assert!(
        inline
            .find_by_blind_index("customers_example", "email", &q)
            .unwrap()
            .is_empty()
    );
    assert_eq!(inline.delete(&d_ctx).unwrap(), 1);
    assert!(inline.read(&d_ctx).unwrap().is_none());
    assert!(inline.read(&e_ctx).unwrap().is_some());
}
