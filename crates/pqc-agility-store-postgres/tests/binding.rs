//! Storage binding adapters against PostgreSQL 19, ported from the MySQL test (environment as in
//! `tests/conformance.rs`): the sidecar (`crypto_envelopes`) and an inline table
//! (`customers_example`), driven through the engine.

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

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::KeyMetadataRepository;
use pqc_agility_core::engine::{
    Engine, RotationBatch, SubjectPorts, SystemClock, ValidationReport,
};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::storage::StorageBinding;
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_postgres::binding::{
    InlineField, InlineTable, PgInlineBinding, PgSidecarBinding,
};
use pqc_agility_store_postgres::dev::{DevProvisioner, DevSecretStore, DevSecretWriter};
use pqc_agility_store_postgres::provisioning::{ActorContext, PgProvisioning, ProvisioningConfig};
use pqc_agility_store_postgres::{PgConfig, PgStore};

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

fn config(host: &str, port: u16, user: &str, password: &str) -> PgConfig {
    let mut c = PgConfig::new(host, user, password, ACTOR);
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
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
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
    let rt = Arc::new(PgStore::with_pool(rt_pool.clone(), &rt_cfg, rt_secrets.clone()).unwrap());
    let prov_cfg = config(&host, port, "pqca_prov", "prov-test-only");
    let prov_pool = prov_cfg.pool().unwrap();
    let prov_secrets =
        Arc::new(DevSecretStore::new(prov_pool.clone(), "security_keys_dev").unwrap());

    // A searchable contact label and a Mode C label for dates of birth.
    let (org, service) = (uuid(), format!("crm-{}", &uuid()[24..]));
    let dev = DevProvisioner::new(
        prov_pool.clone(),
        "security_keys",
        ACTOR,
        prov_secrets.clone(),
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
    let sidecar = PgSidecarBinding::new(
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
        let mut conn = rt_pool.get().unwrap();
        let mut tx = conn.client().unwrap().transaction().unwrap();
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
    let inline = PgInlineBinding::new(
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
    // The table keeps a row version (1 for a new row); values are signed under it.
    let e_ctx = FieldContext {
        row_version: Some(1),
        ..ctx("customers_example", "email", &[&customer])
    };
    let d_ctx = FieldContext {
        row_version: Some(1),
        ..ctx("customers_example", "date_of_birth", &[&customer])
    };

    // The application inserts the business row with the protected columns (or through its ORM).
    let email = engine
        .to_stored(
            &engine
                .protect_field(&e_ctx, b"carol@example.com", Some(&org))
                .unwrap(),
        )
        .unwrap();
    let mut cols: Vec<(String, Option<String>, String)> = inline
        .columns(&e_ctx, &email)
        .unwrap()
        .into_iter()
        .map(|(c, v)| {
            let ty = inline
                .column_type("customers_example", &c)
                .unwrap()
                .to_owned();
            (c, v, ty)
        })
        .collect();
    let ms = now_ms();
    for (c, v, ty) in [
        ("customer_id", customer.clone(), "uuid"),
        ("org_id", org.clone(), "uuid"),
        ("data_subject_id", alice.clone(), "uuid"),
        ("display_name", "Carol".to_owned(), "text"),
        (
            "created_datetime",
            "2026-12-20 10:00:00.000000".to_owned(),
            "timestamp",
        ),
        ("created_datetime_epoch", ms.to_string(), "bigint"),
    ] {
        cols.push((c.to_owned(), Some(v), ty.to_owned()));
    }
    let names = cols
        .iter()
        .map(|(c, _, _)| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let marks = cols
        .iter()
        .enumerate()
        .map(|(i, (_, _, ty))| format!("${}::text::{ty}", i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let values: Vec<&(dyn postgres::types::ToSql + Sync)> = cols
        .iter()
        .map(|(_, v, _)| v as &(dyn postgres::types::ToSql + Sync))
        .collect();
    rt_pool
        .get()
        .unwrap()
        .client()
        .unwrap()
        .execute(
            &format!("INSERT INTO {APP}.customers_example ({names}) VALUES ({marks})"),
            &values,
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

    // ------------------------------------------------------------------ rotation (Section 11)
    let mut rows = Vec::new();
    for i in 0..3 {
        let row = uuid();
        let c = ctx("customers", "email", &[&row]);
        let v = engine
            .protect_field(&c, format!("r{i}@example.com").as_bytes(), Some(&org))
            .unwrap();
        sidecar
            .write(&c, &engine.to_stored(&v).unwrap(), Some(&bob))
            .unwrap();
        rows.push(row);
    }
    // Version 2 becomes active; version 1 stays readable during the migration.
    dev.provision(
        &Binding {
            key_version: 2,
            ..bind("contact-pii")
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
    dev.set_status(
        &bind("contact-pii"),
        pqc_agility_core::crypto_core::KeyStatus::VerifyDecryptOnly,
    )
    .unwrap();

    // Sidecar source (the replica) to a separate target, two values per batch.
    let target: Arc<PgSidecarBinding> = Arc::new(
        PgSidecarBinding::new(
            rt_pool.clone(),
            &format!("{service}-target"),
            APP,
            "crypto_envelopes",
            chain.clone(),
        )
        .unwrap(),
    );
    let source: Arc<PgSidecarBinding> = Arc::new(sidecar);
    let mut after = None;
    let (mut rotated, mut batches) = (0, 0);
    loop {
        let p = engine
            .rotate_batch(
                source.clone(),
                target.clone(),
                &RotationBatch {
                    table: "customers".into(),
                    column: "email".into(),
                    org_id: Some(org.clone()),
                    target_version: 2,
                    after,
                    limit: 2,
                },
            )
            .unwrap();
        assert!(p.failed.is_empty(), "{:?}", p.failed);
        rotated += p.rotated;
        batches += 1;
        if p.done {
            break;
        }
        after = p.next_after;
    }
    // Three new rows plus the composite-key row of the first part.
    assert_eq!(
        (rotated, batches),
        (4, 3),
        "a full last batch needs one more, empty, batch"
    );
    let r0 = ctx("customers", "email", &[&rows[0]]);
    let moved = target.read(&r0).unwrap().unwrap();
    assert_eq!(moved.binding.key_version, 2);
    assert_eq!(
        *engine
            .open_field(&r0, &engine.from_stored(&moved).unwrap())
            .unwrap(),
        b"r0@example.com"
    );
    let q = engine
        .blind_index_query_values("customers", "email", "r2@example.com", Some(&org))
        .unwrap();
    assert_eq!(q.len(), 2, "one index per usable version");
    assert_eq!(
        target
            .find_by_blind_index("customers", "email", &q)
            .unwrap(),
        vec![vec![rows[2].clone()]]
    );
    // The source (live database) is never rewritten.
    assert_eq!(source.read(&r0).unwrap().unwrap().binding.key_version, 1);

    // Inline: the target database has the same schema (here the same table stands in for it).
    let inline: Arc<PgInlineBinding> = Arc::new(inline);
    // The Mode C column by stored format: the scan returns each row's data subject, and the
    // value (written again; it was deleted above) carries the subject key commitment.
    inline.write(&d_ctx, &dob, Some(&alice)).unwrap();
    let formats = engine
        .count_subject_values(
            inline.clone(),
            "customers_example",
            "date_of_birth",
            Some(&org),
            None,
            100,
        )
        .unwrap();
    assert_eq!(
        (
            formats.committed,
            formats.uncommitted,
            formats.unverifiable.len(),
            formats.done
        ),
        (1, 0, 0, true),
        "{formats:?}"
    );
    assert_eq!(inline.delete(&d_ctx).unwrap(), 1);
    let p = engine
        .rotate_batch(
            inline.clone(),
            inline.clone(),
            &RotationBatch {
                table: "customers_example".into(),
                column: "email".into(),
                org_id: Some(org.clone()),
                target_version: 2,
                after: None,
                limit: 100,
            },
        )
        .unwrap();
    assert_eq!((p.rotated, p.failed.len(), p.done), (1, 0, true));
    assert_eq!(p.next_after, Some(vec![customer.clone()]));
    let moved = inline.read(&e_ctx).unwrap().unwrap();
    assert_eq!(moved.binding.key_version, 2);
    assert_eq!(
        *engine
            .open_field(&e_ctx, &engine.from_stored(&moved).unwrap())
            .unwrap(),
        b"carol@example.com"
    );
    // A cursor the database rejects (a quote in a uuid key) is the caller's input, not an outage.
    let bad = engine
        .rotate_batch(
            inline.clone(),
            inline.clone(),
            &RotationBatch {
                table: "customers_example".into(),
                column: "email".into(),
                org_id: Some(org.clone()),
                target_version: 2,
                after: Some(vec!["x'; SELECT 1 --".into()]),
                limit: 100,
            },
        )
        .unwrap_err();
    assert_eq!(bad.reason(), Reason::InvalidInput);
    // Nothing is left under version 1.
    let again = engine
        .rotate_batch(
            inline.clone(),
            inline,
            &RotationBatch {
                table: "customers_example".into(),
                column: "email".into(),
                org_id: Some(org.clone()),
                target_version: 2,
                after: None,
                limit: 100,
            },
        )
        .unwrap();
    assert_eq!(
        (again.rotated, again.next_after, again.done),
        (0, None, true)
    );

    // ------------------------------------------------------------------ validation and cutover
    let actor = || ActorContext {
        actor_id: uuid(),
        request_ref: Some("CHG-ROT-1".into()),
        correlation_id: uuid(),
    };
    let (planner, approver) = (actor(), actor());
    let provisioning = PgProvisioning::new(
        prov_pool,
        "security_keys",
        chain.clone(),
        Arc::new(DevSecretWriter::new(prov_secrets, chain.clone(), "security_keys_dev").unwrap()),
        ProvisioningConfig {
            production: false,
            ..ProvisioningConfig::default()
        },
    )
    .unwrap();
    let job = provisioning
        .plan_rotation(
            Some(&org),
            "contact-pii",
            1,
            2,
            "replica://crm-ro",
            "postgresql://crm-target",
            &planner,
        )
        .unwrap();
    provisioning.approve_rotation(&job, &approver).unwrap();
    provisioning.start_rotation(&job, &planner).unwrap();
    let mut report = ValidationReport::default();
    let mut after = None;
    loop {
        let r = engine
            .validate_batch(
                source.clone(),
                target.clone(),
                &RotationBatch {
                    table: "customers".into(),
                    column: "email".into(),
                    org_id: Some(org.clone()),
                    target_version: 2,
                    after,
                    limit: 3,
                },
            )
            .unwrap();
        let done = r.done;
        after = r.next_after.clone();
        report.merge(r);
        if done {
            break;
        }
    }
    let source_count = engine
        .count_values(source.clone(), "customers", "email", Some(&org))
        .unwrap();
    let target_count = engine
        .count_values(target.clone(), "customers", "email", Some(&org))
        .unwrap();
    assert_eq!(
        (source_count, target_count, report.compared, report.verified),
        (4, 4, 4, 4)
    );
    let checks = report.checks(source_count, target_count);
    assert!(checks.iter().all(|c| c.passed), "{checks:?}");
    provisioning
        .record_checks(&job, "customers", &checks, &planner)
        .unwrap();
    assert!(provisioning.complete_validation(&job, &planner).unwrap());
    provisioning
        .cut_over(&job, "validated cutover", &planner)
        .unwrap();
    // After cutover the old version is disabled: it no longer opens values.
    assert_eq!(
        rt.encryption_key(&bind("contact-pii"))
            .unwrap()
            .unwrap()
            .status,
        pqc_agility_core::crypto_core::KeyStatus::Disabled
    );
    let old = source.read(&r0).unwrap().unwrap();
    assert!(
        engine
            .open_field(&r0, &engine.from_stored(&old).unwrap())
            .is_err()
    );
}
