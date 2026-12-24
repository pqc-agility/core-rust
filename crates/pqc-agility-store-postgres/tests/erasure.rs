//! Retention-aware erasure against PostgreSQL 19, ported from the MySQL test (environment as in
//! `tests/conformance.rs`).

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
use pqc_agility_core::engine::{Engine, SubjectPorts, SystemClock};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::retention::{RetentionRule, add_days};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_postgres::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_postgres::erasure::PgErasureService;
use pqc_agility_store_postgres::provisioning::{ActorContext, ProvisioningError};
use pqc_agility_store_postgres::{PgConfig, PgPool, PgStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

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
    c.app_schema = Some("app_service_example".into());
    c.require_tls = false; // disposable test server
    c
}

fn actor(request_ref: &str) -> ActorContext {
    ActorContext {
        actor_id: uuid(),
        request_ref: Some(request_ref.into()),
        correlation_id: uuid(),
    }
}

fn query_text(pool: &PgPool, sql: &str, param: &str) -> Vec<Option<String>> {
    let mut c = pool.get().unwrap();
    c.client()
        .unwrap()
        .query(sql, &[&param])
        .unwrap()
        .iter()
        .map(|r| r.get::<_, Option<String>>(0))
        .collect()
}

#[test]
fn retention_aware_erasure() {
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
    let open = |user: &str, pw: &str| {
        let c = config(&host, port, user, pw);
        let pool = c.pool().unwrap();
        let secrets = Arc::new(DevSecretStore::new(pool.clone(), "security_keys_dev").unwrap());
        let store = Arc::new(PgStore::with_pool(pool.clone(), &c, secrets.clone()).unwrap());
        (pool, secrets, store)
    };
    let (rt_pool, rt_secrets, rt) = open("pqca_rt", "rt-test-only");
    let (prov_pool, prov_secrets, _) = open("pqca_prov", "prov-test-only");
    let (erase_pool, _, _) = open("pqca_erase", "erase-test-only");

    // Two personal-data categories of one customer, each under its own label with a Mode C KEK.
    let (org, service) = (uuid(), format!("bank-{}", &uuid()[24..]));
    let dev = DevProvisioner::new(
        prov_pool,
        "security_keys",
        ACTOR,
        prov_secrets,
        chain.clone(),
    )
    .unwrap();
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: true,
    };
    for (label, column) in [
        ("marketing-pii", "newsletter_email"),
        ("kyc-pii", "pan_number"),
    ] {
        dev.provision(
            &Binding {
                org_id: Some(org.clone()),
                key_label: label.into(),
                key_version: 1,
            },
            &spec,
        )
        .unwrap();
        dev.put_field_policy(
            &service,
            "customers",
            column,
            "sensitive",
            label,
            true,
            "none",
            None,
            &[],
        )
        .unwrap();
    }
    // Key cache disabled so every read sees the current state.
    let engine = || {
        Engine::new(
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
        })
    };
    let ctx = |column: &str, subject: &str| FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![subject.to_owned()],
        row_version: None,
    };
    let reason = |r: Result<
        zeroize::Zeroizing<Vec<u8>>,
        pqc_agility_core::crypto_core::CryptoError,
    >| r.unwrap_err().reason();
    let svc = PgErasureService::new(
        erase_pool.clone(),
        "security_keys",
        "security_subject_keys",
        chain.clone(),
    )
    .unwrap();
    let today = "2026-12-20";

    // ---- Alice: marketing erasable now; KYC kept for AML and until the loan is settled + 7 years.
    let alice = uuid();
    let vm = engine()
        .protect_subject_field(
            &ctx("newsletter_email", &alice),
            b"alice@example.com",
            &alice,
            Some(&org),
        )
        .unwrap();
    let vk = engine()
        .protect_subject_field(
            &ctx("pan_number", &alice),
            b"ABCDE1234F",
            &alice,
            Some(&org),
        )
        .unwrap();
    // The runtime role may not place holds (UPDATE not granted): reported as a missing grant.
    assert_eq!(
        engine()
            .set_legal_hold(Some(&org), &alice, "AML retention")
            .unwrap_err()
            .reason(),
        pqc_agility_core::crypto_core::Reason::StoreRefused
    );
    svc.set_retention(
        Some(&org),
        &alice,
        Some("kyc-pii"),
        "AML record keeping (5 years)",
        &RetentionRule::Until("2031-12-31".into()),
        &actor("RET-1"),
    )
    .unwrap();
    let loan = RetentionRule::AfterTrigger {
        trigger: "loan_settled".into(),
        days: 2557,
    };
    svc.set_retention(
        Some(&org),
        &alice,
        Some("kyc-pii"),
        "Loan records (7 years after settlement)",
        &loan,
        &actor("RET-2"),
    )
    .unwrap();

    let d = svc
        .request_erasure(
            Some(&org),
            &alice,
            None,
            "DSR-2026-001",
            today,
            &actor("DSR-2026-001"),
        )
        .unwrap();
    assert_eq!(d.erased, vec!["marketing-pii".to_owned()]);
    assert_eq!(d.deferred.len(), 1);
    assert_eq!(
        (
            d.deferred[0].key_label.as_str(),
            d.deferred[0].until.as_deref(),
            d.deferred[0].legal_hold
        ),
        ("kyc-pii", None, false),
        "the loan is not settled yet"
    );
    assert_eq!(d.deferred[0].bases.len(), 2);
    assert!(!d.completed);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("newsletter_email", &alice), &vm, &alice)),
        Reason::KeyNotFound
    );
    assert_eq!(
        *engine()
            .open_subject_field(&ctx("pan_number", &alice), &vk, &alice)
            .unwrap(),
        b"ABCDE1234F"
    );
    // The erased label is tombstoned for this identifier.
    assert_eq!(
        engine()
            .protect_subject_field(&ctx("newsletter_email", &alice), b"x", &alice, Some(&org))
            .unwrap_err()
            .reason(),
        Reason::SubjectErased
    );

    // The loan is settled; the later of the two retention ends applies.
    assert_eq!(
        svc.process_due("2026-12-21", 100, &actor("JOB"))
            .unwrap()
            .iter()
            .filter(|e| e.data_subject_id == alice)
            .count(),
        0
    );
    assert_eq!(
        svc.record_trigger(
            Some(&org),
            &alice,
            "loan_settled",
            "2027-03-31",
            &actor("LOAN-77")
        )
        .unwrap(),
        1
    );
    let retained_until = add_days("2027-03-31", 2557).unwrap();
    assert!(retained_until.as_str() > "2031-12-31");
    let due = add_days(&retained_until, 1).unwrap();
    assert_eq!(
        svc.process_due(&retained_until, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .filter(|e| e.data_subject_id == alice)
            .count(),
        0,
        "the last retained day is kept"
    );
    let next_due = query_text(
        &erase_pool,
        "SELECT next_due_date::text FROM security_keys.data_subject_erasure_requests WHERE request_id = $1::text::uuid",
        &d.request_id,
    );
    assert_eq!(next_due, vec![Some(due.clone())]);
    // The job reports what it erased, so the application clears those blind indexes.
    let erased = svc.process_due(&due, 100, &actor("JOB")).unwrap();
    let mine: Vec<&str> = erased
        .iter()
        .filter(|e| e.data_subject_id == alice)
        .map(|e| e.key_label.as_str())
        .collect();
    assert_eq!(mine, ["kyc-pii"]);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &alice), &vk, &alice)),
        Reason::KeyNotFound
    );
    let status = query_text(
        &erase_pool,
        "SELECT status FROM security_keys.data_subject_erasure_requests WHERE request_id = $1::text::uuid",
        &d.request_id,
    );
    assert_eq!(status, vec![Some("completed".to_owned())]);

    // The application reinstates the identifier for marketing (e.g., the customer subscribes again).
    assert_eq!(
        svc.reinstate(Some(&org), &alice, "marketing-pii", &actor("CONSENT-9"))
            .unwrap(),
        1
    );
    assert!(
        engine()
            .protect_subject_field(
                &ctx("newsletter_email", &alice),
                b"alice@new.example",
                &alice,
                Some(&org)
            )
            .is_ok()
    );

    // The trail for Alice: identifiers, outcomes, and references only.
    let outcomes: Vec<String> = query_text(
        &erase_pool,
        "SELECT outcome FROM security_keys.data_subject_erasure_events WHERE data_subject_id = $1::text::uuid ORDER BY erasure_event_id",
        &alice,
    )
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(
        outcomes,
        [
            "retention_set",
            "retention_set",
            "requested",
            "deferred_retention",
            "executed",
            "trigger_recorded",
            "executed",
            "reinstated"
        ]
    );

    // ---- Bob: a legal hold defers erasure until released.
    let bob = uuid();
    let vb = engine()
        .protect_subject_field(&ctx("pan_number", &bob), b"BOB", &bob, Some(&org))
        .unwrap();
    assert!(matches!(
        svc.set_legal_hold(Some(&org), &bob, " ", &actor("LH-12")),
        Err(ProvisioningError::Invalid(_))
    ));
    assert_eq!(
        svc.set_legal_hold(Some(&org), &bob, "Litigation hold LH-12", &actor("LH-12"))
            .unwrap(),
        1
    );
    let d = svc
        .request_erasure(
            Some(&org),
            &bob,
            None,
            "DSR-2026-002",
            today,
            &actor("DSR-2026-002"),
        )
        .unwrap();
    assert!(d.erased.is_empty() && d.deferred[0].legal_hold);
    assert!(
        !svc.process_due(today, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .any(|e| e.data_subject_id == bob)
    );
    assert_eq!(
        svc.release_legal_hold(Some(&org), &bob, &actor("LH-12"))
            .unwrap(),
        1
    );
    assert!(
        svc.process_due(today, 100, &actor("JOB"))
            .unwrap()
            .iter()
            .any(|e| e.data_subject_id == bob)
    );
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &bob), &vb, &bob)),
        Reason::KeyNotFound
    );

    // ---- Carol: a cancelled request is never executed.
    let carol = uuid();
    let vc = engine()
        .protect_subject_field(&ctx("pan_number", &carol), b"CAROL", &carol, Some(&org))
        .unwrap();
    svc.set_retention(
        Some(&org),
        &carol,
        None,
        "Contract records",
        &RetentionRule::Until("2027-06-30".into()),
        &actor("RET-3"),
    )
    .unwrap();
    let d = svc
        .request_erasure(
            Some(&org),
            &carol,
            None,
            "DSR-2026-003",
            today,
            &actor("DSR-2026-003"),
        )
        .unwrap();
    assert_eq!(d.deferred[0].until.as_deref(), Some("2027-06-30"));
    svc.cancel_request(
        &d.request_id,
        "customer withdrew the request",
        &actor("DSR-2026-003"),
    )
    .unwrap();
    svc.process_due("2027-07-01", 1000, &actor("JOB")).unwrap();
    assert!(
        engine()
            .open_subject_field(&ctx("pan_number", &carol), &vc, &carol)
            .is_ok()
    );

    // ---- Dave: a restore brings an erased key back; replaying the erasure events removes it again.
    let dave = uuid();
    let vd = engine()
        .protect_subject_field(&ctx("pan_number", &dave), b"DAVE", &dave, Some(&org))
        .unwrap();
    let backup: Vec<Option<String>> = {
        let mut c = erase_pool.get().unwrap();
        let r = c
            .client()
            .unwrap()
            .query_one(
                "SELECT subject_key_id::text, org_id::text, data_subject_id::text, key_label, wrapping_key_version::text, \
                 wrap_algorithm_name, wrapped_key, created_datetime::text, created_datetime_epoch::text, created_by_sm_memb_id::text \
                 FROM security_subject_keys.data_subject_keys WHERE data_subject_id = $1::text::uuid",
                &[&dave],
            )
            .unwrap();
        (0..10).map(|i| r.get::<_, Option<String>>(i)).collect()
    };
    let since = now_ms();
    svc.request_erasure(
        Some(&org),
        &dave,
        None,
        "DSR-2026-004",
        today,
        &actor("DSR-2026-004"),
    )
    .unwrap();
    {
        let mut c = rt_pool.get().unwrap();
        let params: Vec<&(dyn postgres::types::ToSql + Sync)> = backup
            .iter()
            .map(|v| v as &(dyn postgres::types::ToSql + Sync))
            .collect();
        c.client()
            .unwrap()
            .execute(
                "INSERT INTO security_subject_keys.data_subject_keys (subject_key_id, org_id, data_subject_id, key_label, \
                 wrapping_key_version, wrap_algorithm_name, wrapped_key, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                 VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5::text::bigint, $6, $7, $8::text::timestamp, \
                 $9::text::bigint, $10::text::uuid)",
                &params,
            )
            .unwrap();
    }
    assert!(
        engine()
            .open_subject_field(&ctx("pan_number", &dave), &vd, &dave)
            .is_ok(),
        "restored from backup"
    );
    assert!(svc.replay_erasure_events(since).unwrap() >= 1);
    assert_eq!(
        reason(engine().open_subject_field(&ctx("pan_number", &dave), &vd, &dave)),
        Reason::KeyNotFound
    );
}
