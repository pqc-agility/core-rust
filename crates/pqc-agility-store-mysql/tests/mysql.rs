//! Integration tests against MySQL 8.4 with the spec schema loaded and the users of
//! `ci/mysql-test-users.sql` (one database role each). Set `PQCA_TEST_MYSQL_HOST` and
//! `PQCA_TEST_MYSQL_PORT`; without them the tests are skipped. Each run uses fresh organization
//! identifiers, so runs do not interfere.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::string_slice
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus, Reason};
use pqc_agility_core::engine::{
    Clock, CounterpartyRepository, Engine, KeyMetadataRepository, ReplayGuardStore, SubjectPorts,
    WirePorts, WireReceiveContext, WireSendRequest,
};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::subject::{DataSubjectKeyRepository, ErasureOutcome, LocalKeyWrapper};
use pqc_agility_core::wire::Channel;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_mysql::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_mysql::{MySqlConfig, MySqlStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

struct ManualClock(AtomicU64);
impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Env {
    chain: Arc<ProviderChain>,
    prov: DevProvisioner,
    rt: Arc<MySqlStore>,
    rt_secrets: Arc<DevSecretStore>,
    prov_store: Arc<MySqlStore>,
    prov_secrets: Arc<DevSecretStore>,
    erase: Arc<MySqlStore>,
    erase_secrets: Arc<DevSecretStore>,
    clock: Arc<ManualClock>,
}

fn config(host: &str, port: u16, user: &str, password: &str) -> MySqlConfig {
    let mut c = MySqlConfig::new(host, user, password, ACTOR);
    c.port = port;
    c.app_schema = Some("app_service_example".into());
    // Disposable test server with a self-signed certificate; deployments keep TLS required.
    c.require_tls = false;
    c
}

fn env() -> Option<Env> {
    let host = std::env::var("PQCA_TEST_MYSQL_HOST").ok()?;
    let port: u16 = std::env::var("PQCA_TEST_MYSQL_PORT").ok()?.parse().ok()?;
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let open = |user: &str, pw: &str| {
        let c = config(&host, port, user, pw);
        let pool = c.pool().unwrap();
        let secrets = Arc::new(DevSecretStore::new(pool.clone(), "security_keys_dev").unwrap());
        let store = Arc::new(MySqlStore::with_pool(pool.clone(), &c, secrets.clone()));
        (pool, secrets, store)
    };
    let (_, rt_secrets, rt) = open("pqca_rt", "rt-test-only");
    let (prov_pool, prov_secrets, prov_store) = open("pqca_prov", "prov-test-only");
    let (_, erase_secrets, erase) = open("pqca_erase", "erase-test-only");
    let prov = DevProvisioner::new(
        prov_pool,
        "security_keys",
        ACTOR,
        prov_secrets.clone(),
        chain.clone(),
    )
    .unwrap();
    Some(Env {
        chain,
        prov,
        rt,
        rt_secrets,
        prov_store,
        prov_secrets,
        erase,
        erase_secrets,
        clock: Arc::new(ManualClock(AtomicU64::new(now_ms()))),
    })
}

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

impl Env {
    fn engine(
        &self,
        store: &Arc<MySqlStore>,
        secrets: &Arc<DevSecretStore>,
        service: &str,
    ) -> Engine {
        Engine::new(
            service,
            self.chain.clone(),
            store.clone(),
            secrets.clone(),
            store.clone(),
            self.clock.clone(),
            300,
        )
        .with_wire(WirePorts {
            counterparties: store.clone(),
            policies: store.clone(),
            replay: store.clone(),
        })
        .with_data_subjects(SubjectPorts {
            keys: store.clone(),
            wrapper: Arc::new(LocalKeyWrapper::new(self.chain.clone(), secrets.clone())),
        })
    }
}

fn b(org: &str, label: &str, version: u32) -> Binding {
    Binding {
        org_id: Some(org.into()),
        key_label: label.into(),
        key_version: version,
    }
}

fn spec(ds: &str, kem: Option<&str>, bi: bool, kek: bool) -> KeySetSpec {
    KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: kem.map(Into::into),
        ds_algorithm: ds.into(),
        blind_index: bi.then(|| "HMAC-SHA512".into()),
        subject_kek: kek,
    }
}

fn ctx(table: &str, column: &str, row: &str) -> FieldContext {
    FieldContext {
        table: table.into(),
        column: column.into(),
        record_pk: vec![row.into()],
        row_version: None,
    }
}

macro_rules! require_env {
    () => {
        match env() {
            Some(e) => e,
            None => {
                eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
                return;
            }
        }
    };
}

#[test]
fn fields_blind_indexes_and_rotation() {
    let e = require_env!();
    let (org, service) = (uuid(), format!("svc-{}", &uuid()[24..]));
    e.prov
        .provision(
            &b(&org, "customer-pii", 1),
            &spec("ML-DSA-65", None, true, false),
        )
        .unwrap();
    e.prov
        .put_field_policy(
            &service,
            "customers",
            "email",
            "sensitive_searchable",
            "customer-pii",
            false,
            "standalone",
            Some("nfc_trim_lower"),
            &[],
        )
        .unwrap();
    e.prov
        .put_field_policy(
            &service,
            "customers",
            "status",
            "sensitive_low_cardinality",
            "customer-pii",
            false,
            "compound",
            Some("nfc_trim_lower"),
            &["branch_code", "status"],
        )
        .unwrap();
    let engine = e.engine(&e.rt, &e.rt_secrets, &service);
    let row = uuid();
    let v = engine
        .protect_field(
            &ctx("customers", "email", &row),
            b"Alice@Example.com",
            Some(&org),
        )
        .unwrap();
    assert_eq!(
        *engine
            .open_field(&ctx("customers", "email", &row), &v)
            .unwrap(),
        b"Alice@Example.com"
    );
    let q = engine
        .blind_indexes_for_query("customers", "email", " alice@example.COM", Some(&org))
        .unwrap();
    assert_eq!(q, vec![v.blind_index.clone().unwrap()]);
    let c = engine
        .protect_field_compound(
            &ctx("customers", "status", &row),
            b"Active",
            &[("branch_code", "BLR-01")],
            Some(&org),
        )
        .unwrap();
    let cq = engine
        .compound_blind_indexes_for_query(
            "customers",
            "status",
            &[("status", "active"), ("branch_code", "blr-01")],
            Some(&org),
        )
        .unwrap();
    assert_eq!(cq, vec![c.blind_index.unwrap()]);

    // Rotation through the provisioning role: version 2 active, version 1 still readable.
    e.prov
        .provision(
            &b(&org, "customer-pii", 2),
            &spec("ML-DSA-65", None, true, false),
        )
        .unwrap();
    e.prov
        .set_status(&b(&org, "customer-pii", 1), KeyStatus::VerifyDecryptOnly)
        .unwrap();
    assert_eq!(
        e.rt.current_version(Some(&org), "customer-pii").unwrap(),
        Some(2)
    );
    assert_eq!(
        e.rt.usable_versions(Some(&org), "customer-pii").unwrap(),
        vec![1, 2]
    );
    let fresh = e.engine(&e.rt, &e.rt_secrets, &service);
    let v2 = fresh
        .protect_field(
            &ctx("customers", "email", &row),
            b"Alice@Example.com",
            Some(&org),
        )
        .unwrap();
    assert_eq!(v2.binding.key_version, 2);
    assert!(
        fresh
            .open_field(&ctx("customers", "email", &row), &v)
            .is_ok()
    );
    assert_eq!(
        fresh
            .blind_indexes_for_query("customers", "email", "alice@example.com", Some(&org))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn wire_between_two_organizations() {
    let e = require_env!();
    let (acme, bank, cp_bank, cp_acme) = (uuid(), uuid(), uuid(), uuid());
    e.prov
        .provision(
            &b(&acme, "acme-sig", 1),
            &spec("ML-DSA-65", None, false, false),
        )
        .unwrap();
    e.prov
        .provision(
            &b(&bank, "bank-inbound", 1),
            &spec("HMAC-SHA512", Some("ML-KEM-768"), false, false),
        )
        .unwrap();
    // Each organization registers the other with public keys only.
    e.prov
        .register_counterparty(&cp_bank, Some(&acme), &bank, "Bank")
        .unwrap();
    e.prov
        .register_counterparty(&cp_acme, Some(&bank), &acme, "Acme")
        .unwrap();
    let bank_kem = KeyMetadataRepository::encryption_key(&*e.rt, &b(&bank, "bank-inbound", 1))
        .unwrap()
        .unwrap()
        .public_key
        .unwrap();
    let acme_sig = KeyMetadataRepository::signature_key(&*e.rt, &b(&acme, "acme-sig", 1))
        .unwrap()
        .unwrap()
        .public_key
        .unwrap();
    e.prov
        .register_counterparty_encryption_key(
            &cp_bank,
            Some(&acme),
            "bank-inbound",
            1,
            "AES-256-CTR",
            "ML-KEM-768",
            &bank_kem,
        )
        .unwrap();
    e.prov
        .register_counterparty_signature_key(
            &cp_acme,
            Some(&bank),
            "acme-sig",
            1,
            "ML-DSA-65",
            &acme_sig,
        )
        .unwrap();
    for ch in ["b2b", "ws"] {
        e.prov
            .put_wire_policy(
                Some(&acme),
                Some(&cp_bank),
                ch,
                "outbound",
                "acme-sig",
                "bank-inbound",
                300,
            )
            .unwrap();
        e.prov
            .put_wire_policy(
                Some(&bank),
                Some(&cp_acme),
                ch,
                "inbound",
                "acme-sig",
                "bank-inbound",
                300,
            )
            .unwrap();
    }
    let partner = CounterpartyRepository::encryption_key(&*e.rt, &cp_bank, "bank-inbound", 1)
        .unwrap()
        .unwrap();
    assert_eq!(
        partner.binding.org_id.as_deref(),
        Some(bank.as_str()),
        "partner keys are bound to partner_org_id"
    );

    let sender = e.engine(&e.rt, &e.rt_secrets, "gateway");
    let receiver = e.engine(&e.rt, &e.rt_secrets, "gateway");
    let message_id = uuid();
    let req = WireSendRequest {
        channel: Channel::B2b,
        org_id: acme.clone(),
        counterparty_id: Some(cp_bank.clone()),
        internal_receiver_org_id: None,
        message_id: Some(message_id.clone()),
        endpoint: Some("POST /v1/payments".into()),
        session_id: None,
        stream_id: None,
        sequence: None,
    };
    let json = sender.seal_wire(&req, b"{\"amount\":\"10.00\"}").unwrap();
    let rx = WireReceiveContext {
        channel: Channel::B2b,
        org_id: bank.clone(),
        endpoint: Some("POST /v1/payments".into()),
    };
    assert_eq!(
        *receiver.open_wire(&json, &rx).unwrap().payload,
        b"{\"amount\":\"10.00\"}"
    );
    assert_eq!(
        receiver.open_wire(&json, &rx).unwrap_err().reason(),
        Reason::ReplayDetected
    );
    // The replay row exists in the application schema; a second record attempt reports a duplicate.
    assert!(e.rt.seen(&acme, Channel::B2b, &message_id).unwrap());
    assert!(
        !e.rt
            .record(&acme, Channel::B2b, &message_id, now_ms())
            .unwrap()
    );

    // WebSocket sequences.
    let session = uuid();
    let ws = |seq: u64| WireSendRequest {
        channel: Channel::Ws,
        message_id: None,
        endpoint: None,
        session_id: Some(session.clone()),
        sequence: Some(seq),
        ..req.clone()
    };
    let rx_ws = WireReceiveContext {
        channel: Channel::Ws,
        org_id: bank.clone(),
        endpoint: None,
    };
    let f1 = sender.seal_wire(&ws(1), b"one").unwrap();
    let f2 = sender.seal_wire(&ws(2), b"two").unwrap();
    assert_eq!(*receiver.open_wire(&f2, &rx_ws).unwrap().payload, b"two");
    assert_eq!(
        receiver.open_wire(&f1, &rx_ws).unwrap_err().reason(),
        Reason::SequenceNotIncreasing
    );
    assert_eq!(
        e.rt.last_sequence(&acme, Channel::Ws, &session, 0).unwrap(),
        Some(2)
    );

    // Suspension through the provisioning role (after cache invalidation).
    e.prov
        .set_counterparty_status(&cp_acme, "suspended")
        .unwrap();
    assert!(
        !CounterpartyRepository::find(&*e.rt, &cp_acme)
            .unwrap()
            .unwrap()
            .active
    );
    receiver.invalidate_counterparty(&cp_acme);
    let f3 = sender.seal_wire(&ws(3), b"three").unwrap();
    assert_eq!(
        receiver.open_wire(&f3, &rx_ws).unwrap_err().reason(),
        Reason::KeyStatusNotUsable
    );
}

#[test]
fn concurrent_sequence_advance_accepts_one() {
    let e = require_env!();
    let (sender, session) = (uuid(), uuid());
    let store = e.rt.clone();
    let race = |seq: u64| -> usize {
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let store = store.clone();
                    let (sender, session) = (sender.clone(), session.clone());
                    s.spawn(move || {
                        store
                            .advance_sequence(&sender, Channel::Wt, &session, 7, seq)
                            .unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum()
        })
    };
    // First frame of a stream (row insert) and a later frame (locked row update): one winner each.
    assert_eq!(race(1), 1, "exactly one receiver accepts sequence 1");
    for seq in 2..=20 {
        assert_eq!(race(seq), 1, "exactly one receiver accepts sequence {seq}");
    }
    assert!(
        !store
            .advance_sequence(&sender, Channel::Wt, &session, 7, 6)
            .unwrap()
    );
    assert!(
        store
            .advance_sequence(&sender, Channel::Wt, &session, 8, 1)
            .unwrap(),
        "streams are independent"
    );
}

#[test]
fn mode_c_with_role_separation() {
    let e = require_env!();
    let (org, service, alice) = (uuid(), format!("svc-{}", &uuid()[24..]), uuid());
    e.prov
        .provision(
            &b(&org, "patient-pii", 1),
            &spec("HMAC-SHA512", None, false, true),
        )
        .unwrap();
    e.prov
        .put_field_policy(
            &service,
            "patients",
            "date_of_birth",
            "sensitive",
            "patient-pii",
            true,
            "none",
            None,
            &[],
        )
        .unwrap();
    let app = e.engine(&e.rt, &e.rt_secrets, &service);
    let row = uuid();
    let c = ctx("patients", "date_of_birth", &row);
    let v = app
        .protect_subject_field(&c, b"1990-04-01", &alice, Some(&org))
        .unwrap();
    assert_eq!(
        *e.engine(&e.rt, &e.rt_secrets, &service)
            .open_subject_field(&c, &v, &alice)
            .unwrap(),
        b"1990-04-01"
    );
    let rec = DataSubjectKeyRepository::find(&*e.rt, Some(&org), &alice, "patient-pii")
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            rec.wrapping_key_version,
            rec.wrapped_key.len(),
            rec.wrap_algorithm.as_str()
        ),
        (1, 40, "AES-256-KW")
    );

    // The runtime role may not re-wrap, place holds, or erase (UPDATE/DELETE not granted): a
    // missing grant, reported as such and not as an outage.
    assert_eq!(
        app.set_legal_hold(Some(&org), &alice, "AML retention")
            .unwrap_err()
            .reason(),
        Reason::StoreRefused
    );
    assert_eq!(
        app.erase_data_subject(Some(&org), &alice)
            .unwrap_err()
            .reason(),
        Reason::StoreRefused
    );

    // Rotation: the provisioning role re-wraps under version 2's KEK.
    e.prov
        .provision(
            &b(&org, "patient-pii", 2),
            &spec("HMAC-SHA512", None, false, true),
        )
        .unwrap();
    e.prov
        .set_status(&b(&org, "patient-pii", 1), KeyStatus::VerifyDecryptOnly)
        .unwrap();
    let ops = e.engine(&e.prov_store, &e.prov_secrets, &service);
    assert_eq!(
        ops.rewrap_subject_keys(Some(&org), "patient-pii", 100)
            .unwrap(),
        1
    );
    assert_eq!(
        DataSubjectKeyRepository::find(&*e.rt, Some(&org), &alice, "patient-pii")
            .unwrap()
            .unwrap()
            .wrapping_key_version,
        2
    );
    assert_eq!(
        *e.engine(&e.rt, &e.rt_secrets, &service)
            .open_subject_field(&c, &v, &alice)
            .unwrap(),
        b"1990-04-01"
    );

    // Legal hold and erasure through the erasure-operator role.
    let eraser = e.engine(&e.erase, &e.erase_secrets, &service);
    assert_eq!(
        eraser
            .set_legal_hold(Some(&org), &alice, "AML retention")
            .unwrap(),
        1
    );
    assert_eq!(
        eraser.erase_data_subject(Some(&org), &alice).unwrap(),
        ErasureOutcome::DeferredLegalHold
    );
    assert!(
        DataSubjectKeyRepository::find(&*e.rt, Some(&org), &alice, "patient-pii")
            .unwrap()
            .unwrap()
            .erasure_deferred
    );
    eraser.release_legal_hold(Some(&org), &alice).unwrap();
    assert_eq!(
        eraser.erase_data_subject(Some(&org), &alice).unwrap(),
        ErasureOutcome::Executed { deleted: 1 }
    );
    assert_eq!(
        e.engine(&e.rt, &e.rt_secrets, &service)
            .open_subject_field(&c, &v, &alice)
            .unwrap_err()
            .reason(),
        Reason::KeyNotFound
    );
}

#[test]
fn tampered_public_key_fingerprint_is_rejected() {
    use mysql::prelude::Queryable;
    let e = require_env!();
    let org = uuid();
    e.prov
        .provision(&b(&org, "sig", 1), &spec("ML-DSA-65", None, false, false))
        .unwrap();
    assert!(
        KeyMetadataRepository::signature_key(&*e.rt, &b(&org, "sig", 1))
            .unwrap()
            .unwrap()
            .public_key
            .is_some()
    );
    // An attacker with write access to the metadata swaps the fingerprint (or the referenced key).
    let host = std::env::var("PQCA_TEST_MYSQL_HOST").unwrap();
    let port: u16 = std::env::var("PQCA_TEST_MYSQL_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let pool = config(&host, port, "pqca_prov", "prov-test-only")
        .pool()
        .unwrap();
    pool.get_conn()
        .unwrap()
        .exec_drop(
            "UPDATE security_keys.message_digital_signature_keys SET public_key_fingerprint = ? WHERE org_id = ? AND key_label = ?",
            ("0".repeat(64), &org, "sig"),
        )
        .unwrap();
    assert!(KeyMetadataRepository::signature_key(&*e.rt, &b(&org, "sig", 1)).is_err());
}
