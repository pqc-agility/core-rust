//! Provisioning service against PostgreSQL 19, ported from the MySQL tests: the same requests,
//! refusals, history, audit chain, rotation workflow, and policy evaluation. Set
//! `PQCA_TEST_PG_HOST` and `PQCA_TEST_PG_PORT` (see `tests/conformance.rs`). Tests are serialized
//! because one of them temporarily alters the audit chain.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use std::sync::{Arc, Mutex};

use pqc_agility_core::cbom::CbomOptions;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus};
use pqc_agility_core::engine::{Engine, KeyMetadataRepository, SecretKeyStore, SystemClock};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_postgres::dev::{DevProvisioner, DevSecretStore, DevSecretWriter};
use pqc_agility_store_postgres::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, FieldPolicySpec,
    KeyVersionRequest, PgProvisioning, ProvisioningConfig, ProvisioningError,
};
use pqc_agility_store_postgres::{PgConfig, PgPool, PgStore};

static SERIAL: Mutex<()> = Mutex::new(());
const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

struct Env {
    host: String,
    port: u16,
    chain: Arc<ProviderChain>,
    rt: Arc<PgStore>,
    rt_secrets: Arc<DevSecretStore>,
    prov_pool: PgPool,
    prov_secrets: Arc<DevSecretStore>,
    pol_pool: PgPool,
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

fn config(host: &str, port: u16, user: &str, password: &str) -> PgConfig {
    let mut c = PgConfig::new(host, user, password, ACTOR);
    c.port = port;
    c.app_schema = Some("app_service_example".into());
    c.require_tls = false; // disposable test server
    c
}

/// Runs a count query (one text parameter) on a pool.
fn count_on(pool: &PgPool, sql: &str, param: &str) -> u64 {
    let mut c = pool.get().unwrap();
    let row = c.client().unwrap().query_one(sql, &[&param]).unwrap();
    row.get::<_, i64>(0) as u64
}

fn env() -> Option<Env> {
    let host = std::env::var("PQCA_TEST_PG_HOST").ok()?;
    let port: u16 = std::env::var("PQCA_TEST_PG_PORT").ok()?.parse().ok()?;
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let rt_cfg = config(&host, port, "pqca_rt", "rt-test-only");
    let rt_pool = rt_cfg.pool().unwrap();
    let rt_secrets = Arc::new(DevSecretStore::new(rt_pool.clone(), "security_keys_dev").unwrap());
    let rt = Arc::new(PgStore::with_pool(rt_pool, &rt_cfg, rt_secrets.clone()).unwrap());
    let prov_pool = config(&host, port, "pqca_prov", "prov-test-only")
        .pool()
        .unwrap();
    let prov_secrets =
        Arc::new(DevSecretStore::new(prov_pool.clone(), "security_keys_dev").unwrap());
    let pol_pool = config(&host, port, "pqca_pol", "pol-test-only")
        .pool()
        .unwrap();
    let e = Env {
        host,
        port,
        chain,
        rt,
        rt_secrets,
        prov_pool,
        prov_secrets,
        pol_pool,
    };
    // Every tenant without its own assignment follows NIST_FIPS (assigned once per database).
    let assigned = count_on(
        &e.pol_pool,
        "SELECT COUNT(*) FROM security_keys.crypto_policy_profile_assignments WHERE subject_type = $1",
        "default",
    );
    if assigned == 0 {
        e.policy_admin()
            .assign_profile(
                &AssignmentSubject::Default,
                "NIST_FIPS",
                "2026-01-01",
                &actor(),
            )
            .unwrap();
    }
    Some(e)
}

impl Env {
    fn writer(&self) -> Arc<DevSecretWriter> {
        Arc::new(
            DevSecretWriter::new(
                self.prov_secrets.clone(),
                self.chain.clone(),
                "security_keys_dev",
            )
            .unwrap(),
        )
    }

    fn service(&self, config: ProvisioningConfig) -> PgProvisioning {
        PgProvisioning::new(
            self.prov_pool.clone(),
            "security_keys",
            self.chain.clone(),
            self.writer(),
            config,
        )
        .unwrap()
    }

    /// The service under the policy administration role.
    fn policy_admin(&self) -> PgProvisioning {
        PgProvisioning::new(
            self.pol_pool.clone(),
            "security_keys",
            self.chain.clone(),
            self.writer(),
            ProvisioningConfig::default(),
        )
        .unwrap()
    }

    fn dev(&self) -> PgProvisioning {
        self.service(ProvisioningConfig {
            production: false,
            ..ProvisioningConfig::default()
        })
    }

    fn dev_provisioner(&self) -> DevProvisioner {
        DevProvisioner::new(
            self.prov_pool.clone(),
            "security_keys",
            ACTOR,
            self.prov_secrets.clone(),
            self.chain.clone(),
        )
        .unwrap()
    }

    fn engine(&self, service: &str) -> Engine {
        Engine::new(
            service,
            self.chain.clone(),
            self.rt.clone(),
            self.rt_secrets.clone(),
            self.rt.clone(),
            Arc::new(SystemClock),
            0,
        )
    }

    fn count(&self, sql: &str, param: &str) -> u64 {
        count_on(&self.prov_pool, sql, param)
    }
}

fn actor() -> ActorContext {
    ActorContext {
        actor_id: uuid(),
        request_ref: Some("CHG-1".into()),
        correlation_id: uuid(),
    }
}

fn request(org: &str, label: &str) -> KeyVersionRequest {
    KeyVersionRequest {
        org_id: Some(org.into()),
        key_label: label.into(),
        encryption_algorithm: "AES-256-CTR".into(),
        kem_algorithm: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index_algorithm: Some("HMAC-SHA512".into()),
        subject_kek: false,
    }
}

fn b(org: &str, label: &str, v: u32) -> Binding {
    Binding {
        org_id: Some(org.into()),
        key_label: label.into(),
        key_version: v,
    }
}

macro_rules! require_env {
    () => {
        match env() {
            Some(e) => e,
            None => {
                eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
                return;
            }
        }
    };
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn key_versions_history_audit_and_runtime_use() {
    let _g = serial();
    let e = require_env!();
    let p = e.dev();
    let (org, service, who) = (uuid(), format!("svc-{}", &uuid()[24..]), actor());
    assert_eq!(
        p.add_key_version(&request(&org, "customer-pii"), &who)
            .unwrap(),
        b(&org, "customer-pii", 1)
    );
    p.upsert_field_policy(
        &FieldPolicySpec {
            service_name: service.clone(),
            table_name: "customers".into(),
            column_name: "email".into(),
            classification: "sensitive_searchable".into(),
            key_label: "customer-pii".into(),
            data_subject_scope: false,
            blind_index_mode: "standalone".into(),
            normalization_rule: Some("nfc_trim_lower".into()),
            compound_columns: Vec::new(),
            active: true,
        },
        &who,
    )
    .unwrap();

    // The runtime role uses what provisioning wrote.
    let ctx = FieldContext {
        table: "customers".into(),
        column: "email".into(),
        record_pk: vec![uuid()],
        row_version: None,
    };
    let v1 = e
        .engine(&service)
        .protect_field(&ctx, b"a@example.com", Some(&org))
        .unwrap();

    // Version 2: lock-step in all three tables; version 1 moves to verify_decrypt_only.
    assert_eq!(
        p.add_key_version(&request(&org, "customer-pii"), &who)
            .unwrap()
            .key_version,
        2
    );
    assert_eq!(
        e.rt.current_version(Some(&org), "customer-pii").unwrap(),
        Some(2)
    );
    assert_eq!(
        e.rt.encryption_key(&b(&org, "customer-pii", 1))
            .unwrap()
            .unwrap()
            .status,
        KeyStatus::VerifyDecryptOnly
    );
    assert_eq!(
        e.rt.blind_index_key(&b(&org, "customer-pii", 1))
            .unwrap()
            .unwrap()
            .status,
        KeyStatus::VerifyDecryptOnly
    );
    let engine = e.engine(&service);
    assert!(engine.open_field(&ctx, &v1).is_ok());
    assert_eq!(
        engine
            .protect_field(&ctx, b"a@example.com", Some(&org))
            .unwrap()
            .binding
            .key_version,
        2
    );

    // History: per key table, two inserts plus the update of version 1; audit events link to it.
    for table in [
        "message_encryption_keys",
        "message_digital_signature_keys",
        "message_blind_index_keys",
    ] {
        let sql = format!(
            "SELECT COUNT(*) FROM security_keys.{table}_history h WHERE h.org_id = $1::text::uuid AND h.audit_event_id IS NOT NULL"
        );
        assert_eq!(e.count(&sql, &org), 3, "{table}");
    }
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.key_lifecycle_audit_log WHERE org_id = $1::text::uuid",
            &org
        ),
        3,
        "two key_version_added events and one status_changed event"
    );
    assert!(p.verify_audit_chain().unwrap() >= 4);
}

#[test]
fn status_transitions_and_destruction() {
    let _g = serial();
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    let p = e.dev();
    p.add_key_version(&request(&org, "docs"), &who).unwrap();
    let v1 = b(&org, "docs", 1);
    let refuse = |r: Result<(), ProvisioningError>| {
        assert!(matches!(r, Err(ProvisioningError::Transition(_))), "{r:?}")
    };
    refuse(p.change_key_status(&v1, KeyStatus::Disabled, "skip", &who));
    refuse(p.change_key_status(&v1, KeyStatus::Destroyed, "skip", &who));
    assert_eq!(
        p.change_key_status(&v1, KeyStatus::Active, "", &who),
        Err(ProvisioningError::Invalid("reason"))
    );
    p.change_key_status(&v1, KeyStatus::VerifyDecryptOnly, "retire", &who)
        .unwrap();
    p.change_key_status(&v1, KeyStatus::Disabled, "retire", &who)
        .unwrap();
    // Destruction is off by default.
    refuse(p.change_key_status(&v1, KeyStatus::Destroyed, "erase", &who));

    // With allow_key_destruction, disabled -> destroyed removes the material from the secret store.
    let secret_ref =
        e.rt.encryption_key(&v1)
            .unwrap()
            .unwrap()
            .secret_key_ref
            .unwrap();
    assert!(e.rt_secrets.load(&secret_ref).is_ok());
    let destroyer = e.service(ProvisioningConfig {
        allow_key_destruction: true,
        production: false,
        ..ProvisioningConfig::default()
    });
    destroyer
        .change_key_status(&v1, KeyStatus::Destroyed, "tenant offboarding", &who)
        .unwrap();
    assert_eq!(
        e.rt.encryption_key(&v1).unwrap().unwrap().status,
        KeyStatus::Destroyed
    );
    assert!(e.rt_secrets.load(&secret_ref).is_err(), "material deleted");
    refuse(destroyer.change_key_status(&v1, KeyStatus::CompromisedRevoked, "late", &who));

    // Compromise is allowed from any live state.
    p.add_key_version(&request(&org, "docs"), &who).unwrap();
    p.change_key_status(
        &b(&org, "docs", 2),
        KeyStatus::CompromisedRevoked,
        "leaked",
        &who,
    )
    .unwrap();
    assert!(p.verify_audit_chain().is_ok());
}

#[test]
fn requests_are_validated() {
    let _g = serial();
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    // The production profile refuses the development secret store.
    let prod = e.service(ProvisioningConfig::default());
    assert!(matches!(
        prod.add_key_version(&request(&org, "x"), &who),
        Err(ProvisioningError::Invalid(_))
    ));
    let p = e.dev();
    let bad = |f: &dyn Fn(&mut KeyVersionRequest)| {
        let mut r = request(&org, "y");
        f(&mut r);
        p.add_key_version(&r, &who)
    };
    assert!(matches!(
        bad(&|r| r.encryption_algorithm = "HMAC-SHA512".into()),
        Err(ProvisioningError::Algorithm(_))
    ));
    assert!(matches!(
        bad(&|r| r.ds_algorithm = "NOT-AN-ALGORITHM".into()),
        Err(ProvisioningError::Algorithm(_))
    ));
    assert!(
        matches!(
            bad(&|r| r.ds_algorithm = "Ed25519".into()),
            Err(ProvisioningError::Algorithm(_))
        ),
        "classical alone"
    );
    assert!(matches!(
        bad(&|r| r.key_label = "Bad Label".into()),
        Err(ProvisioningError::Invalid(_))
    ));
    assert!(matches!(
        bad(&|r| {
            r.kem_algorithm = Some("ML-KEM-768".into());
            r.subject_kek = true;
        }),
        Err(ProvisioningError::Invalid(_))
    ));
    let nobody = ActorContext {
        actor_id: "admin".into(),
        ..who.clone()
    };
    assert!(matches!(
        p.add_key_version(&request(&org, "y"), &nobody),
        Err(ProvisioningError::Invalid("actor_id"))
    ));
    // Nothing was written for the refused requests.
    assert_eq!(e.rt.current_version(Some(&org), "y").unwrap(), None);
}

#[test]
fn rotation_requires_a_second_person() {
    let _g = serial();
    let e = require_env!();
    let p = e.dev();
    let (org, planner, approver) = (uuid(), actor(), actor());
    p.add_key_version(&request(&org, "ledger"), &planner)
        .unwrap();
    p.add_key_version(&request(&org, "ledger"), &planner)
        .unwrap();
    let job = p
        .plan_rotation(
            Some(&org),
            "ledger",
            1,
            2,
            "replica://ro-1",
            "postgresql://target",
            &planner,
        )
        .unwrap();
    assert_eq!(
        p.start_rotation(&job, &approver),
        Err(ProvisioningError::Transition(
            "rotation job is not in a state that allows this step"
        ))
    );
    assert_eq!(
        p.approve_rotation(&job, &planner),
        Err(ProvisioningError::SameActor)
    );
    p.approve_rotation(&job, &approver).unwrap();
    p.start_rotation(&job, &planner).unwrap();
    assert!(
        p.cut_over(&job, "early", &planner).is_err(),
        "no cutover before validation"
    );
    p.record_validation(
        &job,
        "row_count",
        Some("customers"),
        Some("1000"),
        Some("1000"),
        true,
        &planner,
    )
    .unwrap();
    p.record_validation(
        &job,
        "signature_verification",
        Some("customers"),
        None,
        None,
        true,
        &planner,
    )
    .unwrap();
    assert!(p.complete_validation(&job, &planner).unwrap());
    p.cut_over(&job, "validated cutover", &planner).unwrap();
    assert_eq!(
        e.rt.encryption_key(&b(&org, "ledger", 1))
            .unwrap()
            .unwrap()
            .status,
        KeyStatus::Disabled
    );
    assert_eq!(
        e.count("SELECT COUNT(*) FROM security_keys.rotation_jobs WHERE rotation_job_id = $1::text::uuid AND approved_by_sm_memb_id = triggered_by_sm_memb_id", &job),
        0
    );
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.rotation_jobs_history WHERE rotation_job_id = $1::text::uuid",
            &job
        ),
        6
    );

    // A failed check fails the job.
    p.add_key_version(&request(&org, "ledger"), &planner)
        .unwrap();
    let job2 = p
        .plan_rotation(
            Some(&org),
            "ledger",
            2,
            3,
            "replica://ro-1",
            "postgresql://target",
            &planner,
        )
        .unwrap();
    p.approve_rotation(&job2, &approver).unwrap();
    p.start_rotation(&job2, &planner).unwrap();
    p.record_validation(
        &job2,
        "plaintext_hash_comparison",
        Some("customers"),
        Some("abc"),
        Some("abd"),
        false,
        &planner,
    )
    .unwrap();
    assert!(!p.complete_validation(&job2, &planner).unwrap());
    assert!(p.cut_over(&job2, "no", &planner).is_err());
}

#[test]
fn counterparties_and_tampered_audit_chain() {
    let _g = serial();
    let e = require_env!();
    let p = e.dev();
    let (org, partner, who) = (uuid(), uuid(), actor());
    let cp = p
        .register_counterparty(Some(&org), &partner, "Partner Bank", &who)
        .unwrap();
    let kem = AwsLcProvider::new()
        .unwrap()
        .generate_key("ML-KEM-768")
        .unwrap()
        .public;
    let sig = AwsLcProvider::new()
        .unwrap()
        .generate_key("ML-DSA-65")
        .unwrap()
        .public;
    p.import_counterparty_keys(
        &CounterpartyKeyImport {
            counterparty_id: cp.clone(),
            key_label: "partner-inbound".into(),
            key_version: 1,
            encryption: Some(("AES-256-CTR".into(), "ML-KEM-768".into(), kem.clone())),
            signature: Some(("ML-DSA-65".into(), sig)),
        },
        &who,
    )
    .unwrap();
    use pqc_agility_core::engine::CounterpartyRepository;
    let rec = CounterpartyRepository::encryption_key(&*e.rt, &cp, "partner-inbound", 1)
        .unwrap()
        .unwrap();
    assert_eq!(
        (rec.public_key.unwrap(), rec.binding.org_id.unwrap()),
        (kem, partner.clone())
    );
    p.set_counterparty_status(&cp, "offboarded", "contract ended", &who)
        .unwrap();
    assert!(matches!(
        p.set_counterparty_status(&cp, "active", "undo", &who),
        Err(ProvisioningError::Transition(_))
    ));
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.counterparties_history WHERE counterparty_id = $1::text::uuid",
            &cp
        ),
        2
    );

    // Altering any stored event breaks verification; restoring it repairs the chain.
    let before = p.verify_audit_chain().unwrap();
    let tamper = config(&e.host, e.port, "pqca_tamper", "tamper-test-only")
        .pool()
        .unwrap();
    let mut conn = tamper.get().unwrap();
    let c = conn.client().unwrap();
    let id: String = c
        .query_one(
            "SELECT audit_event_id::text FROM security_keys.key_lifecycle_audit_log WHERE target_id = $1::text::uuid AND new_value = 'offboarded'",
            &[&cp],
        )
        .unwrap()
        .get(0);
    let set = |c: &mut postgres::Client, sql: &str| {
        c.execute(sql, &[&id]).unwrap();
    };
    set(
        c,
        "UPDATE security_keys.key_lifecycle_audit_log SET new_value = 'active' WHERE audit_event_id = $1::text::uuid",
    );
    assert!(
        matches!(p.verify_audit_chain(), Err(ProvisioningError::Store(m)) if m.message().contains("altered"))
    );
    set(
        c,
        "UPDATE security_keys.key_lifecycle_audit_log SET new_value = 'offboarded' WHERE audit_event_id = $1::text::uuid",
    );
    assert_eq!(p.verify_audit_chain().unwrap(), before);

    // The details are hashed in canonical form: PostgreSQL's jsonb normalization verifies, but a
    // changed value inside the JSON does not.
    set(
        c,
        "UPDATE security_keys.key_lifecycle_audit_log SET details_json = jsonb_set(details_json, '{reason}', '\"forged\"') WHERE audit_event_id = $1::text::uuid",
    );
    assert!(
        matches!(p.verify_audit_chain(), Err(ProvisioningError::Store(m)) if m.message().contains("altered"))
    );
    set(
        c,
        "UPDATE security_keys.key_lifecycle_audit_log SET details_json = jsonb_set(details_json, '{reason}', '\"contract ended\"') WHERE audit_event_id = $1::text::uuid",
    );
    assert_eq!(p.verify_audit_chain().unwrap(), before);
}

#[test]
fn policy_profiles_govern_new_keys_and_evaluation() {
    let _g = serial();
    let e = require_env!();
    let (org, who, approver) = (uuid(), actor(), actor());
    let admin = e.policy_admin();
    let p = e.dev();

    // The tenant follows EU_BSI_HYBRID: standalone ML-KEM-768 is refused, the hybrid accepted.
    admin
        .assign_profile(
            &AssignmentSubject::Tenant(org.clone()),
            "EU_BSI_HYBRID",
            "2026-01-01",
            &who,
        )
        .unwrap();
    let mut req = request(&org, "eu-ingest");
    req.kem_algorithm = Some("ML-KEM-768".into());
    req.ds_algorithm = "MLDSA65-Ed25519-SHA512".into();
    let refused = p.add_key_version(&req, &who);
    assert!(
        matches!(&refused, Err(ProvisioningError::Policy(m)) if m.contains("ML-KEM-768")),
        "{refused:?}"
    );
    req.kem_algorithm = Some("X25519MLKEM768".into());
    assert_eq!(p.add_key_version(&req, &who).unwrap().key_version, 1);

    // A key created outside the policy check (development provisioner, Ed25519) under the default
    // profile: the evaluator proposes actions once and flags the rows written without history.
    let legacy = uuid();
    let spec = pqc_agility_core::memory::KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "Ed25519".into(),
        blind_index: None,
        subject_kek: false,
    };
    e.dev_provisioner()
        .provision(&b(&legacy, "legacy-sig", 1), &spec)
        .unwrap();
    let today = "2026-12-19";
    let first = admin.evaluate_policy(today, &who).unwrap();
    assert!(first.proposed > 0 && first.out_of_band > 0, "{first:?}");
    let other = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'legacy-sig' AND finding_type = 'other'";
    let due = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'legacy-sig' AND finding_type = 'milestone_due' AND internal_due_date = DATE '2029-07-01'";
    assert_eq!((e.count(other, &legacy), e.count(due, &legacy)), (1, 1));
    let mek_id: String = {
        let mut c = e.pol_pool.get().unwrap();
        c.client()
            .unwrap()
            .query_one(
                "SELECT mek_id::text FROM security_keys.message_encryption_keys WHERE org_id = $1::text::uuid AND key_label = 'legacy-sig'",
                &[&legacy],
            )
            .unwrap()
            .get(0)
    };
    let oob = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'out_of_band_change' AND description LIKE '%' || $1 || '%'";
    assert_eq!(e.count(oob, &mek_id), 1);
    // A second run does not repeat open findings.
    admin.evaluate_policy(today, &who).unwrap();
    assert_eq!((e.count(other, &legacy), e.count(oob, &mek_id)), (1, 1));
    // In 2031 the key is no longer permitted.
    admin.evaluate_policy("2031-06-01", &who).unwrap();
    let not_permitted = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'legacy-sig' AND finding_type = 'algorithm_not_permitted'";
    assert_eq!(e.count(not_permitted, &legacy), 1);

    // The action workflow, with history.
    let action: String = {
        let mut c = e.pol_pool.get().unwrap();
        c.client()
            .unwrap()
            .query_one(
                "SELECT action_id::text FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'legacy-sig' AND finding_type = 'other'",
                &[&legacy],
            )
            .unwrap()
            .get(0)
    };
    admin
        .set_action_state(&action, "approved", "rotate to ML-DSA-65", &approver)
        .unwrap();
    assert!(matches!(
        admin.set_action_state(&action, "proposed", "undo", &who),
        Err(ProvisioningError::Transition(_))
    ));
    admin
        .set_action_state(&action, "done", "version 2 provisioned", &who)
        .unwrap();
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.crypto_transition_actions_history WHERE action_id = $1::text::uuid",
            &action
        ),
        3
    );
    assert!(admin.verify_audit_chain().is_ok());
}

/// Open actions can be listed without SQL, and once a rotation has cut over, the next
/// evaluation closes the actions about the old key version.
#[test]
fn actions_are_listed_and_closed_after_a_cut_over() {
    let _g = serial();
    let e = require_env!();
    let (org, planner, approver) = (uuid(), actor(), actor());
    let admin = e.policy_admin();
    let p = e.dev();
    p.add_key_version(&request(&org, "pre-hybrid"), &planner)
        .unwrap();
    // The tenant then follows a profile that asks for hybrids: version 1 draws findings.
    admin
        .assign_profile(
            &AssignmentSubject::Tenant(org.clone()),
            "EU_BSI_HYBRID",
            "2026-01-01",
            &planner,
        )
        .unwrap();
    let report = admin.evaluate_policy("2026-12-25", &planner).unwrap();
    assert_eq!(report.closed, 0);
    let mine = ActionFilter {
        org_id: Some(org.clone()),
        key_label: Some("pre-hybrid".into()),
        ..ActionFilter::default()
    };
    let open = p.list_actions(&mine).unwrap();
    assert!(!open.is_empty(), "{report:?}");
    assert!(open.iter().all(|a| a.key_version == Some(1)
        && a.state == "proposed"
        && a.org_id.as_deref() == Some(org.as_str())));
    // Paging: one at a time, in creation order.
    let first = p
        .list_actions(&ActionFilter {
            limit: 1,
            ..mine.clone()
        })
        .unwrap();
    assert_eq!(first, open[..1]);
    let rest = p
        .list_actions(&ActionFilter {
            after: Some(first[0].action_id.clone()),
            ..mine.clone()
        })
        .unwrap();
    assert_eq!(rest, open[1..]);
    // An operator takes one on.
    admin
        .set_action_state(
            &open[0].action_id,
            "approved",
            "rotate to a hybrid",
            &approver,
        )
        .unwrap();

    // The rotation to a hybrid version 2.
    let mut hybrid = request(&org, "pre-hybrid");
    hybrid.kem_algorithm = Some("X25519MLKEM768".into());
    hybrid.ds_algorithm = "MLDSA65-Ed25519-SHA512".into();
    p.add_key_version(&hybrid, &planner).unwrap();
    let job = p
        .plan_rotation(
            Some(&org),
            "pre-hybrid",
            1,
            2,
            "replica://ro-1",
            "postgresql://target",
            &planner,
        )
        .unwrap();
    p.approve_rotation(&job, &approver).unwrap();
    p.start_rotation(&job, &planner).unwrap();
    for check in ["row_count", "signature_verification"] {
        p.record_validation(&job, check, Some("customers"), None, None, true, &planner)
            .unwrap();
    }
    assert!(p.complete_validation(&job, &planner).unwrap());
    p.cut_over(&job, "validated cutover", &planner).unwrap();
    // The cut-over itself leaves the actions alone (the provisioning role cannot change them).
    assert_eq!(p.list_actions(&mine).unwrap().len(), open.len());

    let report = admin.evaluate_policy("2026-12-25", &planner).unwrap();
    assert_eq!(report.closed, open.len() as u64, "{report:?}");
    let still_open = p.list_actions(&mine).unwrap();
    assert!(
        still_open.iter().all(|a| a.key_version != Some(1)),
        "{still_open:?}"
    );
    let done = p
        .list_actions(&ActionFilter {
            states: vec!["done".into()],
            ..mine.clone()
        })
        .unwrap();
    assert_eq!(done.len(), open.len());
    assert!(
        done.iter()
            .all(|a| a.state_reason.as_deref() == Some("cut over to version 2"))
    );
    // Each closed action has its own history row and audit event; the chain still verifies.
    for a in &done {
        assert!(e.count("SELECT COUNT(*) FROM security_keys.crypto_transition_actions_history WHERE action_id = $1::text::uuid", &a.action_id) >= 2);
    }
    assert_eq!(
        admin
            .evaluate_policy("2026-12-25", &planner)
            .unwrap()
            .closed,
        0
    );
    assert!(admin.verify_audit_chain().is_ok());

    // Filters are checked.
    for bad in [
        ActionFilter {
            limit: 0,
            ..ActionFilter::default()
        },
        ActionFilter {
            limit: 501,
            ..ActionFilter::default()
        },
        ActionFilter {
            states: vec!["closed".into()],
            ..ActionFilter::default()
        },
        ActionFilter {
            org_id: Some("x'".into()),
            ..ActionFilter::default()
        },
        ActionFilter {
            after: Some("not-a-uuid".into()),
            ..ActionFilter::default()
        },
    ] {
        assert!(
            matches!(p.list_actions(&bad), Err(ProvisioningError::Invalid(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn validated_module_findings_from_the_provider_inventory() {
    let _g = serial();
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    let admin = e.policy_admin();
    admin
        .assign_profile(
            &AssignmentSubject::Tenant(org.clone()),
            "NIST_FIPS",
            "2026-01-01",
            &who,
        )
        .unwrap();
    e.dev()
        .add_key_version(&request(&org, "fips-data"), &who)
        .unwrap();

    // A node whose provider is not a validated module (aws-lc-rs without its FIPS feature).
    let report = e.chain.check(&["AES-256-CTR", "ML-DSA-65", "HMAC-SHA512"]);
    assert!(report.is_complete());
    let service = format!("payments-{}", &uuid()[24..]);
    assert_eq!(
        e.rt.record_inventory(&e.chain, &report, &service, "pod-1", "Rust 1.94")
            .unwrap(),
        1
    );
    // The inventory timestamps are UTC; evaluate as of the server's UTC date.
    let today: String = {
        let mut c = e.pol_pool.get().unwrap();
        c.client()
            .unwrap()
            .query_one("SELECT ((now() AT TIME ZONE 'UTC')::date)::text", &[])
            .unwrap()
            .get(0)
    };
    let r = admin.evaluate_policy(&today, &who).unwrap();
    assert!(r.inventory_observations >= 1, "{r:?}");
    let deployment = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'validated_module_required' \
                      AND org_id IS NULL AND severity = 'violation' AND description LIKE 'service ' || $1 || ' serves %'";
    let keys = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'validated_module_required' \
                AND org_id = $1::text::uuid AND key_label = 'fips-data'";
    // Once per profile, although the tenant and the default both follow NIST_FIPS.
    assert_eq!(e.count(deployment, &service), 1);
    // AES-256-CTR, ML-DSA-65, and HMAC-SHA512 of the tenant's key: no validated module serves them.
    assert_eq!(e.count(keys, &org), 3);
    // A second run does not repeat open findings.
    admin.evaluate_policy(&today, &who).unwrap();
    assert_eq!((e.count(deployment, &service), e.count(keys, &org)), (1, 3));
}

#[test]
fn minimum_security_category_governs_new_keys_and_evaluation() {
    let _g = serial();
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    let admin = e.policy_admin();
    let p = e.dev();

    // A tenant profile with minimum category 5, following NIST IR 8547 and FIPS 204 and enabling
    // ML-DSA-65 (Category 3) and ML-DSA-87 (Category 5).
    let name = format!("CAT5_{}", &uuid()[..8]).to_uppercase();
    let profile_id = uuid();
    {
        let mut conn = e.pol_pool.get().unwrap();
        let c = conn.client().unwrap();
        c.execute(
            "INSERT INTO security_keys.crypto_policy_profiles (profile_id, profile_name, minimum_security_category, created_datetime, \
             created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2, 5, now() AT TIME ZONE 'UTC', 0, $3::text::uuid)",
            &[&profile_id, &name, &who.actor_id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO security_keys.crypto_policy_profile_publications (profile_id, publication_id, created_datetime, created_by_sm_memb_id) \
             SELECT $1::text::uuid, publication_id, now() AT TIME ZONE 'UTC', $2::text::uuid FROM security_keys.policy_publications \
             WHERE short_ref IN ('NIST IR 8547', 'FIPS 204')",
            &[&profile_id, &who.actor_id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO security_keys.crypto_policy_profile_algorithm_settings (profile_id, algorithm_id, enabled, last_updated_datetime, \
             last_updated_datetime_epoch, last_updated_by_sm_memb_id) SELECT $1::text::uuid, algorithm_id, TRUE, now() AT TIME ZONE 'UTC', \
             0, $2::text::uuid FROM security_keys.crypto_algorithm_registry \
             WHERE algorithm_name IN ('AES-256-CTR', 'ML-DSA-65', 'ML-DSA-87', 'HMAC-SHA512')",
            &[&profile_id, &who.actor_id],
        )
        .unwrap();
    }
    admin
        .assign_profile(
            &AssignmentSubject::Tenant(org.clone()),
            &name,
            "2026-01-01",
            &who,
        )
        .unwrap();

    // ML-DSA-65 is refused for its category; ML-DSA-87 is accepted.
    let mut req = request(&org, "cat5-records");
    let refused = p.add_key_version(&req, &who);
    assert!(
        matches!(&refused, Err(ProvisioningError::Policy(m)) if m.contains("ML-DSA-65") && m.contains("category 3")),
        "{refused:?}"
    );
    req.ds_algorithm = "ML-DSA-87".into();
    assert_eq!(p.add_key_version(&req, &who).unwrap().key_version, 1);

    // A Category 3 key created outside the check is reported, and so is the enabled ML-DSA-65.
    let spec = pqc_agility_core::memory::KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index: None,
        subject_kek: false,
    };
    e.dev_provisioner()
        .provision(&b(&org, "cat3-legacy", 1), &spec)
        .unwrap();
    admin.evaluate_policy("2026-12-20", &who).unwrap();
    let key = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'cat3-legacy' AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(key, &org), 1);
    let enabled = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE profile_id = $1::text::uuid AND key_label IS NULL AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(enabled, &profile_id), 1);
    let none = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = $1::text::uuid AND key_label = 'cat5-records' AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(none, &org), 0);
}

/// The live CBOM reflects the stored keys. With `PQCA_CBOM_OUT_DIR` set, the document is also
/// written there, for validation against the CycloneDX schema.
#[test]
fn live_cbom_shows_the_current_keys_and_modules() {
    let _g = serial();
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    let label = format!("cbom-{}", &uuid()[24..]);
    let p = e.dev();
    let mut r = request(&org, &label);
    r.kem_algorithm = Some("X25519MLKEM768".into());
    p.add_key_version(&r, &who).unwrap();
    r.kem_algorithm = None;
    r.subject_kek = true;
    p.add_key_version(&r, &who).unwrap();
    let report = e.chain.check(&["AES-256-CTR", "ML-DSA-65", "HMAC-SHA512"]);
    let service = format!("cbom-{}", &uuid()[24..]);
    e.rt.record_inventory(&e.chain, &report, &service, "cbom-pod", "Rust")
        .unwrap();

    let json = p.export_cbom(CbomOptions::default()).unwrap();
    if let Ok(dir) = std::env::var("PQCA_CBOM_OUT_DIR") {
        std::fs::write(std::path::Path::new(&dir).join("live-cbom.json"), &json).unwrap();
    }
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    let find = |name: &str| {
        doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} is missing"))
    };
    let material =
        |name: &str| find(name)["cryptoProperties"]["relatedCryptoMaterialProperties"].clone();
    let old = material(&format!("{label} v1 (encryption)"));
    assert_eq!(old["type"], "private-key");
    assert_eq!(old["state"], "deactivated");
    assert_eq!(old["algorithmRef"], "crypto/algorithm/X25519MLKEM768");
    let new = material(&format!("{label} v2 (encryption)"));
    assert_eq!(
        (&new["type"], &new["state"]),
        (&"secret-key".into(), &"active".into())
    );
    assert!(new["creationDate"].as_str().unwrap().ends_with('Z'));
    for purpose in ["subject-key-wrap", "authentication", "blind-index"] {
        assert_eq!(
            material(&format!("{label} v2 ({purpose})"))["state"],
            "active"
        );
    }
    find(&service);
    // No secret-store reference, tenant, or node name; tenants appear on request.
    const REFS: &str = "SELECT secret_key_ref FROM security_keys.message_encryption_keys WHERE org_id = $1::text::uuid AND secret_key_ref IS NOT NULL \
        UNION ALL SELECT subject_kek_ref FROM security_keys.message_encryption_keys WHERE org_id = $1::text::uuid AND subject_kek_ref IS NOT NULL \
        UNION ALL SELECT signing_key_ref FROM security_keys.message_digital_signature_keys WHERE org_id = $1::text::uuid AND signing_key_ref IS NOT NULL \
        UNION ALL SELECT bi_key_ref FROM security_keys.message_blind_index_keys WHERE org_id = $1::text::uuid AND bi_key_ref IS NOT NULL";
    let refs: Vec<String> = {
        let mut c = e.pol_pool.get().unwrap();
        c.client()
            .unwrap()
            .query(REFS, &[&org])
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect()
    };
    assert!(refs.len() >= 4, "{refs:?}");
    for hidden in refs.iter().map(String::as_str).chain(["cbom-pod", &org]) {
        assert!(!json.contains(hidden), "{hidden}");
    }
    let all = CbomOptions {
        include_tenants: true,
        include_nodes: true,
    };
    // The policy administration role can export too.
    let full = e.policy_admin().export_cbom(all).unwrap();
    assert!(full.contains(&org) && full.contains("cbom-pod"));
}

/// The attacker's rebuild: changes `new_value` of the last event, recomputes its `row_hash`, and
/// moves the chain head, so the hash chain alone still verifies. Returns the old
/// (`new_value`, `row_hash`) for the restore.
fn rebuild_last_event(
    c: &mut postgres::Client,
    new_value: Option<&str>,
) -> (Option<String>, String) {
    use pqc_agility_core::audit::{AuditEvent, canonical_details_from_str};
    let r = c
        .query_one(
            "SELECT l.audit_event_id::text, l.event_type, l.org_id::text, l.key_label, l.key_version, l.target_table, \
             l.target_id::text, l.old_value, l.new_value, l.request_ref, l.details_json::text, l.actor_sm_memb_id::text, \
             l.event_datetime_epoch, l.prev_row_hash::text, l.row_hash::text FROM security_keys.key_lifecycle_audit_log l \
             JOIN security_keys.audit_chain_head h ON h.last_row_hash = l.row_hash",
            &[],
        )
        .unwrap();
    let f: Vec<Option<String>> = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11]
        .iter()
        .map(|&i| r.get::<_, Option<String>>(i))
        .collect();
    let s = |i: usize| {
        f[[1, 2, 3, 5, 6, 7, 8, 9, 10, 11]
            .iter()
            .position(|&x| x == i)
            .unwrap()]
        .as_deref()
    };
    let id: String = r.get(0);
    let details = s(10).map(|d| canonical_details_from_str(d).unwrap());
    let prev = pqc_agility_core::provisioning::unhex32(&r.get::<_, String>(13)).unwrap();
    let event = AuditEvent {
        audit_event_id: &id,
        event_type: s(1).unwrap(),
        org_id: s(2),
        key_label: s(3),
        key_version: r
            .get::<_, Option<i64>>(4)
            .map(|v| u32::try_from(v).unwrap()),
        target_table: s(5),
        target_id: s(6),
        old_value: s(7),
        new_value,
        request_ref: s(9),
        details_json: details.as_deref(),
        actor: s(11).unwrap(),
        event_datetime_epoch: u64::try_from(r.get::<_, i64>(12)).unwrap(),
    };
    let hash = pqc_agility_core::provisioning::hex(&event.row_hash(&prev).unwrap());
    let old = (s(8).map(str::to_owned), r.get::<_, String>(14));
    c.execute(
        "UPDATE security_keys.key_lifecycle_audit_log SET new_value = $1, row_hash = $2 WHERE audit_event_id = $3::text::uuid",
        &[&new_value, &hash, &id],
    )
    .unwrap();
    c.execute(
        "UPDATE security_keys.audit_chain_head SET last_row_hash = $1 WHERE chain_name = 'key_lifecycle_audit_log'",
        &[&hash],
    )
    .unwrap();
    old
}

#[test]
fn signed_checkpoints_detect_a_rebuilt_chain() {
    use std::collections::HashMap;

    use pqc_agility_core::checkpoint::{AuditCheckpoint, CheckpointSigner, KeyFileSigner};
    let _g = serial();
    let e = require_env!();
    let (p, admin) = (e.dev(), e.policy_admin());
    let org = uuid();
    p.register_counterparty(Some(&org), &uuid(), "Checkpoint Bank", &actor())
        .unwrap();
    let (signer, _file) = KeyFileSigner::generate(e.chain.clone()).unwrap();
    let trusted = HashMap::from([(signer.key_id().to_owned(), signer.public_key().unwrap())]);

    // The policy administration role writes the checkpoint; the provisioning role cannot.
    assert!(p.write_checkpoint(&signer).is_err());
    let cp = admin.write_checkpoint(&signer).unwrap();
    assert!(cp.last_audit_event_id.is_some() && cp.event_count >= 1);
    let copy = AuditCheckpoint::from_json(&cp.to_json()).unwrap(); // kept outside the database
    assert_eq!(copy, cp);
    assert!(admin.checkpoints().unwrap().contains(&cp));
    assert_eq!(
        admin
            .verify_audit_chain_with(std::slice::from_ref(&copy), &trusted)
            .unwrap(),
        cp.event_count
    );

    // Untrusted keys and forged signatures are refused.
    assert!(
        admin
            .verify_audit_chain_with(std::slice::from_ref(&copy), &HashMap::new())
            .is_err()
    );
    let (other, _) = KeyFileSigner::generate(e.chain.clone()).unwrap();
    let mut forged = pqc_agility_core::checkpoint::sign_checkpoint(
        &other,
        pqc_agility_core::checkpoint::CheckpointHead {
            checkpoint_id: uuid(),
            event_count: cp.event_count,
            last_row_hash: cp.last_row_hash,
            last_audit_event_id: cp.last_audit_event_id.clone(),
            created_epoch_ms: cp.created_epoch_ms,
        },
    )
    .unwrap();
    forged.signer_key_id = signer.key_id().to_owned();
    assert!(admin.verify_audit_chain_with(&[forged], &trusted).is_err());

    // An attacker with write access rebuilds the chain after changing the last event: the hash
    // chain alone still verifies, the checkpoint does not.
    let tamper = config(&e.host, e.port, "pqca_tamper", "tamper-test-only")
        .pool()
        .unwrap();
    let mut conn = tamper.get().unwrap();
    let c = conn.client().unwrap();
    let (old_value, old_hash) = rebuild_last_event(c, Some("forged"));
    let rebuilt = admin.verify_audit_chain();
    let checked = admin.verify_audit_chain_with(std::slice::from_ref(&copy), &trusted);
    // ... and deletes the stored checkpoint: only the external copy still catches it.
    c.execute(
        "DELETE FROM security_keys.audit_checkpoints WHERE checkpoint_id = $1::text::uuid",
        &[&cp.checkpoint_id],
    )
    .unwrap();
    let stored_only = admin.verify_audit_chain_with(&admin.checkpoints().unwrap(), &trusted);
    let external = admin.verify_audit_chain_with(std::slice::from_ref(&copy), &trusted);
    // Restore before asserting, so a failure leaves the shared database consistent.
    let (restored_value, _) = rebuild_last_event(c, old_value.as_deref());
    assert_eq!(restored_value.as_deref(), Some("forged"));
    let restored_hash: String = c
        .query_one(
            "SELECT last_row_hash::text FROM security_keys.audit_chain_head WHERE chain_name = 'key_lifecycle_audit_log'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(restored_hash, old_hash);
    assert!(
        rebuilt.is_ok(),
        "the hash chain alone does not detect a rebuild"
    );
    assert!(
        matches!(checked, Err(ProvisioningError::Store(m)) if m.message().contains("differs from checkpoint"))
    );
    assert!(
        stored_only.is_ok(),
        "with the row deleted, the database has nothing to check"
    );
    assert!(external.is_err(), "the external copy catches it");
    assert_eq!(
        admin.verify_audit_chain_with(&[copy], &trusted).unwrap(),
        cp.event_count
    );
}
