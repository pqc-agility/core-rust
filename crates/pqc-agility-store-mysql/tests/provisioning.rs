//! Provisioning service against MySQL 8.4 (see `tests/mysql.rs` for the environment). Tests are
//! serialized because one of them temporarily alters the audit chain.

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
    clippy::cast_possible_truncation
)]

use std::sync::{Arc, Mutex};

use mysql::prelude::Queryable;
use pqc_agility_core::cbom::CbomOptions;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus};
use pqc_agility_core::engine::{Engine, KeyMetadataRepository, SecretKeyStore, SystemClock};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_mysql::dev::{DevSecretStore, DevSecretWriter};
use pqc_agility_store_mysql::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, FieldPolicySpec,
    KeyVersionRequest, MySqlProvisioning, ProvisioningConfig, ProvisioningError,
};
use pqc_agility_store_mysql::{MySqlConfig, MySqlStore};

static SERIAL: Mutex<()> = Mutex::new(());

struct Env {
    host: String,
    port: u16,
    chain: Arc<ProviderChain>,
    rt: Arc<MySqlStore>,
    rt_secrets: Arc<DevSecretStore>,
    prov_pool: pqc_agility_store_mysql::MySqlPool,
    prov_secrets: Arc<DevSecretStore>,
    pol_pool: pqc_agility_store_mysql::MySqlPool,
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

fn config(host: &str, port: u16, user: &str, password: &str) -> MySqlConfig {
    let mut c = MySqlConfig::new(host, user, password, "0190f1a2-0000-7000-8000-000000000001");
    c.port = port;
    c.app_schema = Some("app_service_example".into());
    c.require_tls = false; // disposable test server
    c
}

fn env() -> Option<Env> {
    let host = std::env::var("PQCA_TEST_MYSQL_HOST").ok()?;
    let port: u16 = std::env::var("PQCA_TEST_MYSQL_PORT").ok()?.parse().ok()?;
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let rt_cfg = config(&host, port, "pqca_rt", "rt-test-only");
    let rt_pool = rt_cfg.pool().unwrap();
    let rt_secrets = Arc::new(DevSecretStore::new(rt_pool.clone(), "security_keys_dev").unwrap());
    let rt = Arc::new(MySqlStore::with_pool(rt_pool, &rt_cfg, rt_secrets.clone()));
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
    let assigned: Option<u64> = e
        .pol_pool
        .get_conn()
        .unwrap()
        .exec_first("SELECT COUNT(*) FROM security_keys.crypto_policy_profile_assignments WHERE subject_type = 'default'", ())
        .unwrap();
    if assigned == Some(0) {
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
    fn service(&self, config: ProvisioningConfig) -> MySqlProvisioning {
        let writer = Arc::new(
            DevSecretWriter::new(
                self.prov_secrets.clone(),
                self.chain.clone(),
                "security_keys_dev",
            )
            .unwrap(),
        );
        MySqlProvisioning::new(
            self.prov_pool.clone(),
            "security_keys",
            self.chain.clone(),
            writer,
            config,
        )
        .unwrap()
    }

    /// The service under the policy administration role.
    fn policy_admin(&self) -> MySqlProvisioning {
        let writer = Arc::new(
            DevSecretWriter::new(
                self.prov_secrets.clone(),
                self.chain.clone(),
                "security_keys_dev",
            )
            .unwrap(),
        );
        MySqlProvisioning::new(
            self.pol_pool.clone(),
            "security_keys",
            self.chain.clone(),
            writer,
            ProvisioningConfig::default(),
        )
        .unwrap()
    }

    fn dev(&self) -> MySqlProvisioning {
        self.service(ProvisioningConfig {
            production: false,
            ..ProvisioningConfig::default()
        })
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
        self.prov_pool
            .get_conn()
            .unwrap()
            .exec_first::<u64, _, _>(sql, (param,))
            .unwrap()
            .unwrap()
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
                eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
                return;
            }
        }
    };
}

#[test]
fn key_versions_history_audit_and_runtime_use() {
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let hist = |table: &str| {
        e.count(
            &format!(
                "SELECT COUNT(*) FROM security_keys.{table}_history h WHERE h.org_id = ? AND h.audit_event_id IS NOT NULL"
            ),
            &org,
        )
    };
    for table in [
        "message_encryption_keys",
        "message_digital_signature_keys",
        "message_blind_index_keys",
    ] {
        assert_eq!(hist(table), 3, "{table}");
    }
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.key_lifecycle_audit_log WHERE org_id = ?",
            &org
        ),
        3,
        "two key_version_added events and one status_changed event"
    );
    assert!(p.verify_audit_chain().unwrap() >= 4);
}

#[test]
fn status_transitions_and_destruction() {
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            "mysql://target",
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
        e.count("SELECT approved_by_sm_memb_id = triggered_by_sm_memb_id FROM security_keys.rotation_jobs WHERE rotation_job_id = ?", &job),
        0
    );
    assert_eq!(
        e.count(
            "SELECT COUNT(*) FROM security_keys.rotation_jobs_history WHERE rotation_job_id = ?",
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
            "mysql://target",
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
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            "SELECT COUNT(*) FROM security_keys.counterparties_history WHERE counterparty_id = ?",
            &cp
        ),
        2
    );

    // Altering any stored event breaks verification; restoring it repairs the chain.
    let before = p.verify_audit_chain().unwrap();
    let tamper = config(&e.host, e.port, "pqca_tamper", "tamper-test-only")
        .pool()
        .unwrap();
    let mut c = tamper.get_conn().unwrap();
    let id: String = c
        .exec_first("SELECT audit_event_id FROM security_keys.key_lifecycle_audit_log WHERE target_id = ? AND new_value = 'offboarded'", (&cp,))
        .unwrap()
        .unwrap();
    c.exec_drop("UPDATE security_keys.key_lifecycle_audit_log SET new_value = 'active' WHERE audit_event_id = ?", (&id,)).unwrap();
    assert!(
        matches!(p.verify_audit_chain(), Err(ProvisioningError::Store(m)) if m.message().contains("altered"))
    );
    c.exec_drop("UPDATE security_keys.key_lifecycle_audit_log SET new_value = 'offboarded' WHERE audit_event_id = ?", (&id,)).unwrap();
    assert_eq!(p.verify_audit_chain().unwrap(), before);

    // The details are hashed in canonical form: MySQL's own formatting verifies, but a changed value
    // inside the JSON does not.
    c.exec_drop(
        "UPDATE security_keys.key_lifecycle_audit_log SET details_json = JSON_SET(details_json, '$.reason', 'forged') WHERE audit_event_id = ?",
        (&id,),
    )
    .unwrap();
    assert!(
        matches!(p.verify_audit_chain(), Err(ProvisioningError::Store(m)) if m.message().contains("altered"))
    );
    c.exec_drop(
        "UPDATE security_keys.key_lifecycle_audit_log SET details_json = JSON_SET(details_json, '$.reason', 'contract ended') WHERE audit_event_id = ?",
        (&id,),
    )
    .unwrap();
    assert_eq!(p.verify_audit_chain().unwrap(), before);
}

#[test]
fn policy_profiles_govern_new_keys_and_evaluation() {
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let dev = pqc_agility_store_mysql::dev::DevProvisioner::new(
        e.prov_pool.clone(),
        "security_keys",
        "0190f1a2-0000-7000-8000-000000000001",
        e.prov_secrets.clone(),
        e.chain.clone(),
    )
    .unwrap();
    let spec = pqc_agility_core::memory::KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "Ed25519".into(),
        blind_index: None,
        subject_kek: false,
    };
    dev.provision(&b(&legacy, "legacy-sig", 1), &spec).unwrap();
    let today = "2026-12-19";
    let first = admin.evaluate_policy(today, &who).unwrap();
    assert!(first.proposed > 0 && first.out_of_band > 0, "{first:?}");
    let other = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'legacy-sig' AND finding_type = 'other'";
    let due = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'legacy-sig' AND finding_type = 'milestone_due' AND internal_due_date = '2029-07-01'";
    assert_eq!((e.count(other, &legacy), e.count(due, &legacy)), (1, 1));
    let mek_id: String = e
        .pol_pool
        .get_conn()
        .unwrap()
        .exec_first("SELECT mek_id FROM security_keys.message_encryption_keys WHERE org_id = ? AND key_label = 'legacy-sig'", (&legacy,))
        .unwrap()
        .unwrap();
    let oob = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'out_of_band_change' AND description LIKE CONCAT('%', ?, '%')";
    assert_eq!(e.count(oob, &mek_id), 1);
    // A second run does not repeat open findings.
    admin.evaluate_policy(today, &who).unwrap();
    assert_eq!((e.count(other, &legacy), e.count(oob, &mek_id)), (1, 1));
    // In 2031 the key is no longer permitted.
    admin.evaluate_policy("2031-06-01", &who).unwrap();
    let not_permitted = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'legacy-sig' AND finding_type = 'algorithm_not_permitted'";
    assert_eq!(e.count(not_permitted, &legacy), 1);

    // The action workflow, with history.
    let action: String = e
        .pol_pool
        .get_conn()
        .unwrap()
        .exec_first(
            "SELECT action_id FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'legacy-sig' AND finding_type = 'other'",
            (&legacy,),
        )
        .unwrap()
        .unwrap();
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
    assert_eq!(e.count("SELECT COUNT(*) FROM security_keys.crypto_transition_actions_history WHERE action_id = ?", &action), 3);
    assert!(admin.verify_audit_chain().is_ok());
}

/// Open actions can be listed without SQL, and once a rotation has cut over, the next
/// evaluation closes the actions about the old key version.
#[test]
fn actions_are_listed_and_closed_after_a_cut_over() {
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            "mysql://target",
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
        assert!(e.count("SELECT COUNT(*) FROM security_keys.crypto_transition_actions_history WHERE action_id = ?", &a.action_id) >= 2);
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
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let today: String = e
        .pol_pool
        .get_conn()
        .unwrap()
        .exec_first("SELECT DATE_FORMAT(UTC_DATE(), '%Y-%m-%d')", ())
        .unwrap()
        .unwrap();
    let r = admin.evaluate_policy(&today, &who).unwrap();
    assert!(r.inventory_observations >= 1, "{r:?}");
    let deployment = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'validated_module_required'                       AND org_id IS NULL AND severity = 'violation' AND description LIKE CONCAT('service ', ?, ' serves %')";
    let keys = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE finding_type = 'validated_module_required'                 AND org_id = ? AND key_label = 'fips-data'";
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
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let e = require_env!();
    let (org, who) = (uuid(), actor());
    let admin = e.policy_admin();
    let p = e.dev();

    // A tenant profile with minimum category 5, following NIST IR 8547 and enabling ML-DSA-65
    // (Category 3) and ML-DSA-87 (Category 5).
    let name = format!("CAT5_{}", &uuid()[..8]).to_uppercase();
    let profile_id = uuid();
    let mut conn = e.pol_pool.get_conn().unwrap();
    conn.exec_drop(
        "INSERT INTO security_keys.crypto_policy_profiles (profile_id, profile_name, minimum_security_category, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
         VALUES (?, ?, 5, UTC_TIMESTAMP(6), 0, ?)",
        (&profile_id, &name, &who.actor_id),
    )
    .unwrap();
    conn.exec_drop(
        "INSERT INTO security_keys.crypto_policy_profile_publications (profile_id, publication_id, created_datetime, created_by_sm_memb_id) \
         SELECT ?, publication_id, UTC_TIMESTAMP(6), ? FROM security_keys.policy_publications WHERE short_ref IN ('NIST IR 8547', 'FIPS 204')",
        (&profile_id, &who.actor_id),
    )
    .unwrap();
    conn.exec_drop(
        "INSERT INTO security_keys.crypto_policy_profile_algorithm_settings (profile_id, algorithm_id, enabled, last_updated_datetime, last_updated_datetime_epoch, last_updated_by_sm_memb_id) \
         SELECT ?, algorithm_id, 1, UTC_TIMESTAMP(6), 0, ? FROM security_keys.crypto_algorithm_registry \
         WHERE algorithm_name IN ('AES-256-CTR', 'ML-DSA-65', 'ML-DSA-87', 'HMAC-SHA512')",
        (&profile_id, &who.actor_id),
    )
    .unwrap();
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
    let dev = pqc_agility_store_mysql::dev::DevProvisioner::new(
        e.prov_pool.clone(),
        "security_keys",
        "0190f1a2-0000-7000-8000-000000000001",
        e.prov_secrets.clone(),
        e.chain.clone(),
    )
    .unwrap();
    let spec = pqc_agility_core::memory::KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index: None,
        subject_kek: false,
    };
    dev.provision(&b(&org, "cat3-legacy", 1), &spec).unwrap();
    admin.evaluate_policy("2026-12-20", &who).unwrap();
    let key = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'cat3-legacy' AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(key, &org), 1);
    let enabled = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE profile_id = ? AND key_label IS NULL AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(enabled, &profile_id), 1);
    let none = "SELECT COUNT(*) FROM security_keys.crypto_transition_actions WHERE org_id = ? AND key_label = 'cat5-records' AND finding_type = 'below_minimum_security_category'";
    assert_eq!(e.count(none, &org), 0);
}

/// The live CBOM reflects the stored keys. With `PQCA_CBOM_OUT_DIR` set, the document is also
/// written there, for validation against the CycloneDX schema.
#[test]
fn live_cbom_shows_the_current_keys_and_modules() {
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    const REFS: &str = "SELECT secret_key_ref FROM security_keys.message_encryption_keys WHERE org_id = ? AND secret_key_ref IS NOT NULL \
        UNION ALL SELECT subject_kek_ref FROM security_keys.message_encryption_keys WHERE org_id = ? AND subject_kek_ref IS NOT NULL \
        UNION ALL SELECT signing_key_ref FROM security_keys.message_digital_signature_keys WHERE org_id = ? AND signing_key_ref IS NOT NULL \
        UNION ALL SELECT bi_key_ref FROM security_keys.message_blind_index_keys WHERE org_id = ? AND bi_key_ref IS NOT NULL";
    let refs: Vec<String> = e
        .pol_pool
        .get_conn()
        .unwrap()
        .exec(REFS, (&org, &org, &org, &org))
        .unwrap();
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
    c: &mut pqc_agility_store_mysql::PooledConn,
    new_value: Option<&str>,
) -> (Option<String>, String) {
    use pqc_agility_core::audit::{AuditEvent, canonical_details_from_str};
    use pqc_agility_core::provisioning::{hex, unhex32};
    let r: mysql::Row = c
        .query_first(
            "SELECT l.audit_event_id, l.event_type, l.org_id, l.key_label, l.key_version, l.target_table, l.target_id, \
             l.old_value, l.new_value, l.request_ref, CAST(l.details_json AS CHAR), l.actor_sm_memb_id, \
             l.event_datetime_epoch, l.prev_row_hash, l.row_hash FROM security_keys.key_lifecycle_audit_log l \
             JOIN security_keys.audit_chain_head h ON h.last_row_hash = l.row_hash",
        )
        .unwrap()
        .unwrap();
    let f: Vec<Option<String>> = (0..15)
        .map(|i| {
            if i == 4 || i == 12 {
                None
            } else {
                r.get::<Option<String>, _>(i).unwrap()
            }
        })
        .collect();
    let s = |i: usize| f[i].as_deref();
    let details = s(10).map(|d| canonical_details_from_str(d).unwrap());
    let prev = unhex32(s(13).unwrap()).unwrap();
    let event = AuditEvent {
        audit_event_id: s(0).unwrap(),
        event_type: s(1).unwrap(),
        org_id: s(2),
        key_label: s(3),
        key_version: r.get::<Option<u32>, _>(4).unwrap(),
        target_table: s(5),
        target_id: s(6),
        old_value: s(7),
        new_value,
        request_ref: s(9),
        details_json: details.as_deref(),
        actor: s(11).unwrap(),
        event_datetime_epoch: r.get::<u64, _>(12).unwrap(),
    };
    let hash = hex(&event.row_hash(&prev).unwrap());
    let old = (s(8).map(str::to_owned), s(14).unwrap().to_owned());
    c.exec_drop(
        "UPDATE security_keys.key_lifecycle_audit_log SET new_value = ?, row_hash = ? WHERE audit_event_id = ?",
        (new_value, &hash, s(0).unwrap()),
    )
    .unwrap();
    c.exec_drop(
        "UPDATE security_keys.audit_chain_head SET last_row_hash = ? WHERE chain_name = 'key_lifecycle_audit_log'",
        (&hash,),
    )
    .unwrap();
    old
}

#[test]
fn signed_checkpoints_detect_a_rebuilt_chain() {
    use std::collections::HashMap;

    use pqc_agility_core::checkpoint::{AuditCheckpoint, CheckpointSigner, KeyFileSigner};
    let _g = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let e = require_env!();
    let (p, admin) = (e.dev(), e.policy_admin());
    p.register_counterparty(Some(&uuid()), &uuid(), "Checkpoint Bank", &actor())
        .unwrap();
    let (signer, _file) = KeyFileSigner::generate(e.chain.clone()).unwrap();
    let trusted = HashMap::from([(signer.key_id().to_owned(), signer.public_key().unwrap())]);

    // The policy administration role writes the checkpoint; the provisioning role cannot.
    assert!(p.write_checkpoint(&signer).is_err());
    let cp = admin.write_checkpoint(&signer).unwrap();
    let copy = AuditCheckpoint::from_json(&cp.to_json()).unwrap();
    assert!(admin.checkpoints().unwrap().contains(&cp));
    assert_eq!(
        admin
            .verify_audit_chain_with(std::slice::from_ref(&copy), &trusted)
            .unwrap(),
        cp.event_count
    );
    assert!(
        admin
            .verify_audit_chain_with(std::slice::from_ref(&copy), &HashMap::new())
            .is_err()
    );

    let tamper = config(&e.host, e.port, "pqca_tamper", "tamper-test-only")
        .pool()
        .unwrap();
    let mut c = tamper.get_conn().unwrap();
    let (old_value, old_hash) = rebuild_last_event(&mut c, Some("forged"));
    let rebuilt = admin.verify_audit_chain();
    let checked = admin.verify_audit_chain_with(std::slice::from_ref(&copy), &trusted);
    c.exec_drop(
        "DELETE FROM security_keys.audit_checkpoints WHERE checkpoint_id = ?",
        (&cp.checkpoint_id,),
    )
    .unwrap();
    let stored_only = admin.verify_audit_chain_with(&admin.checkpoints().unwrap(), &trusted);
    let external = admin.verify_audit_chain_with(std::slice::from_ref(&copy), &trusted);
    // Restore before asserting, so a failure leaves the shared database consistent.
    let (restored_value, _) = rebuild_last_event(&mut c, old_value.as_deref());
    assert_eq!(restored_value.as_deref(), Some("forged"));
    let restored_hash: Option<String> = c
        .query_first("SELECT last_row_hash FROM security_keys.audit_chain_head WHERE chain_name = 'key_lifecycle_audit_log'")
        .unwrap();
    assert_eq!(restored_hash.unwrap(), old_hash);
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
