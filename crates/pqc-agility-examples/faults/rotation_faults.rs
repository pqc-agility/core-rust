//! Key rotation while the database connection fails: every step of `examples/rotation.rs`, but
//! each call is first made with the database unreachable, then with the connection cut partway
//! through (Toxiproxy `limit_data`), and then repeated until it succeeds, as a job runner would.
//! At the end, every value must be under the new version, open to its original text and be found
//! by its blind index, and the audit chain must match signed checkpoints taken before and after.
//!
//! Run by `benchmarks/failures.sh rotation`: every connection goes through the Toxiproxy proxy
//! `store` (API at `pqca-bench-proxy:8474`). Output: one CSV line per call (step, fault, outcome,
//! milliseconds), then `result,passed` or a panic.

// A test tool: it stops at the first wrong result.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::cast_possible_truncation
)]

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqc_agility::pqc_agility_core::provisioning::ProvisioningError;
use pqc_agility::pqc_agility_core::storage::{InlineField, InlineTable, StorageBinding};
use pqc_agility::{
    ActorContext, AssignmentSubject, AuditCheckpoints, Engine, FieldContext, FieldPolicySpec,
    FromConfig, KeyVersionRequest, Provisioning, RotationBatch, ValidationReport,
};
use pqc_agility_store_postgres::PgConfig;
use pqc_agility_store_postgres::binding::PgInlineBinding;
use uuid::Uuid;

const TABLE: &str = "customers_example";
const ROWS: usize = 200;
const BATCH: u32 = 20;

/// One call to the Toxiproxy API.
fn toxiproxy(method: &str, path: &str, body: &str) {
    let mut s = TcpStream::connect("pqca-bench-proxy:8474").unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: toxiproxy\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    let status = answer.split(' ').nth(1).unwrap_or("");
    assert!(
        status.starts_with('2'),
        "toxiproxy {method} {path}: {answer}"
    );
}

#[derive(Clone, Copy)]
enum Fault {
    /// The proxy refuses connections and closes the open ones.
    Unreachable,
    /// The connection closes after this many bytes from the database.
    CutAfter(u32),
}

impl Fault {
    fn name(self) -> String {
        match self {
            Self::Unreachable => "unreachable".into(),
            Self::CutAfter(b) => format!("cut after {b} bytes"),
        }
    }
    fn apply(self) {
        match self {
            Self::Unreachable => toxiproxy("POST", "/proxies/store", r#"{"enabled":false}"#),
            Self::CutAfter(b) => toxiproxy(
                "POST",
                "/proxies/store/toxics",
                &format!(
                    r#"{{"name":"cut","type":"limit_data","stream":"downstream","attributes":{{"bytes":{b}}}}}"#
                ),
            ),
        }
    }
    fn remove(self) {
        match self {
            Self::Unreachable => toxiproxy("POST", "/proxies/store", r#"{"enabled":true}"#),
            Self::CutAfter(_) => toxiproxy("DELETE", "/proxies/store/toxics/cut", ""),
        }
    }
}

fn reason(e: &ProvisioningError) -> String {
    match e {
        ProvisioningError::Store(s) => s.kind().reason().as_str().to_owned(),
        ProvisioningError::Transition(m) => format!("transition not allowed ({m})"),
        other => other.to_string(),
    }
}

/// Runs `f` under each fault, then again without one until it succeeds. Returns its result, or
/// `None` when a call under a fault had already done the work and the repeat was refused as a
/// transition not allowed (an operation that is not repeatable, such as an approval).
fn step<T>(name: &str, faults: &[Fault], mut f: impl FnMut() -> Result<T, String>) -> Option<T> {
    let mut result = None;
    let mut cut = false;
    for fault in faults {
        fault.apply();
        let begin = Instant::now();
        let outcome = f();
        let ms = begin.elapsed().as_millis();
        fault.remove();
        match outcome {
            Ok(v) => {
                println!("{name},{},succeeded,{ms}", fault.name());
                result = Some(v);
                break;
            }
            Err(r) => {
                println!("{name},{},{r},{ms}", fault.name());
                cut = true;
            }
        }
    }
    let mut tries = 0;
    while result.is_none() {
        tries += 1;
        assert!(tries <= 10, "{name}: no success in 10 tries");
        let begin = Instant::now();
        let outcome = f();
        let ms = begin.elapsed().as_millis();
        match outcome {
            Ok(v) => {
                println!("{name},repeat {tries},succeeded,{ms}");
                return Some(v);
            }
            Err(r) if cut && r.starts_with("transition not allowed") => {
                println!("{name},repeat {tries},{r} (done under the fault),{ms}");
                return None;
            }
            Err(r) => {
                println!("{name},repeat {tries},{r},{ms}");
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    }
    result
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut config: serde_json::Value =
        serde_json::from_str(include_str!("../config/development.json"))?;
    config["cache"] = serde_json::json!({ "key_ttl_seconds": 0 });
    let org = Uuid::now_v7().to_string();
    let person = |reference: &str| ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some(reference.into()),
        correlation_id: Uuid::now_v7().to_string(),
    };
    let (planner, approver) = (person("CHG-3001"), person("CHG-3001"));
    let mut seed = 0x2545_f491_u32;
    let mut bytes = move || {
        // xorshift: cut points spread over the first few kilobytes of each answer.
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        40 + seed % 6000
    };

    // ---- Setup, without faults: profile, version 1, policy, rows under version 1, a checkpoint
    let policy = Provisioning::from_config(&with_database(&config, "PQCA_POL"))?;
    policy.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &planner,
    )?;
    let key_file = AuditCheckpoints::from_config(&config.to_string())?.generate_key()?;
    std::fs::write(
        "/tmp/checkpoint.key",
        key_file["key_file"].as_str().unwrap(),
    )?;
    let mut with_signer = config.clone();
    with_signer["audit_checkpoints"] = serde_json::json!({
        "signer": {"kind": "key_file", "path": "/tmp/checkpoint.key"},
        "trusted_keys": {key_file["signer_key_id"].as_str().unwrap(): key_file["public_key_b64"]}});
    let checkpoints = AuditCheckpoints::from_config(&with_signer.to_string())?;
    let signer = checkpoints.signer()?;
    let before = policy.write_checkpoint(signer.as_ref())?;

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
    for i in 0..ROWS {
        let customer = Uuid::now_v7().to_string();
        let email = format!("person{i}@example.com");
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
        customers.push((customer, email));
    }
    drop(conn);
    let table: Arc<PgInlineBinding> = Arc::new(PgInlineBinding::new(
        pool.clone(),
        "app_service_example",
        vec![
            InlineTable::new(TABLE, &["customer_id"]).field(InlineField::new("email").searchable()),
        ],
    )?);
    println!("step,fault,outcome,ms");

    // ---- The rotation, every call under faults. Adding a version and planning a job create a
    // record each time they succeed, so a repeat after an unclear failure would create another;
    // they are tested only with the database unreachable (a clear failure).
    let clear = [Fault::Unreachable];
    let v2 = step("add_key_version", &clear, || {
        provisioning
            .add_key_version(&key, &planner)
            .map_err(|e| reason(&e))
    })
    .unwrap();
    let job = step("plan_rotation", &clear, || {
        provisioning
            .plan_rotation(
                Some(&org),
                "contact-pii",
                v1.key_version,
                v2.key_version,
                "postgresql://customer-service",
                "postgresql://customer-service",
                &planner,
            )
            .map_err(|e| reason(&e))
    })
    .unwrap();
    let both = |b: u32| [Fault::Unreachable, Fault::CutAfter(b)];
    step("approve_rotation", &both(bytes()), || {
        provisioning
            .approve_rotation(&job, &approver)
            .map_err(|e| reason(&e))
    });
    step("start_rotation", &both(bytes()), || {
        provisioning
            .start_rotation(&job, &planner)
            .map_err(|e| reason(&e))
    });
    let batch = |after| RotationBatch {
        table: TABLE.into(),
        column: "email".into(),
        org_id: Some(org.clone()),
        target_version: v2.key_version,
        after,
        limit: BATCH,
    };
    let mut after = None;
    loop {
        let progress = step("rotate_batch", &both(bytes()), || {
            engine
                .rotate_batch(table.clone(), table.clone(), &batch(after.clone()))
                .map_err(|e| e.reason().as_str().to_owned())
        })
        .unwrap();
        assert!(
            progress.failed.is_empty(),
            "not rotated: {:?}",
            progress.failed
        );
        if progress.done {
            break;
        }
        after = progress.next_after;
    }
    let (mut report, mut after) = (ValidationReport::default(), None);
    loop {
        let part = step("validate_batch", &both(bytes()), || {
            engine
                .validate_batch(table.clone(), table.clone(), &batch(after.clone()))
                .map_err(|e| e.reason().as_str().to_owned())
        })
        .unwrap();
        let done = part.done;
        after = part.next_after.clone();
        report.merge(part);
        if done {
            break;
        }
    }
    let count = step("count_values", &both(bytes()), || {
        engine
            .count_values(table.clone(), TABLE, "email", Some(&org))
            .map_err(|e| e.reason().as_str().to_owned())
    })
    .unwrap();
    assert_eq!(count, ROWS as u64, "count");
    let checks = report.checks(count, count);
    assert!(checks.iter().all(|c| c.passed), "checks: {checks:?}");
    step("record_checks", &both(bytes()), || {
        provisioning
            .record_checks(&job, TABLE, &checks, &planner)
            .map_err(|e| reason(&e))
    });
    let validated = step("complete_validation", &both(bytes()), || {
        provisioning
            .complete_validation(&job, &planner)
            .map_err(|e| reason(&e))
    });
    assert_ne!(validated, Some(false), "validation failed");
    step("cut_over", &both(bytes()), || {
        provisioning
            .cut_over(&job, "validated rotation", &planner)
            .map_err(|e| reason(&e))
    });

    // ---- Every value under version 2, opens to its text, found by its blind index. The last
    // cut may have closed connections still in the pools: as an application should, a call is
    // repeated after `store_unavailable`. The repeats are counted.
    let mut repeats = 0;
    let mut again = |what: &str, f: &mut dyn FnMut() -> Result<(), String>| {
        for _ in 0..10 {
            match f() {
                Ok(()) => return,
                Err(r) if r == "store_unavailable" => repeats += 1,
                Err(r) => panic!("{what}: {r}"),
            }
        }
        panic!("{what}: no success in 10 tries");
    };
    for (customer, email) in &customers {
        let mut stored = None;
        again("read", &mut || {
            stored = table
                .read(&context(customer))
                .map_err(|e| e.kind().reason().as_str().to_owned())?;
            Ok(())
        });
        let stored = stored.expect("row not found");
        assert_eq!(stored.binding.key_version, v2.key_version, "version");
        again("open", &mut || {
            let value = engine
                .from_stored(&stored)
                .map_err(|e| e.reason().as_str().to_owned())?;
            let text = engine
                .open_field(&context(customer), &value)
                .map_err(|e| e.reason().as_str().to_owned())?;
            assert_eq!(text.as_slice(), email.as_bytes(), "a wrong value");
            Ok(())
        });
        again("search", &mut || {
            let search = engine
                .blind_index_query_values(TABLE, "email", email, Some(&org))
                .map_err(|e| e.reason().as_str().to_owned())?;
            let found = table
                .find_by_blind_index(TABLE, "email", &search)
                .map_err(|e| e.kind().reason().as_str().to_owned())?;
            assert_eq!(found, vec![vec![customer.clone()]], "search");
            Ok(())
        });
    }
    println!("final check,all values,repeated after store_unavailable: {repeats},0");
    // ---- The audit chain matches checkpoints from before and after the faults
    let after_faults = policy.write_checkpoint(signer.as_ref())?;
    let events =
        policy.verify_audit_chain_with(&[before, after_faults], checkpoints.trusted_keys())?;
    println!("result,passed,{ROWS} values rotated and checked,{events} audit events verified");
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

/// The same configuration, connecting under another environment prefix (another database user).
fn with_database(config: &serde_json::Value, prefix: &str) -> String {
    let mut c = config.clone();
    c["database"]["env_prefix"] = prefix.into();
    c.to_string()
}
