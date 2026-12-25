//! Rotation jobs and retention-aware erasure through the C functions, each step as its own
//! database user: PostgreSQL 19 (`PQCA_TEST_PG_HOST`, `PQCA_TEST_PG_PORT`) and MySQL or MariaDB
//! (`PQCA_TEST_MYSQL_HOST`, `PQCA_TEST_MYSQL_PORT`); a database whose variables are not set is
//! skipped. CI runs the PostgreSQL test under Valgrind.

// Calling the C functions requires `unsafe`; tests may panic.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice,
    clippy::panic_in_result_fn,
    clippy::arithmetic_side_effects
)]

use std::ffi::{CStr, CString, c_char, c_int};
use std::ptr;

use pqc_agility::abi::{
    PQCA_ERROR, PQCA_OK, PqcaEngine, PqcaErasure, PqcaProvisioning, pqca_engine_call,
    pqca_engine_close, pqca_engine_open, pqca_erasure_call, pqca_erasure_close, pqca_erasure_open,
    pqca_provisioning_call, pqca_provisioning_close, pqca_provisioning_open, pqca_string_free,
};
use serde_json::{Value, json};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";
const APP: &str = "app_service_example";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Db {
    Postgres,
    MySql,
}

impl Db {
    fn kind(self) -> &'static str {
        match self {
            Self::Postgres => "postgresql",
            Self::MySql => "mysql",
        }
    }
}

fn take(p: *mut c_char) -> String {
    assert!(!p.is_null());
    // SAFETY: `p` came from this library and is freed once, right after copying it.
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    // SAFETY: as above.
    unsafe { pqca_string_free(p) };
    s
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn uuid(n: u64) -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let r = n.to_be_bytes();
    let mut rand = [0u8; 10];
    rand[2..].copy_from_slice(&r);
    pqc_agility_core::ids::uuid_v7(ms, &rand)
}

/// Every handle is a number (`u64`).
type Open = unsafe extern "C" fn(*const c_char, *mut u64, *mut *mut c_char) -> c_int;
type Call = unsafe extern "C" fn(
    u64,
    *const c_char,
    *const c_char,
    *mut *mut c_char,
    *mut *mut c_char,
) -> c_int;

fn open(f: Open, config: &Value) -> u64 {
    let cfg = c(&config.to_string());
    let mut h: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { f(cfg.as_ptr(), &mut h, &mut err) };
    assert_eq!(
        rc,
        PQCA_OK,
        "{}",
        if err.is_null() {
            String::new()
        } else {
            take(err)
        }
    );
    h
}

fn call(f: Call, h: u64, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { f(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert_eq!(rc, PQCA_ERROR);
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

struct Handles {
    prov: PqcaProvisioning,
    engine: PqcaEngine,
    erasure: PqcaErasure,
}

impl Handles {
    fn prov(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_provisioning_call, self.prov, op, req)
    }
    fn engine(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_engine_call, self.engine, op, req)
    }
    fn erasure(&self, op: &str, req: &Value) -> Result<Value, Value> {
        call(pqca_erasure_call, self.erasure, op, req)
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        pqca_provisioning_close(self.prov);
        pqca_engine_close(self.engine);
        pqca_erasure_close(self.erasure);
    }
}

/// Sets `{prefix}_*` for one database user.
fn role(db: Db, prefix: &str, user: &str, password: &str, host: &str, port: &str) {
    let mut vars = vec![
        ("HOST", host),
        ("PORT", port),
        ("USER", user),
        ("PASSWORD", password),
        ("ACTOR_ID", ACTOR),
        ("APP_SCHEMA", APP),
        ("REQUIRE_TLS", "false"),
    ];
    if db == Db::Postgres {
        vars.push(("DATABASE", "pqca"));
    }
    for (k, v) in vars {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{prefix}_{k}"), v) };
    }
}

/// Writes a customer row as the runtime user (the application's own insert).
fn insert_customer(db: Db, prefix: &str, customer: &str, org: &str, stored: &Value) {
    let s = |k: &str| stored[k].as_str().unwrap().to_owned();
    let (label, version) = (
        stored["key_label"].as_str().unwrap().to_owned(),
        stored["key_version"].as_i64().unwrap(),
    );
    match db {
        Db::Postgres => {
            let pool = pqc_agility_store_postgres::PgConfig::from_env(prefix)
                .unwrap()
                .pool()
                .unwrap();
            let mut conn = pool.get().unwrap();
            conn.client()
                .unwrap()
                .execute(
                    "INSERT INTO app_service_example.customers_example (customer_id, org_id, \
                     display_name, email, email_ds, email_bi, key_label, key_version, \
                     created_datetime, created_datetime_epoch) VALUES ($1::text::uuid, \
                     $2::text::uuid, 'Customer', $3, $4, $5, $6, $7, now(), 0)",
                    &[
                        &customer,
                        &org,
                        &s("ciphertext"),
                        &s("signature"),
                        &s("blind_index"),
                        &label,
                        &version,
                    ],
                )
                .unwrap();
        }
        Db::MySql => {
            use mysql::prelude::Queryable as _;
            let var = |k: &str| std::env::var(format!("{prefix}_{k}")).unwrap();
            let opts = mysql::OptsBuilder::new()
                .ip_or_hostname(Some(var("HOST")))
                .tcp_port(var("PORT").parse().unwrap())
                .user(Some(var("USER")))
                .pass(Some(var("PASSWORD")));
            let mut conn = mysql::Conn::new(opts).unwrap();
            conn.exec_drop(
                "INSERT INTO app_service_example.customers_example (customer_id, org_id, \
                 display_name, email, email_ds, email_bi, key_label, key_version, \
                 created_datetime, created_datetime_epoch) VALUES (?, ?, 'Customer', ?, ?, ?, ?, \
                 ?, NOW(6), 0)",
                (
                    customer,
                    org,
                    s("ciphertext"),
                    s("signature"),
                    s("blind_index"),
                    label,
                    version,
                ),
            )
            .unwrap();
        }
    }
}

fn jobs(db: Db, host: &str, port: &str) {
    let tag = if db == Db::Postgres { "PG" } else { "MY" };
    let (p_prov, p_rt, p_erase) = (
        format!("PQCA_JOBS_{tag}_PROV"),
        format!("PQCA_JOBS_{tag}_RT"),
        format!("PQCA_JOBS_{tag}_ERASE"),
    );
    role(db, &p_prov, "pqca_prov", "prov-test-only", host, port);
    role(db, &p_rt, "pqca_rt", "rt-test-only", host, port);
    role(db, &p_erase, "pqca_erase", "erase-test-only", host, port);
    let (org, service) = (uuid(1), format!("jobs-{}", &uuid(2)[24..]));
    let label = format!("jobs-contact-{}", &uuid(3)[24..]);
    let config = |prefix: &str| {
        json!({
            "config_version": 1,
            "profile": "development",
            "service_name": service,
            "crypto": {"core_providers": ["aws-lc"]},
            "io": "rust",
            "database": {"kind": db.kind(), "env_prefix": prefix},
            "secrets": {"kind": "dev_database"},
            "cache": {"key_ttl_seconds": 0},
            "provisioning": {"enforce_policy": false},
        })
    };
    let mut engine_config = config(&p_rt);
    engine_config
        .as_object_mut()
        .unwrap()
        .remove("provisioning");
    let mut erasure_config = config(&p_erase);
    erasure_config
        .as_object_mut()
        .unwrap()
        .remove("provisioning");
    let h = Handles {
        prov: open(pqca_provisioning_open as Open, &config(&p_prov)),
        engine: open(pqca_engine_open as Open, &engine_config),
        erasure: open(pqca_erasure_open as Open, &erasure_config),
    };
    let person = |n: u64, reference: &str| json!({"actor_id": uuid(n), "correlation_id": uuid(n + 100), "request_ref": reference});
    let (planner, approver) = (person(10, "CHG-1"), person(11, "CHG-1"));

    // ---- Rotation: three customers under version 1, rotated in place to version 2
    h.prov(
        "add_key_version",
        &json!({"org_id": org, "key_label": label, "encryption_algorithm": "AES-256-CTR",
                "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512",
                "actor": planner}),
    )
    .unwrap();
    h.prov(
        "upsert_field_policy",
        &json!({"service_name": service, "table_name": "customers_example", "column_name": "email",
                "classification": "sensitive_searchable", "key_label": label,
                "blind_index_mode": "standalone", "normalization_rule": "nfc_trim_lower",
                "actor": planner}),
    )
    .unwrap();
    let customers: Vec<String> = (0..3).map(|i| uuid(20 + i)).collect();
    for (i, customer) in customers.iter().enumerate() {
        let email = ["ana@example.com", "ben@example.com", "chen@example.com"][i];
        let stored = h
            .engine(
                "protect_field",
                &json!({"table": "customers_example", "column": "email", "record_pk": [customer],
                        "org_id": org, "plaintext_b64": b64(email)}),
            )
            .unwrap();
        insert_customer(db, &p_rt, customer, &org, &stored);
    }
    let v2 = h
        .prov(
            "add_key_version",
            &json!({"org_id": org, "key_label": label, "encryption_algorithm": "AES-256-CTR",
                    "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512",
                    "actor": planner}),
        )
        .unwrap();
    assert_eq!(v2["key_version"], 2);
    let job = h
        .prov(
            "plan_rotation",
            &json!({"org_id": org, "key_label": label, "from_version": 1, "to_version": 2,
                    "source_replica_ref": "in-place", "target_database_ref": "in-place",
                    "actor": planner}),
        )
        .unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The planner cannot approve their own job.
    let e = h
        .prov(
            "approve_rotation",
            &json!({"job_id": job, "actor": planner}),
        )
        .unwrap_err();
    assert_eq!(e["reason"], "same_actor", "{e}");
    h.prov(
        "approve_rotation",
        &json!({"job_id": job, "actor": approver}),
    )
    .unwrap();
    h.prov("start_rotation", &json!({"job_id": job, "actor": planner}))
        .unwrap();

    let layout = json!({"kind": "inline", "table": "customers_example",
                        "pk_columns": ["customer_id"],
                        "fields": [{"column": "email", "searchable": true}]});
    let batch = |after: &Value| {
        json!({"layout": layout, "table": "customers_example", "column": "email", "org_id": org,
               "target_version": 2, "after": after, "limit": 2})
    };
    let (mut after, mut rotated, mut batches) = (Value::Null, 0, 0);
    loop {
        let p = h.engine("rotate_batch", &batch(&after)).unwrap();
        assert_eq!(p["failed"], json!([]), "{p}");
        rotated += p["rotated"].as_u64().unwrap();
        batches += 1;
        if p["done"] == true {
            break;
        }
        after = p["next_after"].clone();
    }
    assert_eq!((rotated, batches), (3, 2));

    // Validation: the report so far goes back in; the last batch returns the checks.
    let (mut after, mut report) = (Value::Null, Value::Null);
    let checks = loop {
        let mut req = batch(&after);
        req["report"] = report.clone();
        let r = h.engine("validate_batch", &req).unwrap();
        report = r["report"].clone();
        if report["done"] == true {
            break r["checks"].clone();
        }
        assert!(r["checks"].is_null());
        after = report["next_after"].clone();
    };
    assert_eq!(report["compared"], 3, "{report}");
    assert_eq!(report["verified"], 3, "{report}");
    assert!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["passed"] == true),
        "{checks}"
    );
    assert_eq!(checks.as_array().unwrap().len(), 4, "{checks}");
    h.prov(
        "record_checks",
        &json!({"job_id": job, "table_name": "customers_example", "checks": checks,
                "actor": planner}),
    )
    .unwrap();
    let v = h
        .prov(
            "complete_validation",
            &json!({"job_id": job, "actor": planner}),
        )
        .unwrap();
    assert_eq!(v["passed"], true);
    h.prov(
        "cut_over",
        &json!({"job_id": job, "reason": "validated", "actor": approver}),
    )
    .unwrap();
    // Transition actions without SQL (none for this tenant: no profile asks for changes).
    let listed = h
        .prov(
            "list_actions",
            &json!({"org_id": org, "states": ["proposed", "done"], "limit": 10}),
        )
        .unwrap();
    assert_eq!(listed["actions"], json!([]), "{listed}");
    for bad in [
        json!({"limit": 0}),
        json!({"states": ["closed"]}),
        json!({"states": "done"}),
        json!({"org_id": "x'"}),
    ] {
        assert_eq!(
            h.prov("list_actions", &bad).unwrap_err()["reason"],
            "invalid_request",
            "{bad}"
        );
    }
    // Changing an action needs the policy administration user; this handle is the
    // provisioning user's, which the database refuses.
    let change = json!({"action_id": uuid(77), "state": "approved", "reason": "go",
                        "actor": approver});
    assert_eq!(
        h.prov("set_action_state", &change).unwrap_err()["reason"],
        "store_refused"
    );
    // The format count (old and new Mode C values) is for Mode C columns only.
    let count = json!({"layout": layout, "table": "customers_example", "column": "email",
                       "org_id": org, "limit": 10});
    assert_eq!(
        h.engine("count_subject_values", &count).unwrap_err()["reason"],
        "policy_not_supported"
    );
    // A bad layout is a request error, not a database one.
    let mut bad = batch(&Value::Null);
    bad["layout"] = json!({"kind": "inline", "table": "customers_example"});
    assert_eq!(
        h.engine("rotate_batch", &bad).unwrap_err()["reason"],
        "invalid_request"
    );

    // ---- Erasure: a marketing label erased at once, a KYC label kept by its retention rule
    let customer = uuid(30);
    let (marketing, kyc) = (
        format!("jobs-marketing-{}", &uuid(31)[24..]),
        format!("jobs-kyc-{}", &uuid(32)[24..]),
    );
    for (l, column) in [(&marketing, "newsletter_email"), (&kyc, "tax_id")] {
        h.prov(
            "add_key_version",
            &json!({"org_id": org, "key_label": l, "encryption_algorithm": "AES-256-CTR",
                    "ds_algorithm": "HMAC-SHA512", "subject_kek": true, "actor": planner}),
        )
        .unwrap();
        h.prov(
            "upsert_field_policy",
            &json!({"service_name": service, "table_name": "customers", "column_name": column,
                    "classification": "sensitive", "key_label": l, "data_subject_scope": true,
                    "actor": planner}),
        )
        .unwrap();
    }
    let field = |column: &str| {
        json!({"table": "customers", "column": column, "record_pk": [customer], "org_id": org,
               "data_subject_id": customer})
    };
    let protect = |column: &str, text: &str| {
        let mut req = field(column);
        req["plaintext_b64"] = json!(b64(text));
        h.engine("protect_subject_field", &req).unwrap()
    };
    let email = protect("newsletter_email", "ana@example.com");
    let tax_id = protect("tax_id", "ABCDE1234F");
    let open_subject = |column: &str, value: &Value| {
        // Opening reads the org from the stored value's binding, so the request has no org_id.
        let mut req = json!({"table": "customers", "column": column, "record_pk": [customer],
                             "data_subject_id": customer});
        req["value"] = value.clone();
        h.engine("open_subject_field", &req)
    };

    // A legal hold defers every label; released, the request is processed again below.
    let operator = person(40, "DSR-1");
    let held = h
        .erasure(
            "set_legal_hold",
            &json!({"org_id": org, "data_subject_id": customer, "reason": "LIT-7",
                    "actor": operator}),
        )
        .unwrap();
    assert_eq!(held["keys"], 2, "{held}");
    let on_hold = h
        .erasure(
            "request_erasure",
            &json!({"org_id": org, "data_subject_id": customer, "request_ref": "DSR-0",
                    "today": "2026-12-22", "actor": operator}),
        )
        .unwrap();
    assert_eq!(on_hold["erased"], json!([]), "{on_hold}");
    assert_eq!(on_hold["deferred"][0]["legal_hold"], true, "{on_hold}");
    h.erasure(
        "cancel_request",
        &json!({"request_id": on_hold["request_id"], "reason": "superseded", "actor": operator}),
    )
    .unwrap();
    let released = h
        .erasure(
            "release_legal_hold",
            &json!({"org_id": org, "data_subject_id": customer, "actor": operator}),
        )
        .unwrap();
    assert_eq!(released["keys"], 2, "{released}");

    let rule = h
        .erasure(
            "set_retention",
            &json!({"org_id": org, "data_subject_id": customer, "key_label": kyc,
                    "basis_ref": "AML record keeping", "rule": {"until": "2031-12-31"},
                    "actor": operator}),
        )
        .unwrap();
    assert!(rule["constraint_id"].is_string(), "{rule}");
    let decision = h
        .erasure(
            "request_erasure",
            &json!({"org_id": org, "data_subject_id": customer, "request_ref": "DSR-1",
                    "today": "2026-12-22", "actor": operator}),
        )
        .unwrap();
    assert_eq!(decision["erased"], json!([marketing]), "{decision}");
    assert_eq!(
        decision["deferred"][0]["key_label"],
        json!(kyc),
        "{decision}"
    );
    assert_eq!(decision["deferred"][0]["until"], "2031-12-31", "{decision}");
    assert_eq!(decision["completed"], false);
    // The customer's key for the label is gone: the value no longer opens, and a new value
    // under the label is refused until the identifier is reinstated.
    let e = open_subject("newsletter_email", &email).unwrap_err();
    assert_eq!(e["reason"], "key_not_found", "{e}");
    let mut again = field("newsletter_email");
    again["plaintext_b64"] = json!(b64("ana@example.com"));
    let e = h.engine("protect_subject_field", &again).unwrap_err();
    assert_eq!(e["reason"], "subject_erased", "{e}");
    let kept = open_subject("tax_id", &tax_id).unwrap();
    assert_eq!(kept["plaintext_b64"], b64("ABCDE1234F"));

    // The scheduled job, the day after the retention ends.
    let due = h
        .erasure(
            "process_due",
            &json!({"today": "2032-01-01", "limit": 1000, "actor": operator}),
        )
        .unwrap();
    assert!(
        due["erased"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["data_subject_id"] == json!(customer) && e["key_label"] == json!(kyc)),
        "{due}"
    );
    let e = open_subject("tax_id", &tax_id).unwrap_err();
    assert_eq!(e["reason"], "key_not_found", "{e}");
    // Reinstated (the application decided the identifier may be used again).
    let r = h
        .erasure(
            "reinstate",
            &json!({"org_id": org, "data_subject_id": customer, "key_label": marketing,
                    "actor": operator}),
        )
        .unwrap();
    assert_eq!(r["reinstated"], 1, "{r}");
    h.engine("protect_subject_field", &again).unwrap();
    // Unknown operations and bad rules are request errors.
    assert_eq!(
        h.erasure("forget_everything", &json!({})).unwrap_err()["reason"],
        "invalid_request"
    );
    assert_eq!(
        h.erasure(
            "set_retention",
            &json!({"data_subject_id": customer, "basis_ref": "x", "rule": {}, "actor": operator}),
        )
        .unwrap_err()["reason"],
        "invalid_request"
    );

    // Each handle reports its operations, and handles every one it reports: an empty request
    // gets some answer other than "unknown operation" (usually a missing field).
    type Caller<'a> = &'a dyn Fn(&str, &Value) -> Result<Value, Value>;
    let kinds: [(&str, Caller<'_>); 3] = [
        ("engine", &|op, r| h.engine(op, r)),
        ("provisioning", &|op, r| h.prov(op, r)),
        ("erasure", &|op, r| h.erasure(op, r)),
    ];
    for (kind, call) in kinds {
        let listed = pqc_agility::operations_of(kind).unwrap();
        let r = call("operations", &json!({})).unwrap();
        let abi = format!(
            "{}.{}",
            pqc_agility::abi::PQCA_ABI_MAJOR,
            pqc_agility::abi::PQCA_ABI_MINOR
        );
        assert_eq!(r["abi"], abi.as_str(), "{r}");
        assert_eq!(r["operations"], json!(listed), "{kind}");
        for op in listed {
            if let Err(e) = call(op, &json!({})) {
                assert_ne!(
                    e["message"],
                    format!("unknown operation {op}"),
                    "{kind} lists {op} but does not handle it"
                );
            }
        }
    }
}

fn b64(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[test]
fn rotation_and_erasure_on_postgresql() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return;
    };
    jobs(Db::Postgres, &host, &port);
}

#[test]
fn rotation_and_erasure_on_mysql() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return;
    };
    jobs(Db::MySql, &host, &port);
}
