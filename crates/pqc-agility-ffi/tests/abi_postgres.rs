//! The C functions end to end against PostgreSQL 19 (environment as in the store-postgres tests:
//! `PQCA_TEST_PG_HOST`, `PQCA_TEST_PG_PORT`). CI also runs this test under Valgrind, so every
//! handle, returned string, and free in `src/abi.rs` is memory-checked on its successful paths.

// Calling the C functions requires `unsafe`; tests may panic.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::panic_in_result_fn,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use pqc_agility::abi::{
    PQCA_ERROR, PQCA_OK, PqcaEngine, PqcaProvisioning, pqca_engine_call, pqca_engine_close,
    pqca_engine_open, pqca_provisioning_call, pqca_provisioning_close, pqca_provisioning_open,
    pqca_string_free,
};
use serde_json::{Value, json};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

fn take(p: *mut c_char) -> String {
    assert!(!p.is_null());
    // SAFETY: `p` was returned by the library; it is read once, then freed once.
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    // SAFETY: `p` came from the library and has not been freed.
    unsafe { pqca_string_free(p) };
    s
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn role(prefix: &str, user: &str, password: &str, host: &str, port: &str) {
    for (k, v) in [
        ("HOST", host),
        ("PORT", port),
        ("DATABASE", "pqca"),
        ("USER", user),
        ("PASSWORD", password),
        ("ACTOR_ID", ACTOR),
        ("APP_SCHEMA", "app_service_example"),
        ("REQUIRE_TLS", "false"),
    ] {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{prefix}_{k}"), v) };
    }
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

fn call_prov(h: PqcaProvisioning, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { pqca_provisioning_call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

fn call_engine(h: PqcaEngine, op: &str, req: &Value) -> Result<Value, Value> {
    let (op, req) = (c(op), c(&req.to_string()));
    let mut resp: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: `h` is an open handle; strings are NUL-terminated; outputs are valid pointers.
    let rc = unsafe { pqca_engine_call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
    if rc == PQCA_OK {
        Ok(serde_json::from_str(&take(resp)).unwrap())
    } else {
        assert_eq!(rc, PQCA_ERROR);
        assert!(resp.is_null());
        Err(serde_json::from_str(&take(err)).unwrap())
    }
}

#[test]
fn engine_and_provisioning_through_the_c_functions() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return;
    };
    role("PQCA_ABI_PROV", "pqca_prov", "prov-test-only", &host, &port);
    role("PQCA_ABI_RT", "pqca_rt", "rt-test-only", &host, &port);
    let base = |prefix: &str| {
        json!({
            "config_version": 1,
            "profile": "development",
            "crypto": {"core_providers": ["aws-lc"]},
            "io": "rust",
            "database": {"kind": "postgresql", "env_prefix": prefix},
            "secrets": {"kind": "dev_database"},
        })
    };
    let (org, service) = (uuid(1), format!("abi-{}", &uuid(2)[24..]));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "ABI-1"});

    // Provisioning (policy enforcement off: this test is about the boundary, not the profiles).
    let mut cfg = base("PQCA_ABI_PROV");
    cfg["provisioning"] = json!({"enforce_policy": false});
    let cfg = c(&cfg.to_string());
    let mut prov: PqcaProvisioning = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { pqca_provisioning_open(cfg.as_ptr(), &mut prov, &mut err) };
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
    let b = call_prov(
        prov,
        "add_key_version",
        &json!({"org_id": org, "key_label": "abi-contact", "encryption_algorithm": "AES-256-CTR",
                "ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512", "actor": actor}),
    )
    .unwrap();
    assert_eq!(b["key_version"], 1);
    call_prov(
        prov,
        "upsert_field_policy",
        &json!({"service_name": service, "table_name": "customers", "column_name": "email",
                "classification": "sensitive_searchable", "key_label": "abi-contact",
                "blind_index_mode": "standalone", "normalization_rule": "nfc_trim_lower", "actor": actor}),
    )
    .unwrap();
    let bom = call_prov(prov, "export_cbom", &json!({})).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert!(bom.to_string().contains("abi-contact v1 (encryption)"));
    let e = call_prov(prov, "add_key_version", &json!({"actor": actor})).unwrap_err();
    assert_eq!(e["reason"], "invalid_request");
    pqca_provisioning_close(prov);

    // Engine: protect, search, open; an error path returns JSON and no response.
    let mut cfg = base("PQCA_ABI_RT");
    cfg["service_name"] = json!(service);
    let cfg = c(&cfg.to_string());
    let mut engine: PqcaEngine = 0;
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NUL-terminated config; valid output pointers.
    let rc = unsafe { pqca_engine_open(cfg.as_ptr(), &mut engine, &mut err) };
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
    let row = uuid(5);
    let ctx = json!({"table": "customers", "column": "email", "record_pk": [row], "org_id": org});
    let mut req = ctx.clone();
    req["plaintext_b64"] = json!("YWxpY2VAZXhhbXBsZS5jb20="); // alice@example.com
    let stored = call_engine(engine, "protect_field", &req).unwrap();
    let q = call_engine(
        engine,
        "blind_index_query",
        &json!({"table": "customers", "column": "email", "value": "ALICE@example.com", "org_id": org}),
    )
    .unwrap();
    assert_eq!(q["blind_indexes"][0], stored["blind_index"]);
    // Opening reads the org from the stored value's binding, so the request has no org_id.
    let mut open = ctx;
    if let Some(m) = open.as_object_mut() {
        m.remove("org_id");
    }
    let mut req = open.clone();
    req["value"] = stored.clone();
    let opened = call_engine(engine, "open_field", &req).unwrap();
    assert_eq!(opened["plaintext_b64"], "YWxpY2VAZXhhbXBsZS5jb20=");
    let mut wrong = open;
    wrong["record_pk"] = json!([uuid(6)]);
    wrong["value"] = stored;
    let e = call_engine(engine, "open_field", &wrong).unwrap_err();
    assert!(e["reason"].as_str().unwrap() != "internal", "{e}");
    pqca_engine_close(engine);
}
