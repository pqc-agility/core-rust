//! A long run at a steady rate: one `Engine` protects, searches, and opens fields for hours, and
//! this program reports errors, speed, and its own memory once a minute. Use `benchmarks/soak.sh`.
//!
//! Arguments: database name for the output, minutes, threads, rounds per second and thread.
//! Connection settings: `PQCA_PROV_*` and `PQCA_DB_*`, as for the library.
//! Output, one line a minute: database, minute, correct rounds, errors, median and 99% of a round in
//! microseconds, slowest in milliseconds, resident memory in KiB, open files, threads.

// A measuring tool: it stops at a wrong value.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_possible_truncation
)]

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use pqc_agility::{EngineHandle, ProvisioningHandle};
use serde_json::{Value, json};

fn uuid(n: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let mut random = [0u8; 10];
    random[2..].copy_from_slice(&n.to_be_bytes());
    pqc_agility_core::ids::uuid_v7(now.unwrap().as_millis() as u64, &random)
}

fn call(engine: &EngineHandle, operation: &str, request: &Value) -> Result<Value, String> {
    let answer = engine.call(operation, &request.to_string());
    answer
        .map(|text| serde_json::from_str(&text).unwrap())
        .map_err(|e| e.reason)
}

/// Protects a value, checks that a search finds it, and opens it again.
fn round(engine: &EngineHandle, org: &str, column: &str, t: usize, n: u64) -> Result<(), String> {
    let plain = B64.encode(format!("person-{t}-{n}@example.com"));
    let mut request = json!({"table": "customers", "column": column, "org_id": org,
        "record_pk": [format!("{t}-{n}")], "plaintext_b64": plain});
    let stored = call(engine, "protect_field", &request)?;
    let search = json!({"table": "customers", "column": column, "org_id": org,
        "value": format!("person-{t}-{n}@example.com")});
    let found = call(engine, "blind_index_query", &search)?;
    assert_eq!(found["blind_indexes"][0], stored["blind_index"], "search");
    request.as_object_mut().unwrap().remove("plaintext_b64");
    request["value"] = stored;
    let opened = call(engine, "open_field", &request)?;
    assert_eq!(opened["plaintext_b64"], plain.as_str(), "a wrong value");
    Ok(())
}

/// Resident memory in KiB, open files, and threads of this process (Linux).
fn process() -> (u64, usize, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    };
    let files = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
    (field("VmRSS:"), files, field("Threads:"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let database = &args[1];
    let minutes: u32 = args[2].parse().unwrap();
    let threads: usize = args[3].parse().unwrap();
    let every = Duration::from_secs_f64(1.0 / args[4].parse::<f64>().unwrap());
    let kind = if database.starts_with("PostgreSQL") {
        "postgresql"
    } else {
        "mysql"
    };
    let config = |prefix: &str| {
        json!({"config_version": 1, "profile": "development", "io": "rust",
            "crypto": {"core_providers": ["aws-lc"]},
            "database": {"kind": kind, "env_prefix": prefix},
            "secrets": {"kind": "dev_database"}})
    };
    let (org, service) = (uuid(1), format!("soak-{}", uuid(2)));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "SOAK"});
    let mut c = config("PQCA_PROV");
    c["provisioning"] = json!({"enforce_policy": false});
    let provisioning = ProvisioningHandle::open(&c.to_string()).unwrap();
    let add = |operation: &str, request: Value| {
        let answer = provisioning.call(operation, &request.to_string());
        answer.unwrap_or_else(|e| panic!("{operation}: {} {}", e.reason, e.message));
    };
    let columns = ["shared_key", "public_key_envelope"];
    for column in columns {
        let mut key = json!({"org_id": org, "key_label": column, "actor": actor,
            "encryption_algorithm": "AES-256-CTR", "ds_algorithm": "HMAC-SHA512",
            "blind_index_algorithm": "HMAC-SHA512"});
        if column == "public_key_envelope" {
            key["kem_algorithm"] = json!("X25519MLKEM768");
            key["ds_algorithm"] = json!("ML-DSA-65");
        }
        add("add_key_version", key);
        add(
            "upsert_field_policy",
            json!({"service_name": service, "table_name": "customers", "column_name": column,
                "classification": "sensitive_searchable", "key_label": column,
                "blind_index_mode": "standalone", "normalization_rule": "nfc_trim_lower",
                "actor": actor}),
        );
    }
    drop(provisioning);

    let mut c = config("PQCA_DB");
    c["service_name"] = json!(service);
    let engine = EngineHandle::open(&c.to_string()).unwrap();
    // Microseconds of each correct round, and errors, since the last report.
    let seen: Mutex<(Vec<u64>, u64)> = Mutex::default();
    let start = Instant::now();
    let end = start + Duration::from_secs(60) * minutes;
    std::thread::scope(|scope| {
        for t in 0..threads {
            let (engine, org, seen) = (&engine, &org, &seen);
            scope.spawn(move || {
                let mut n = 0u64;
                let mut due = Instant::now();
                while due < end {
                    std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    let begin = Instant::now();
                    let result = round(engine, org, columns[t % columns.len()], t, n);
                    let took = begin.elapsed().as_micros() as u64;
                    n += 1;
                    // After a pause, continue at the same rate instead of catching up.
                    due = (due + every).max(Instant::now());
                    let mut seen = seen.lock().unwrap();
                    match result {
                        Ok(()) => seen.0.push(took),
                        Err(reason) => {
                            seen.1 += 1;
                            drop(seen);
                            let at = start.elapsed().as_secs();
                            eprintln!("{database}: second {at}: {reason}");
                        }
                    }
                }
            });
        }
        for minute in 1..=minutes {
            let at = start + Duration::from_secs(60) * minute;
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            let (mut us, errors) = std::mem::take(&mut *seen.lock().unwrap());
            us.sort_unstable();
            let part = |percent: usize| us.get((us.len().max(1) - 1) * percent / 100);
            let part = |percent: usize| part(percent).copied().unwrap_or(0);
            let (memory, files, tasks) = process();
            println!(
                "{database},{minute},{},{errors},{},{},{},{memory},{files},{tasks}",
                us.len(),
                part(50),
                part(99),
                part(100) / 1000
            );
        }
    });
}
