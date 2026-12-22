//! Measures `Engine` operations against a database. Use `benchmarks/run.sh`, which starts the
//! databases; `benchmarks/README.md` explains what is measured.
//!
//! Arguments: database name for the output, seconds per measurement, repetition number, threads.
//! Connection settings: `PQCA_PROV_*` and `PQCA_DB_*`, as for the library, with
//! `PQCA_DB_POOL_MAX` equal to the number of threads.
//! Output, one line per measurement: database, keys, operation, threads, repetition, operations per
//! second, median, 95%, and 99% in microseconds.

// A measuring tool: it stops at the first error.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]

use std::sync::Barrier;
use std::time::{Duration, Instant};

use pqc_agility::{EngineHandle, ProvisioningHandle};
use serde_json::{Value, json};

const WARM_UP: Duration = Duration::from_millis(500);

fn uuid(n: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let mut random = [0u8; 10];
    random[2..].copy_from_slice(&n.to_be_bytes());
    pqc_agility_core::ids::uuid_v7(now.unwrap().as_millis() as u64, &random)
}

fn call(engine: &EngineHandle, operation: &str, request: &Value) -> Value {
    let answer = engine.call(operation, &request.to_string());
    serde_json::from_str(&answer.unwrap_or_else(|e| panic!("{operation}: {}", e.reason))).unwrap()
}

/// Runs one operation on `threads` threads; returns operations per second and sorted microseconds.
fn measure(
    engine: &EngineHandle,
    org: &str,
    column: &str,
    operation: &str,
    threads: usize,
    lasting: Duration,
) -> (f64, Vec<f64>) {
    let ready = Barrier::new(threads);
    let samples: Vec<Vec<f64>> = std::thread::scope(|scope| {
        let running: Vec<_> = (0..threads)
            .map(|t| {
                let ready = &ready;
                scope.spawn(move || {
                    // "jane.doe@example.com", 20 bytes.
                    let plain = "amFuZS5kb2VAZXhhbXBsZS5jb20=";
                    let context = json!({"table": "customers", "column": column,
                        "record_pk": [format!("{t}")], "org_id": org});
                    let mut protect = context.clone();
                    protect["plaintext_b64"] = json!(plain);
                    let mut open = context;
                    open["value"] = call(engine, "protect_field", &protect);
                    let search = json!({"table": "customers", "column": column,
                        "value": "jane.doe@example.com", "org_id": org});
                    let (name, request) = match operation {
                        "protect" => ("protect_field", protect),
                        "open" => ("open_field", open),
                        _ => ("blind_index_query", search),
                    };
                    let mut samples = Vec::with_capacity(1 << 16);
                    ready.wait();
                    let start = Instant::now();
                    while start.elapsed() < WARM_UP + lasting {
                        let begin = Instant::now();
                        let answer = call(engine, name, &request);
                        let took = begin.elapsed();
                        if operation == "open" {
                            assert_eq!(answer["plaintext_b64"], plain);
                        }
                        if begin.duration_since(start) >= WARM_UP {
                            samples.push(took.as_secs_f64() * 1e6);
                        }
                    }
                    samples
                })
            })
            .collect();
        running.into_iter().map(|r| r.join().unwrap()).collect()
    });
    let mut all: Vec<f64> = samples.into_iter().flatten().collect();
    all.sort_by(f64::total_cmp);
    (all.len() as f64 / lasting.as_secs_f64(), all)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (database, repetition) = (&args[1], &args[3]);
    let lasting = Duration::from_secs_f64(args[2].parse().unwrap());
    let threads: usize = args[4].parse().unwrap();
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
    let (org, service) = (uuid(1), format!("bench-{}", uuid(2)));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "BENCH"});
    let mut c = config("PQCA_PROV");
    c["provisioning"] = json!({"enforce_policy": false});
    let provisioning = ProvisioningHandle::open(&c.to_string()).unwrap();
    let add = |operation: &str, request: Value| {
        let answer = provisioning.call(operation, &request.to_string());
        answer.unwrap_or_else(|e| panic!("{operation}: {} {}", e.reason, e.message));
    };
    // Both are meant to resist quantum computers. Shared key: AES-256-CTR encryption and an
    // HMAC-SHA512 message authentication code. Public-key envelope: a data key for AES-256-CTR by
    // X25519MLKEM768 key encapsulation (a post-quantum hybrid), and ML-DSA-65 digital signatures
    // (security category 3); or ML-KEM-1024 and ML-DSA-87 (category 5).
    // `PQCA_BENCH_SETS` (comma-separated) measures only the sets named.
    let chosen = std::env::var("PQCA_BENCH_SETS").unwrap_or_default();
    let wanted = |set: &str| chosen.is_empty() || chosen.split(',').any(|c| c == set);
    for (column, kem, signature) in [
        ("shared_key", Value::Null, "HMAC-SHA512"),
        ("public_key_envelope", json!("X25519MLKEM768"), "ML-DSA-65"),
        (
            "public_key_envelope_category_5",
            json!("ML-KEM-1024"),
            "ML-DSA-87",
        ),
        // The two choices separately: key encapsulation with a MAC, a shared key with signatures.
        ("envelope_with_hmac", json!("X25519MLKEM768"), "HMAC-SHA512"),
        ("shared_key_with_ml_dsa", Value::Null, "ML-DSA-65"),
    ] {
        if !wanted(column) {
            continue;
        }
        let mut key = json!({"org_id": org, "key_label": column, "actor": actor,
            "encryption_algorithm": "AES-256-CTR", "ds_algorithm": signature,
            "blind_index_algorithm": "HMAC-SHA512"});
        if !kem.is_null() {
            key["kem_algorithm"] = kem;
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

    let mut c = config("PQCA_DB");
    c["service_name"] = json!(service);
    let engine = EngineHandle::open(&c.to_string()).unwrap();
    for (column, operation) in [
        ("shared_key", "protect"),
        ("shared_key", "open"),
        ("shared_key", "search"),
        ("public_key_envelope", "protect"),
        ("public_key_envelope", "open"),
        ("public_key_envelope_category_5", "protect"),
        ("public_key_envelope_category_5", "open"),
        ("envelope_with_hmac", "protect"),
        ("envelope_with_hmac", "open"),
        ("shared_key_with_ml_dsa", "protect"),
        ("shared_key_with_ml_dsa", "open"),
    ] {
        if !wanted(column) {
            continue;
        }
        let (rate, us) = measure(&engine, &org, column, operation, threads, lasting);
        let at = |percent: usize| us[(us.len() - 1) * percent / 100];
        println!(
            "{database},{column},{operation},{threads},{repetition},{rate:.0},{:.0},{:.0},{:.0}",
            at(50),
            at(95),
            at(99)
        );
    }
}
