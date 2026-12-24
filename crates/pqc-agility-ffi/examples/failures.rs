//! Steady load while `benchmarks/failures.sh` breaks the database, the secrets store or the
//! network: one `Engine` protects, searches and opens fields on several threads, and also opens
//! values it protected earlier, and reports once a second what worked, what failed and why, and
//! how long the slowest call took.
//!
//! Arguments: database name for the output, seconds, threads, rounds per second and thread.
//! Connection settings: `PQCA_PROV_*` and `PQCA_DB_*`, as for the library.
//! Options, as environment variables:
//! - `PQCA_BENCH_SECRETS=vault_kv`: keys in Vault or OpenBao KV version 2; provisioning writes
//!   them with `PQCA_VAULT_*`, the engine reads them with `PQCA_VAULTRT_*`.
//! - `PQCA_BENCH_KEY_TTL`: seconds a key stays in the engine's cache (default 300).
//! - `PQCA_BENCH_PHASE`: a file whose text names the current fault; copied into each line.
//! - `PQCA_BENCH_COUNT=n`: instead, for each set of algorithms, n protects, then n searches, then n
//!   opens, one at a time and one second apart, and one line for each: set, operation, n, and the
//!   start and end in Unix milliseconds (to count the secrets store's requests in that window).
//!
//! Output, one line a second: database, second, phase, correct rounds, failed rounds, failure
//! reasons with counts (`reason:count` separated by `;`), 99% and slowest round in milliseconds,
//! resident memory in KiB, open files, threads. A wrong value stops the program with a panic.

// A measuring tool: it stops at a wrong value.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use pqc_agility::{EngineHandle, ProvisioningHandle};
use serde_json::{Value, json};

/// Values each thread keeps, to open again later.
const KEEP: usize = 64;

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

/// What a thread protected earlier: the request without the value, the stored value, the plaintext.
type Kept = (Value, Value, String);

/// Protects a value, checks that a search finds it, opens it, and opens one kept from earlier.
fn round(
    engine: &EngineHandle,
    org: &str,
    column: &str,
    t: usize,
    n: u64,
    kept: &mut Vec<Kept>,
) -> Result<(), String> {
    let plain = B64.encode(format!("person-{t}-{n}@example.com"));
    let mut request = json!({"table": "customers", "column": column, "org_id": org,
        "record_pk": [format!("{t}-{n}")], "plaintext_b64": plain});
    let stored = call(engine, "protect_field", &request)?;
    let search = json!({"table": "customers", "column": column, "org_id": org,
        "value": format!("person-{t}-{n}@example.com")});
    let found = call(engine, "blind_index_query", &search)?;
    assert_eq!(found["blind_indexes"][0], stored["blind_index"], "search");
    request.as_object_mut().unwrap().remove("plaintext_b64");
    request["value"] = stored.clone();
    let opened = call(engine, "open_field", &request)?;
    assert_eq!(opened["plaintext_b64"], plain.as_str(), "a wrong value");
    if !kept.is_empty() {
        let (earlier, value, text) = &kept[n as usize % kept.len()];
        let mut again = earlier.clone();
        again["value"] = value.clone();
        let opened = call(engine, "open_field", &again)?;
        assert_eq!(
            opened["plaintext_b64"],
            text.as_str(),
            "a wrong earlier value"
        );
    }
    if kept.len() < KEEP {
        request.as_object_mut().unwrap().remove("value");
        kept.push((request, stored, plain));
    }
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

/// `PQCA_BENCH_COUNT`: each operation n times, in windows a second apart.
fn count(engine: &EngineHandle, org: &str, columns: &[&str], n: u64) {
    let now = || {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        t.unwrap().as_millis()
    };
    for column in columns {
        let plain = B64.encode("jane.doe@example.com");
        let context = json!({"table": "customers", "column": column, "org_id": org,
            "record_pk": ["count"]});
        let mut protect = context.clone();
        protect["plaintext_b64"] = json!(plain);
        let stored = call(engine, "protect_field", &protect).unwrap();
        let mut open = context;
        open["value"] = stored;
        let search = json!({"table": "customers", "column": column, "org_id": org,
            "value": "jane.doe@example.com"});
        for (operation, name, request) in [
            ("protect", "protect_field", &protect),
            ("search", "blind_index_query", &search),
            ("open", "open_field", &open),
        ] {
            std::thread::sleep(Duration::from_secs(1));
            let begin = now();
            for _ in 0..n {
                call(engine, name, request).unwrap();
            }
            let end = now();
            println!("{column},{operation},{n},{begin},{end}");
        }
    }
    std::thread::sleep(Duration::from_secs(1));
}

/// Since the last report: milliseconds of each round (correct or failed), failures by reason.
#[derive(Default)]
struct Seen {
    ok: u64,
    took: Vec<u64>,
    reasons: BTreeMap<String, u64>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let database = &args[1];
    let seconds: u32 = args[2].parse().unwrap();
    let threads: usize = args[3].parse().unwrap();
    let every = Duration::from_secs_f64(1.0 / args[4].parse::<f64>().unwrap());
    let kind = if database.starts_with("PostgreSQL") {
        "postgresql"
    } else {
        "mysql"
    };
    let vault = std::env::var("PQCA_BENCH_SECRETS").as_deref() == Ok("vault_kv");
    let ttl: u64 = std::env::var("PQCA_BENCH_KEY_TTL").map_or(300, |v| v.parse().unwrap());
    let config = |prefix: &str, secrets: &str| {
        let secrets = if vault {
            json!({"kind": "vault_kv", "env_prefix": secrets})
        } else {
            json!({"kind": "dev_database"})
        };
        json!({"config_version": 1, "profile": "development", "io": "rust",
            "crypto": {"core_providers": ["aws-lc"]},
            "database": {"kind": kind, "env_prefix": prefix},
            "secrets": secrets, "cache": {"key_ttl_seconds": ttl}})
    };
    let (org, service) = (uuid(1), format!("failures-{}", uuid(2)));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "FAILURES"});
    let mut c = config("PQCA_PROV", "PQCA_VAULT");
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

    let mut c = config("PQCA_DB", "PQCA_VAULTRT");
    c["service_name"] = json!(service);
    let engine = EngineHandle::open(&c.to_string()).unwrap();
    if let Ok(n) = std::env::var("PQCA_BENCH_COUNT") {
        count(&engine, &org, &columns, n.parse().unwrap());
        return;
    }
    let phase_file = std::env::var("PQCA_BENCH_PHASE").ok();
    let phase = || {
        phase_file
            .as_deref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map_or_else(String::new, |p| p.trim().to_owned())
    };
    let seen: Mutex<Seen> = Mutex::default();
    let start = Instant::now();
    let end = start + Duration::from_secs(u64::from(seconds));
    std::thread::scope(|scope| {
        for t in 0..threads {
            let (engine, org, seen) = (&engine, &org, &seen);
            scope.spawn(move || {
                let (mut n, mut kept) = (0u64, Vec::with_capacity(KEEP));
                let mut due = Instant::now();
                while due < end {
                    std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    let begin = Instant::now();
                    let result = round(engine, org, columns[t % columns.len()], t, n, &mut kept);
                    let took = begin.elapsed().as_millis() as u64;
                    n += 1;
                    // After a pause, continue at the same rate instead of catching up.
                    due = (due + every).max(Instant::now());
                    let mut seen = seen.lock().unwrap();
                    seen.took.push(took);
                    match result {
                        Ok(()) => seen.ok += 1,
                        Err(reason) => *seen.reasons.entry(reason).or_default() += 1,
                    }
                }
            });
        }
        for second in 1..=seconds {
            let at = start + Duration::from_secs(u64::from(second));
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            let Seen {
                ok,
                mut took,
                reasons,
            } = std::mem::take(&mut *seen.lock().unwrap());
            took.sort_unstable();
            let p99 = took.get(took.len().saturating_sub(1) * 99 / 100).copied();
            let failed: u64 = reasons.values().sum();
            let reasons: Vec<String> = reasons.iter().map(|(r, n)| format!("{r}:{n}")).collect();
            let (memory, files, tasks) = process();
            println!(
                "{database},{second},{},{ok},{failed},{},{},{},{memory},{files},{tasks}",
                phase(),
                reasons.join(";"),
                p99.unwrap_or(0),
                took.last().copied().unwrap_or(0)
            );
        }
    });
}
