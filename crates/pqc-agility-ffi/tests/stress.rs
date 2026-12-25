//! One engine under stress, as an application uses it: many threads, a small pool, and a network
//! that becomes slow, fails, or goes silent. Every call must return a correct value or a clear
//! error, in bounded time, and the engine must recover by itself. About 20 seconds.
//!
//! Environment: `PQCA_STRESS=postgresql` or `mysql` (also for MariaDB), and `PQCA_TEST_PG_HOST`,
//! `_PORT`, `_CA_FILE`, or the same with `PQCA_TEST_MYSQL` (over TLS, as in production).

// Tests may panic: a failed assertion or unwrap is a test failure.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqc_agility::{EngineHandle, ProvisioningHandle};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(1);

/// A TCP proxy in front of the database.
#[derive(Default)]
struct Network {
    delay_ms: AtomicU64,
    /// Bytes stay unanswered while connections remain open: a frozen server.
    silent: AtomicBool,
    /// Connections are closed at once: a server that is down.
    down: AtomicBool,
    sockets: Mutex<Vec<TcpStream>>,
}

impl Network {
    fn start(target: String) -> (Arc<Self>, u16) {
        let net = Arc::new(Self::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = net.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                if shared.down.load(SeqCst) {
                    continue;
                }
                let Ok(server) = TcpStream::connect(&target) else {
                    continue;
                };
                for s in [&client, &server] {
                    s.set_nodelay(true).unwrap();
                    shared.sockets.lock().unwrap().push(s.try_clone().unwrap());
                }
                for (from, to) in [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ] {
                    let net = shared.clone();
                    std::thread::spawn(move || net.pump(from, to));
                }
            }
        });
        (net, port)
    }

    fn pump(&self, mut from: TcpStream, mut to: TcpStream) {
        let mut buf = [0u8; 16384];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            std::thread::sleep(Duration::from_millis(self.delay_ms.load(SeqCst)));
            while self.silent.load(SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            if to.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Both);
        let _ = from.shutdown(Shutdown::Both);
    }

    fn cut(&self) {
        for s in self.sockets.lock().unwrap().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

fn role(
    prefix: &str,
    user: &str,
    password: &str,
    (host, port): (&str, &str),
    ca: &str,
    pool: usize,
) {
    for (k, v) in [
        ("HOST", host),
        ("PORT", port),
        ("USER", user),
        ("PASSWORD", password),
        ("ACTOR_ID", "0190f1a2-0000-7000-8000-000000000001"),
        ("CA_FILE", ca),
        ("POOL_MAX", &pool.to_string()),
        ("TIMEOUT_MS", &TIMEOUT.as_millis().to_string()),
    ] {
        // SAFETY: test-only; set before any thread of this test reads the environment.
        unsafe { std::env::set_var(format!("{prefix}_{k}"), v) };
    }
}

fn uuid(n: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let mut random = [0u8; 10];
    random[2..].copy_from_slice(&n.to_be_bytes());
    pqc_agility_core::ids::uuid_v7(now.unwrap().as_millis() as u64, &random)
}

fn call(engine: &EngineHandle, operation: &str, request: &Value) -> Result<Value, String> {
    match engine.call(operation, &request.to_string()) {
        Ok(text) => Ok(serde_json::from_str(&text).unwrap()),
        Err(e) => Err(e.reason),
    }
}

/// What the threads of one phase saw.
#[derive(Default)]
struct Seen {
    ok: usize,
    errors: BTreeMap<String, usize>,
    ms: Vec<f64>,
    last_error: Option<Duration>,
}

impl Seen {
    fn at(&self, percent: usize) -> f64 {
        self.ms[(self.ms.len() - 1) * percent / 100]
    }
}

/// `threads` threads protect a value and open it again until `lasting` has passed. A wrong value
/// fails the test; an error is counted.
fn load(engine: &EngineHandle, org: &str, threads: usize, lasting: Duration, name: &str) -> Seen {
    let seen = Mutex::new(Seen::default());
    let start = Instant::now();
    std::thread::scope(|scope| {
        for t in 0..threads {
            let seen = &seen;
            scope.spawn(move || {
                let mut n = 0u32;
                while start.elapsed() < lasting {
                    n += 1;
                    let text = format!("dGhyZWFk{t:04}{n:08}"); // valid Base64
                    let mut request = json!({"table": "customers", "column": "email",
                        "record_pk": [format!("{t}-{n}")], "org_id": org, "plaintext_b64": text});
                    let begin = Instant::now();
                    let result = call(engine, "protect_field", &request).and_then(|stored| {
                        request["value"] = stored;
                        let fields = request.as_object_mut().unwrap();
                        fields.remove("plaintext_b64");
                        fields.remove("org_id"); // opening reads the org from the value
                        call(engine, "open_field", &request)
                    });
                    let took = begin.elapsed();
                    let mut seen = seen.lock().unwrap();
                    seen.ms.push(took.as_secs_f64() * 1000.0);
                    match result {
                        Ok(opened) => {
                            assert_eq!(opened["plaintext_b64"], text.as_str(), "a wrong value");
                            seen.ok += 1;
                        }
                        Err(reason) => {
                            *seen.errors.entry(reason).or_default() += 1;
                            seen.last_error = Some(start.elapsed());
                        }
                    }
                }
            });
        }
    });
    let mut seen = seen.into_inner().unwrap();
    seen.ms.sort_by(f64::total_cmp);
    eprintln!(
        "{name}: {} ok, errors {:?}, ms: median {:.1}, 99% {:.1}, slowest {:.0}",
        seen.ok,
        seen.errors,
        seen.at(50),
        seen.at(99),
        seen.at(100)
    );
    seen
}

fn only_unavailable(seen: &Seen) {
    assert!(seen.errors.keys().all(|r| r == "store_unavailable"));
}

#[test]
fn engine_under_stress() {
    let Ok(kind) = std::env::var("PQCA_STRESS") else {
        eprintln!("skipped: PQCA_STRESS is not set");
        return;
    };
    let var = |name: &str| {
        let database = if kind == "mysql" { "MYSQL" } else { "PG" };
        std::env::var(format!("PQCA_TEST_{database}_{name}")).unwrap()
    };
    let (host, port, ca) = (var("HOST"), var("PORT"), var("CA_FILE"));
    let (net, proxy) = Network::start(format!("{host}:{port}"));
    // Two: the development secret store takes a second connection while a key is added.
    role(
        "PQCA_STRESS_PROV",
        "pqca_prov",
        "prov-test-only",
        (&host, &port),
        &ca,
        2,
    );
    role(
        "PQCA_STRESS_RT",
        "pqca_rt",
        "rt-test-only",
        ("127.0.0.1", &proxy.to_string()),
        &ca,
        4,
    );
    let config = |prefix: &str| {
        json!({"config_version": 1, "profile": "development", "io": "rust",
            "crypto": {"core_providers": ["aws-lc"]},
            "database": {"kind": kind, "env_prefix": prefix},
            "secrets": {"kind": "dev_database"}})
    };
    let (org, service) = (uuid(1), format!("stress-{}", &uuid(2)[24..]));
    let actor = json!({"actor_id": uuid(3), "correlation_id": uuid(4), "request_ref": "S-1"});
    let mut c = config("PQCA_STRESS_PROV");
    c["provisioning"] = json!({"enforce_policy": false});
    let prov = ProvisioningHandle::open(&c.to_string()).unwrap();
    for (operation, request) in [
        (
            "add_key_version",
            json!({"org_id": org, "key_label": "stress", "actor": actor,
            "encryption_algorithm": "AES-256-CTR", "ds_algorithm": "HMAC-SHA512"}),
        ),
        (
            "upsert_field_policy",
            json!({"service_name": service, "table_name": "customers",
            "column_name": "email", "classification": "sensitive", "key_label": "stress",
            "actor": actor}),
        ),
    ] {
        prov.call(operation, &request.to_string()).unwrap();
    }
    let mut c = config("PQCA_STRESS_RT");
    c["service_name"] = json!(service);
    let engine = EngineHandle::open(&c.to_string()).unwrap();
    let run =
        |threads, ms, name: &str| load(&engine, &org, threads, Duration::from_millis(ms), name);

    // 64 threads share 4 connections: they wait their turn, and nothing fails.
    let seen = run(64, 3000, "too many requests");
    assert!(seen.ok > 100 && seen.errors.is_empty());

    // Each round trip takes 300 ms, so most threads wait longer than the timeout.
    net.delay_ms.store(150, SeqCst);
    let seen = run(64, 3000, "slow database, full pool");
    only_unavailable(&seen);
    assert!(!seen.errors.is_empty() && seen.at(100) < 6000.0);
    net.delay_ms.store(0, SeqCst);
    let seen = run(16, 1000, "after the slow phase");
    assert!(seen.ok > 50 && seen.errors.is_empty());

    // The database goes away under load for one second and comes back.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            net.down.store(true, SeqCst);
            net.cut();
            std::thread::sleep(Duration::from_secs(1));
            net.down.store(false, SeqCst);
        });
        let seen = run(16, 3000, "restart under load");
        only_unavailable(&seen);
        assert!(!seen.errors.is_empty());
        assert!(
            seen.last_error.unwrap() < Duration::from_millis(2500),
            "slow recovery"
        );
    });
    let seen = run(16, 1000, "after the restart");
    assert!(seen.ok > 50 && seen.errors.is_empty());

    // The server stops answering, but its connections stay open.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            net.silent.store(true, SeqCst);
            // Ends the test instead of hanging if a call never returns.
            std::thread::sleep(Duration::from_secs(8));
            net.silent.store(false, SeqCst);
        });
        let seen = run(16, 3000, "frozen database");
        only_unavailable(&seen);
        assert!(
            !seen.errors.is_empty() && seen.at(100) < 6000.0,
            "a call hung"
        );
    });
    let seen = run(16, 1000, "after the freeze");
    assert!(seen.ok > 50 && seen.errors.is_empty());
}
