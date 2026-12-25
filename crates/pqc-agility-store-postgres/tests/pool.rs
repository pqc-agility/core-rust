//! The connection pool against PostgreSQL (environment: see `conformance.rs`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pqc_agility_core::engine::ReplayGuardStore;
use pqc_agility_core::wire::Channel;
use pqc_agility_store_postgres::dev::DevSecretStore;
use pqc_agility_store_postgres::{PgConfig, PgConn, PgPool, PgStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

const TIMEOUT: Duration = Duration::from_secs(5);

fn config(timeout: Duration) -> Option<PgConfig> {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_PG_HOST"),
        std::env::var("PQCA_TEST_PG_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set");
        return None;
    };
    let mut config = PgConfig::new(&host, "pqca_rt", "rt-test-only", ACTOR);
    config.port = port.parse().unwrap();
    config.ca_file = std::env::var_os("PQCA_TEST_PG_CA_FILE").map(Into::into);
    config.require_tls = config.ca_file.is_some();
    config.timeout = timeout;
    Some(config)
}

fn pool(timeout: Duration) -> Option<PgPool> {
    config(timeout).map(|c| c.pool().unwrap())
}

fn backend(conn: &mut PgConn) -> i32 {
    let row = conn
        .client()
        .unwrap()
        .query_one("SELECT pg_backend_pid()", &[]);
    row.unwrap().get(0)
}

/// After a server restart or a dropped connection, the next calls must not fail.
#[test]
fn closed_idle_connections_are_replaced() {
    let (Some(pool), Some(other)) = (pool(TIMEOUT), pool(TIMEOUT)) else {
        return;
    };
    let before = {
        let (mut a, mut b) = (pool.get().unwrap(), pool.get().unwrap());
        [backend(&mut a), backend(&mut b)]
    };
    // A user may end its own sessions.
    for pid in before {
        let mut conn = other.get().unwrap();
        let ended = conn
            .client()
            .unwrap()
            .query_one("SELECT pg_terminate_backend($1)", &[&pid]);
        assert!(ended.unwrap().get::<_, bool>(0));
    }
    std::thread::sleep(Duration::from_millis(1200));
    let (mut a, mut b) = (pool.get().unwrap(), pool.get().unwrap());
    for pid in [backend(&mut a), backend(&mut b)] {
        assert!(!before.contains(&pid));
    }
}

/// When every connection breaks at once (a server restart, a network cut), the first call that
/// meets a broken one fails and the pool checks the others: one error, not one per connection.
#[test]
fn one_break_costs_one_error() {
    let (Some(pool), Some(other)) = (pool(TIMEOUT), pool(TIMEOUT)) else {
        return;
    };
    let before: Vec<i32> = {
        let mut held: Vec<PgConn> = (0..4).map(|_| pool.get().unwrap()).collect();
        held.iter_mut().map(backend).collect()
    };
    for pid in &before {
        let mut conn = other.get().unwrap();
        let ended = conn
            .client()
            .unwrap()
            .query_one("SELECT pg_terminate_backend($1)", &[pid]);
        assert!(ended.unwrap().get::<_, bool>(0));
    }
    // Well within the time after which idle connections are checked anyway.
    std::thread::sleep(Duration::from_millis(100));
    let mut errors = 0;
    for _ in 0..4 {
        let mut conn = pool.get().unwrap();
        match conn
            .client()
            .unwrap()
            .query_one("SELECT pg_backend_pid()", &[])
        {
            Ok(row) => assert!(!before.contains(&row.get::<_, i32>(0))),
            Err(_) => errors += 1,
        }
    }
    assert!(errors <= 1, "{errors} calls failed after one break");
}

/// A relay to the test server on 127.0.0.1 that, while `silent` is set, accepts connections and
/// says nothing, as a proxy holding them would; afterwards it forwards them.
fn relay(silent: Arc<AtomicBool>) -> u16 {
    let target = (
        std::env::var("PQCA_TEST_PG_HOST").unwrap(),
        std::env::var("PQCA_TEST_PG_PORT")
            .unwrap()
            .parse::<u16>()
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for client in listener.incoming() {
            let client = client.unwrap();
            if silent.load(Ordering::SeqCst) {
                held.push(client);
                continue;
            }
            let server = TcpStream::connect((target.0.as_str(), target.1)).unwrap();
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    port
}

/// Behind a proxy that holds connection attempts without answering, every attempt gives up its
/// place in the pool when its caller's wait ends, so the pool connects as soon as the server
/// answers again; and it stops starting attempts once twice `pool_max` are left waiting.
#[test]
fn unanswered_connection_attempts_give_up_their_place() {
    let Some(mut c) = config(Duration::from_millis(500)) else {
        return;
    };
    let silent = Arc::new(AtomicBool::new(true));
    c.host = "127.0.0.1".into();
    c.port = relay(silent.clone());
    c.pool_max = 2;
    let pool = c.pool().unwrap();
    // Every place holds an attempt that is never answered.
    for _ in 0..2 {
        let start = Instant::now();
        assert!(pool.get().is_err());
        assert!(start.elapsed() < Duration::from_millis(1500));
    }
    // The server answers again: the next call connects within its time limit.
    silent.store(false, Ordering::SeqCst);
    let mut conn = pool.get().unwrap();
    assert!(backend(&mut conn) > 0);
    drop(conn);
    // Twice pool_max waiting attempts: the next call fails at once instead of starting more.
    silent.store(true, Ordering::SeqCst);
    // Hold the idle connection, so that the next calls must connect.
    let _held = pool.get().unwrap();
    for _ in 0..2 {
        assert!(pool.get().is_err());
    }
    let start = Instant::now();
    let refused = pool.get();
    assert!(refused.is_err());
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "{:?}",
        start.elapsed()
    );
}

/// A statement that hangs ends at the timeout, and the connection stays usable.
#[test]
fn a_statement_ends_at_the_timeout() {
    let Some(pool) = pool(Duration::from_millis(500)) else {
        return;
    };
    let mut conn = pool.get().unwrap();
    let start = Instant::now();
    let error = conn
        .client()
        .unwrap()
        .batch_execute("SELECT pg_sleep(20)")
        .unwrap_err();
    assert_eq!(error.code().unwrap().code(), "57014");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(400) && elapsed < Duration::from_secs(10));
    backend(&mut conn);
}

/// Times are stored in UTC, whatever the time zone of the session.
#[test]
fn times_do_not_depend_on_the_session_time_zone() {
    let Some(mut config) = config(TIMEOUT) else {
        return;
    };
    config.pool_max = 1; // The store uses the connection whose time zone is changed here.
    config.app_schema = Some("app_service_example".into());
    let pool = config.pool().unwrap();
    let id: String = {
        let mut conn = pool.get().unwrap();
        let client = conn.client().unwrap();
        client.execute("SET TIME ZONE 'Asia/Kolkata'", &[]).unwrap();
        let row = client.query_one("SELECT gen_random_uuid()::text", &[]);
        row.unwrap().get(0)
    };
    let secrets = Arc::new(DevSecretStore::new(pool.clone(), "security_keys_dev").unwrap());
    let store = PgStore::with_pool(pool.clone(), &config, secrets).unwrap();
    let expires_at_ms: u64 = 1_900_000_000_000;
    assert!(
        store
            .record(ACTOR, Channel::Webhook, &id, expires_at_ms)
            .unwrap()
    );
    let mut conn = pool.get().unwrap();
    let row = conn.client().unwrap().query_one(
        "SELECT (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint \
         FROM app_service_example.wire_replay_guard WHERE message_id = $1::text::uuid",
        &[&id],
    );
    assert_eq!(row.unwrap().get::<_, i64>(0), 1_900_000_000_000);
}
