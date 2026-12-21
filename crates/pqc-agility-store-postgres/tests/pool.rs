//! The connection pool against PostgreSQL (environment: see `conformance.rs`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::time::{Duration, Instant};

use pqc_agility_store_postgres::{PgConfig, PgConn, PgPool};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";

const TIMEOUT: Duration = Duration::from_secs(5);

fn pool(timeout: Duration) -> Option<PgPool> {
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
    Some(config.pool().unwrap())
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
