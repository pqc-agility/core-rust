//! The connection pool against MySQL or MariaDB (`PQCA_TEST_MYSQL_HOST`, `PQCA_TEST_MYSQL_PORT`).

#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::time::{Duration, Instant};

use mysql::prelude::Queryable;
use pqc_agility_store_mysql::{MySqlConfig, MySqlPool, PooledConn};

fn pool(max: usize) -> Option<MySqlPool> {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return None;
    };
    let actor = "0190f1a2-0000-7000-8000-000000000001";
    let mut c = MySqlConfig::new(host, "pqca_rt", "rt-test-only", actor);
    c.port = port.parse().unwrap();
    c.require_tls = false; // disposable test server
    c.pool_max = max;
    c.timeout = Duration::from_millis(800);
    Some(c.pool().unwrap())
}

fn number(conn: &mut PooledConn, sql: &str) -> u64 {
    conn.query_first(sql).unwrap().unwrap()
}

/// The answer of a statement that timed out must never reach the next statement.
#[test]
fn a_late_answer_is_not_used() {
    let Some(pool) = pool(1) else { return };
    let mut conn = pool.get_conn().unwrap();
    let before = number(&mut conn, "SELECT CONNECTION_ID()");
    let late: Result<Option<u64>, _> = conn.query_first("SELECT 7 + SLEEP(1.5)");
    assert!(late.is_err());
    drop(conn);
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        let mut conn = pool.get_conn().unwrap();
        assert_eq!(number(&mut conn, "SELECT 42"), 42);
        assert_ne!(number(&mut conn, "SELECT CONNECTION_ID()"), before);
    }
}

/// Connections that the server closed are replaced, and a full pool gives an error in time.
#[test]
fn closed_connections_and_a_full_pool() {
    let (Some(pool), Some(other)) = (pool(2), pool(1)) else {
        return;
    };
    let (mut a, mut b) = (pool.get_conn().unwrap(), pool.get_conn().unwrap());
    let ids = [&mut a, &mut b].map(|c| number(c, "SELECT CONNECTION_ID()"));
    let start = Instant::now();
    assert!(pool.get_conn().is_err());
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(700) && waited < Duration::from_secs(2));
    drop((a, b));

    let (mut a, mut b) = (pool.get_conn().unwrap(), pool.get_conn().unwrap());
    let ids_now = [&mut a, &mut b].map(|c| number(c, "SELECT CONNECTION_ID()"));
    assert!(ids_now.iter().all(|id| !ids.contains(id)), "held too long");
    drop((a, b));
    for id in ids_now {
        // A user may end its own sessions.
        other
            .get_conn()
            .unwrap()
            .query_drop(format!("KILL {id}"))
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(100));
    let (mut a, mut b) = (pool.get_conn().unwrap(), pool.get_conn().unwrap());
    let new = [&mut a, &mut b].map(|c| number(c, "SELECT CONNECTION_ID()"));
    assert!(new.iter().all(|id| !ids_now.contains(id)));
}
