//! Dynamic credentials: the pool is rebuilt with newly issued credentials once the current ones
//! are due for renewal (against MySQL 8.4 or MariaDB; set `PQCA_TEST_MYSQL_HOST` and
//! `PQCA_TEST_MYSQL_PORT`). The source here alternates between two of the CI test users, as a
//! secrets engine issues a new user on each renewal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mysql::prelude::Queryable;
use pqc_agility_core::credentials::{DatabaseCredential, DatabaseCredentials};
use pqc_agility_core::engine::{StoreError, StoreResult};
use pqc_agility_store_mysql::MySqlConfig;
use zeroize::Zeroizing;

/// Issues `pqca_rt` then `pqca_prov` alternately, each due for renewal `lease` after issue;
/// fails while `failing` is set.
struct Alternating {
    issued: AtomicUsize,
    lease: Duration,
    failing: std::sync::atomic::AtomicBool,
}

impl DatabaseCredentials for Alternating {
    fn current(&self) -> StoreResult<DatabaseCredential> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(StoreError::unavailable("secrets engine unavailable"));
        }
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        let (user, password) = if n.is_multiple_of(2) {
            ("pqca_rt", "rt-test-only")
        } else {
            ("pqca_prov", "prov-test-only")
        };
        Ok(DatabaseCredential {
            username: user.into(),
            password: Zeroizing::new(password.into()),
            renew_at: Instant::now().checked_add(self.lease),
        })
    }
}

fn current_user(pool: &pqc_agility_store_mysql::MySqlPool) -> String {
    let mut c = pool.get_conn().unwrap();
    let user: Option<String> = c.query_first("SELECT CURRENT_USER()").unwrap();
    user.unwrap().split('@').next().unwrap().to_owned()
}

#[test]
fn pool_is_rebuilt_with_renewed_credentials() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return;
    };
    let source = Arc::new(Alternating {
        issued: AtomicUsize::new(0),
        lease: Duration::from_secs(1),
        failing: std::sync::atomic::AtomicBool::new(false),
    });
    let mut c = MySqlConfig::new(host, "", "", "0190f1a2-0000-7000-8000-000000000001");
    c.port = port.parse().unwrap();
    c.require_tls = false; // disposable test server
    assert!(c.pool().is_err(), "no user, password, or credentials");
    c.credentials = Some(source.clone());
    let pool = c.pool().unwrap();
    assert_eq!(current_user(&pool), "pqca_rt");
    assert_eq!(current_user(&pool), "pqca_rt", "not yet due");

    // A connection checked out before renewal finishes on the previous pool.
    let mut held = pool.get_conn().unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(current_user(&pool), "pqca_prov", "renewed");
    let still: Option<String> = held.query_first("SELECT CURRENT_USER()").unwrap();
    assert!(still.unwrap().starts_with("pqca_rt@"));
    drop(held);

    // If renewal fails, the current pool keeps serving (its lease has not ended) and the next
    // call tries again.
    source.failing.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(current_user(&pool), "pqca_prov");
    source.failing.store(false, Ordering::SeqCst);
    assert_eq!(
        current_user(&pool),
        "pqca_rt",
        "renewed after the failure cleared"
    );

    // Without any working credentials, opening fails without details from the secrets engine.
    source.failing.store(true, Ordering::SeqCst);
    let e = c.pool().unwrap_err();
    assert!(!e.message().contains("secrets engine"), "{e:?}");
}
