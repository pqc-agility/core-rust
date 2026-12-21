//! Users issued by the OpenBao / Vault database secrets engine (role `pqca-runtime`, 30-second
//! lease, members of `pqca_runtime`), renewed by the pool. Needs `PQCA_TEST_MYSQL_HOST`,
//! `PQCA_TEST_MYSQL_PORT`, `PQCA_TEST_VAULT_DB_ADDR`, and `PQCA_TEST_VAULT_DB_TOKEN` (CI sets
//! them up for MySQL 8.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::sync::Arc;
use std::time::Duration;

use mysql::prelude::Queryable;
use pqc_agility_secrets_vault::{StaticToken, VaultConfig, VaultDatabaseCredentials};
use pqc_agility_store_mysql::{MySqlConfig, MySqlPool};

fn identity(pool: &MySqlPool) -> (String, String) {
    let mut c = pool.get_conn().unwrap();
    let row: Option<(String, String)> = c
        .query_first("SELECT CURRENT_USER(), CURRENT_ROLE()")
        .unwrap();
    row.unwrap()
}

#[test]
fn users_from_the_database_secrets_engine() {
    let vars = [
        "PQCA_TEST_MYSQL_HOST",
        "PQCA_TEST_MYSQL_PORT",
        "PQCA_TEST_VAULT_DB_ADDR",
        "PQCA_TEST_VAULT_DB_TOKEN",
    ]
    .map(|v| std::env::var(v).ok());
    let [Some(host), Some(port), Some(addr), Some(token)] = vars else {
        eprintln!("skipped: MySQL and OpenBao with the database secrets engine not set");
        return;
    };
    let mut server = VaultConfig::new(addr);
    server.allow_plain_http = true; // local test server
    let source = VaultDatabaseCredentials::new(
        &server,
        Arc::new(StaticToken::new(token)),
        "database",
        "pqca-runtime",
    )
    .unwrap();
    let mut c = MySqlConfig::new(host, "", "", "0190f1a2-0000-7000-8000-000000000001");
    c.port = port.parse().unwrap();
    c.require_tls = false; // disposable test server
    c.credentials = Some(Arc::new(source));
    let pool = c.pool().unwrap();

    let (user, role) = identity(&pool);
    assert!(
        !user.starts_with("root@") && !user.starts_with("pqca_"),
        "{user}"
    );
    assert!(role.contains("pqca_runtime"), "{role}");
    // The issued user has only the runtime role: no writes to the key metadata.
    let mut conn = pool.get_conn().unwrap();
    assert!(
        conn.query_drop("DELETE FROM security_keys.key_lifecycle_audit_log")
            .is_err()
    );
    drop(conn);

    // After two thirds of the lease, the next connection uses a newly issued user.
    std::thread::sleep(Duration::from_secs(21));
    let (renewed, role) = identity(&pool);
    assert_ne!(renewed, user, "renewed credentials");
    assert!(role.contains("pqca_runtime"), "{role}");
}
