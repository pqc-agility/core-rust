//! The adapter conformance suite (spec `conformance/adapters`) against MySQL 8.4, each port under
//! its documented role (environment as in `tests/mysql.rs`).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::string_slice
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use mysql::prelude::Queryable;
use pqc_agility_adapter_conformance::{
    Fixture, IMPLEMENTED, StorageTarget, SubjectRoles, Target, failures, run,
};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{BlindIndexMode, FieldPolicy};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_store_mysql::MySqlPool as Pool;
use pqc_agility_store_mysql::binding::{
    InlineField, InlineTable, MySqlInlineBinding, MySqlSidecarBinding,
};
use pqc_agility_store_mysql::dev::{DevProvisioner, DevSecretStore};
use pqc_agility_store_mysql::{MySqlConfig, MySqlStore};

const ACTOR: &str = "0190f1a2-0000-7000-8000-000000000001";
const APP: &str = "app_service_example";

struct MySqlFixture {
    dev: DevProvisioner,
    runtime: Pool,
}

impl Fixture for MySqlFixture {
    fn provision(&self, binding: &Binding, spec: &KeySetSpec) -> Result<(), String> {
        self.dev
            .provision(binding, spec)
            .map_err(|e| e.message().to_string())
    }
    fn set_status(&self, binding: &Binding, status: KeyStatus) -> Result<(), String> {
        self.dev
            .set_status(binding, status)
            .map_err(|e| e.message().to_string())
    }
    fn put_field_policy(
        &self,
        service: &str,
        table: &str,
        column: &str,
        policy: &FieldPolicy,
    ) -> Result<(), String> {
        let mode = match policy.blind_index {
            BlindIndexMode::None => "none",
            BlindIndexMode::Standalone => "standalone",
            BlindIndexMode::Compound => "compound",
        };
        let compound: Vec<&str> = policy.compound_columns.iter().map(String::as_str).collect();
        self.dev
            .put_field_policy(
                service,
                table,
                column,
                "sensitive_searchable",
                &policy.key_label,
                policy.data_subject_scope,
                mode,
                policy.normalization_rule.as_deref(),
                &compound,
            )
            .map_err(|e| e.message().to_string())
    }
    /// The inline table needs the business row before a value is written into it.
    fn prepare_row(
        &self,
        table: &str,
        record_pk: &[String],
        org_id: Option<&str>,
        data_subject_id: Option<&str>,
    ) -> Result<(), String> {
        if table != "customers_example" {
            return Ok(());
        }
        let pk = record_pk.first().ok_or("record key")?;
        self.runtime
            .get_conn()
            .and_then(|mut c| {
                c.exec_drop(
                    format!(
                        "INSERT INTO {APP}.customers_example (customer_id, org_id, data_subject_id, display_name, key_label, \
                         key_version, created_datetime, created_datetime_epoch) VALUES (?, ?, ?, 'conformance', 'conf-placeholder', 0, \
                         UTC_TIMESTAMP(6), 0)"
                    ),
                    (pk, org_id, data_subject_id),
                )
            })
            .map_err(|e| e.to_string())
    }
}

fn config(host: &str, port: u16, user: &str, password: &str) -> MySqlConfig {
    let mut c = MySqlConfig::new(host, user, password, ACTOR);
    c.port = port;
    c.app_schema = Some(APP.into());
    c.require_tls = false; // disposable test server
    c
}

#[test]
fn mysql_adapters_conform() {
    let (Ok(host), Ok(port)) = (
        std::env::var("PQCA_TEST_MYSQL_HOST"),
        std::env::var("PQCA_TEST_MYSQL_PORT"),
    ) else {
        eprintln!("skipped: PQCA_TEST_MYSQL_HOST / PQCA_TEST_MYSQL_PORT not set");
        return;
    };
    let port: u16 = port.parse().unwrap();
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    // One store per role, as deployed.
    let open = |user: &str, password: &str| {
        let c = config(&host, port, user, password);
        let pool = c.pool().unwrap();
        let secrets = Arc::new(DevSecretStore::new(pool.clone(), "security_keys_dev").unwrap());
        (
            pool.clone(),
            secrets.clone(),
            MySqlStore::with_pool(pool, &c, secrets),
        )
    };
    let (rt_pool, _, runtime) = open("pqca_rt", "rt-test-only");
    let (prov_pool, prov_secrets, provisioning) = open("pqca_prov", "prov-test-only");
    let (_, _, erasure) = open("pqca_erase", "erase-test-only");
    let fixture = MySqlFixture {
        dev: DevProvisioner::new(
            prov_pool,
            "security_keys",
            ACTOR,
            prov_secrets,
            chain.clone(),
        )
        .unwrap(),
        runtime: rt_pool.clone(),
    };
    let service = format!("conformance-{}", &chain.new_uuid_v7(1).unwrap()[24..]);
    let sidecar = MySqlSidecarBinding::new(
        rt_pool.clone(),
        &service,
        APP,
        "crypto_envelopes",
        chain.clone(),
    )
    .unwrap();
    let inline = MySqlInlineBinding::new(
        rt_pool,
        APP,
        vec![
            InlineTable::new("customers_example", &["customer_id"])
                .subject_column("data_subject_id")
                .row_version_column("row_version")
                .field(InlineField::new("email").searchable()),
        ],
    )
    .unwrap();
    let results = run(&Target {
        name: "mysql",
        chain: &chain,
        fixture: &fixture,
        metadata: Some(&runtime),
        policies: Some(&runtime),
        replay: Some(&runtime),
        subjects: Some(SubjectRoles {
            runtime: &runtime,
            provisioning: &provisioning,
            erasure: &erasure,
        }),
        storage: vec![
            StorageTarget {
                name: "sidecar",
                binding: &sidecar,
                rotation: &sidecar,
                table: "customers",
                column: "email",
            },
            StorageTarget {
                name: "inline",
                binding: &inline,
                rotation: &inline,
                table: "customers_example",
                column: "email",
            },
        ],
    });
    let ran: BTreeSet<&str> = results.iter().map(|r| r.id).collect();
    assert_eq!(ran, IMPLEMENTED.iter().copied().collect());
    for r in &results {
        eprintln!(
            "{} [{}]: {}",
            r.id,
            r.target,
            if r.outcome.is_ok() { "pass" } else { "FAIL" }
        );
    }
    assert_eq!(failures(&results), Vec::<String>::new());
}
