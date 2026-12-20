//! The suite against the in-memory reference adapters, and the catalogue completeness check.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use pqc_agility_adapter_conformance::{
    Fixture, IMPLEMENTED, StorageTarget, SubjectRoles, Target, failures, run,
};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::FieldPolicy;
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::storage::MemoryStorageBinding;
use pqc_agility_provider_aws_lc::AwsLcProvider;

struct MemoryFixture {
    store: Arc<MemoryStore>,
    chain: Arc<ProviderChain>,
}

impl Fixture for MemoryFixture {
    fn provision(&self, binding: &Binding, spec: &KeySetSpec) -> Result<(), String> {
        self.store
            .provision(&self.chain, binding, spec)
            .map_err(|e| e.to_string())
    }
    fn set_status(&self, binding: &Binding, status: KeyStatus) -> Result<(), String> {
        self.store.set_status(binding, status);
        Ok(())
    }
    fn put_field_policy(
        &self,
        service: &str,
        table: &str,
        column: &str,
        policy: &FieldPolicy,
    ) -> Result<(), String> {
        self.store
            .put_policy(service, table, column, policy.clone());
        Ok(())
    }
}

#[test]
fn memory_adapters_conform() {
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let binding = MemoryStorageBinding::new();
    let fixture = MemoryFixture {
        store: store.clone(),
        chain: chain.clone(),
    };
    let subjects: &dyn pqc_agility_core::subject::DataSubjectKeyRepository = store.as_ref();
    let target = Target {
        name: "memory",
        chain: &chain,
        fixture: &fixture,
        metadata: Some(store.as_ref()),
        policies: Some(store.as_ref()),
        replay: Some(store.as_ref()),
        subjects: Some(SubjectRoles {
            runtime: subjects,
            provisioning: subjects,
            erasure: subjects,
        }),
        storage: vec![StorageTarget {
            name: "memory-sidecar",
            binding: &binding,
            rotation: &binding,
            table: "customers",
            column: "email",
        }],
    };
    let results = run(&target);
    let ran: BTreeSet<&str> = results.iter().map(|r| r.id).collect();
    assert_eq!(
        ran,
        IMPLEMENTED.iter().copied().collect(),
        "every scenario ran"
    );
    assert_eq!(failures(&results), Vec::<String>::new());
}

#[test]
fn catalogue_and_runner_agree() {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    let path = dir.join("conformance/adapters/adapter-scenarios-v1.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let port: BTreeSet<String> = doc["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["level"] == "port")
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    let implemented: BTreeSet<String> = IMPLEMENTED.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        port, implemented,
        "catalogue port scenarios and the runner differ"
    );
}

/// A replay guard that forgets message identifiers: the suite must catch it.
struct ForgetfulReplayGuard(Arc<MemoryStore>);

impl pqc_agility_core::engine::ReplayGuardStore for ForgetfulReplayGuard {
    fn seen(
        &self,
        _sender: &str,
        _channel: pqc_agility_core::wire::Channel,
        _message_id: &str,
    ) -> pqc_agility_core::engine::StoreResult<bool> {
        Ok(false)
    }
    fn record(
        &self,
        _sender: &str,
        _channel: pqc_agility_core::wire::Channel,
        _message_id: &str,
        _expires_at_ms: u64,
    ) -> pqc_agility_core::engine::StoreResult<bool> {
        Ok(true)
    }
    fn last_sequence(
        &self,
        sender: &str,
        channel: pqc_agility_core::wire::Channel,
        session_id: &str,
        stream_id: u64,
    ) -> pqc_agility_core::engine::StoreResult<Option<u64>> {
        self.0.last_sequence(sender, channel, session_id, stream_id)
    }
    fn advance_sequence(
        &self,
        sender: &str,
        channel: pqc_agility_core::wire::Channel,
        session_id: &str,
        stream_id: u64,
        sequence: u64,
    ) -> pqc_agility_core::engine::StoreResult<bool> {
        self.0
            .advance_sequence(sender, channel, session_id, stream_id, sequence)
    }
}

#[test]
fn a_faulty_adapter_fails_the_suite() {
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let fixture = MemoryFixture {
        store: store.clone(),
        chain: chain.clone(),
    };
    let faulty = ForgetfulReplayGuard(store);
    let results = run(&Target {
        name: "faulty",
        chain: &chain,
        fixture: &fixture,
        metadata: None,
        policies: None,
        replay: Some(&faulty),
        subjects: None,
        storage: Vec::new(),
    });
    let failed: BTreeSet<&str> = results
        .iter()
        .filter(|r| r.outcome.is_err())
        .map(|r| r.id)
        .collect();
    assert!(
        failed.contains("RG-01") && failed.contains("RG-05"),
        "{failed:?}"
    );
    assert!(!failed.contains("RG-03"), "sequences still conform");
}
