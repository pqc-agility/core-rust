//! Adapter conformance suite (spec `conformance/adapters/adapter-scenarios-v1.json`).
//!
//! Runs the catalogue's port scenarios against any implementation of the storage ports, through
//! the port traits only. Each adapter supplies a [`Fixture`] for setup (provisioning key versions,
//! statuses, field policies, business rows) and its port implementations—one per database role
//! where the adapter splits privileges, so the scenarios run exactly as deployed.
//!
//! Every scenario uses fresh identifiers, so the suite can run repeatedly against a shared
//! database. A failing scenario is reported, never panicked on; [`run`] returns one result per
//! scenario and target.

use std::time::{SystemTime, UNIX_EPOCH};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus};
use pqc_agility_core::engine::{
    BlindIndexMode, FieldPolicy, FieldPolicyRepository, KeyMetadataRepository, ReplayGuardStore,
    StoreResult,
};
use pqc_agility_core::memory::KeySetSpec;
use pqc_agility_core::storage::{RotationSource, StorageBinding, StoredValue};
use pqc_agility_core::subject::{DataSubjectKeyRepository, WrappedSubjectKey};
use pqc_agility_core::wire::Channel;

mod scenarios;

/// Port scenarios implemented here; the catalogue's `port` scenarios must equal this list.
pub const IMPLEMENTED: &[&str] = &[
    "KM-01", "KM-02", "KM-03", "KM-04", "FP-01", "RG-01", "RG-02", "RG-03", "RG-04", "RG-05",
    "DS-01", "DS-02", "DS-03", "DS-04", "DS-05", "DS-06", "DS-07", "DS-08", "EK-01", "EK-02",
    "SB-01", "SB-02", "SB-03", "SB-04", "RS-01",
];

/// Setup operations an adapter provides for the scenarios.
pub trait Fixture: Sync {
    /// Provisions a key version (encryption, signature, and blind-index keys) in `active` state.
    fn provision(&self, binding: &Binding, spec: &KeySetSpec) -> Result<(), String>;
    /// Sets the status of a key version.
    fn set_status(&self, binding: &Binding, status: KeyStatus) -> Result<(), String>;
    /// Stores a field policy.
    fn put_field_policy(
        &self,
        service: &str,
        table: &str,
        column: &str,
        policy: &FieldPolicy,
    ) -> Result<(), String>;
    /// Creates the business row a value will be written to (inline binding); nothing for adapters
    /// that store values separately.
    fn prepare_row(
        &self,
        _table: &str,
        _record_pk: &[String],
        _org_id: Option<&str>,
        _data_subject_id: Option<&str>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The subject-key port, one implementation per database role (the same one when the adapter
/// does not split privileges).
#[derive(Clone, Copy)]
pub struct SubjectRoles<'a> {
    /// Runtime: insert, find, tombstone checks.
    pub runtime: &'a dyn DataSubjectKeyRepository,
    /// Provisioning: rewrap and stale-key scans.
    pub provisioning: &'a dyn DataSubjectKeyRepository,
    /// Erasure operator: legal holds, deferral, deletion, tombstones, reinstatement.
    pub erasure: &'a dyn DataSubjectKeyRepository,
}

/// A storage binding under test, with the table and searchable column its values go to.
#[derive(Clone, Copy)]
pub struct StorageTarget<'a> {
    /// Name in the results (for example, `sidecar`).
    pub name: &'a str,
    /// The binding.
    pub binding: &'a dyn StorageBinding,
    /// Its rotation read side.
    pub rotation: &'a dyn RotationSource,
    /// Table name the binding accepts.
    pub table: &'a str,
    /// A column with a blind index in that table.
    pub column: &'a str,
}

/// The adapter under test. Ports left out are skipped (their scenarios are not reported).
pub struct Target<'a> {
    /// Adapter name in the results.
    pub name: &'a str,
    /// Randomness for identifiers.
    pub chain: &'a ProviderChain,
    /// Setup.
    pub fixture: &'a dyn Fixture,
    /// Key metadata (read side).
    pub metadata: Option<&'a dyn KeyMetadataRepository>,
    /// Field policies.
    pub policies: Option<&'a dyn FieldPolicyRepository>,
    /// Replay protection.
    pub replay: Option<&'a dyn ReplayGuardStore>,
    /// Data-subject keys.
    pub subjects: Option<SubjectRoles<'a>>,
    /// Storage bindings.
    pub storage: Vec<StorageTarget<'a>>,
}

/// One scenario's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioResult {
    /// Catalogue identifier.
    pub id: &'static str,
    /// Adapter (and storage binding) name.
    pub target: String,
    /// `Err` holds what failed.
    pub outcome: Result<(), String>,
}

/// Runs every applicable scenario.
pub fn run(target: &Target<'_>) -> Vec<ScenarioResult> {
    let mut out = Vec::new();
    let mut push = |id: &'static str, name: String, outcome: Result<(), String>| {
        out.push(ScenarioResult {
            id,
            target: name,
            outcome,
        });
    };
    let cx = Ctx { target };
    if let Some(m) = target.metadata {
        for (id, f) in scenarios::metadata() {
            push(id, target.name.to_owned(), f(&cx, m));
        }
    }
    if let Some(p) = target.policies {
        push("FP-01", target.name.to_owned(), scenarios::fp_01(&cx, p));
    }
    if let Some(r) = target.replay {
        for (id, f) in scenarios::replay() {
            push(id, target.name.to_owned(), f(&cx, r));
        }
    }
    if let Some(s) = target.subjects {
        for (id, f) in scenarios::subjects() {
            push(id, target.name.to_owned(), f(&cx, s));
        }
    }
    for st in &target.storage {
        let name = format!("{}/{}", target.name, st.name);
        for (id, f) in scenarios::storage() {
            push(id, name.clone(), f(&cx, st));
        }
    }
    out
}

/// Failed results, formatted (for test assertions).
pub fn failures(results: &[ScenarioResult]) -> Vec<String> {
    results
        .iter()
        .filter_map(|r| {
            r.outcome
                .as_ref()
                .err()
                .map(|e| format!("{} [{}]: {e}", r.id, r.target))
        })
        .collect()
}

// ----------------------------------------------------------------------------- helpers

pub(crate) struct Ctx<'a> {
    target: &'a Target<'a>,
}

pub(crate) type Outcome = Result<(), String>;

impl Ctx<'_> {
    fn fixture(&self) -> &dyn Fixture {
        self.target.fixture
    }

    fn uuid(&self) -> Result<String, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_millis();
        self.target
            .chain
            .new_uuid_v7(u64::try_from(now).unwrap_or(u64::MAX))
            .ok_or_else(|| "no randomness".to_owned())
    }

    /// A fresh key label (lowercase, unique per run).
    fn label(&self, prefix: &str) -> Result<String, String> {
        let id = self.uuid()?;
        let tail: String = id.chars().filter(|c| *c != '-').skip(20).collect();
        Ok(format!("conf-{prefix}-{tail}"))
    }

    fn random(&self, n: usize) -> Result<Vec<u8>, String> {
        let p = self
            .target
            .chain
            .provider(0)
            .ok_or_else(|| "no provider".to_owned())?;
        p.random_bytes(n).map_err(|e| e.to_string())
    }
}

pub(crate) fn st<T>(r: StoreResult<T>, what: &str) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {}", e.message()))
}

pub(crate) fn ensure(condition: bool, message: impl FnOnce() -> String) -> Outcome {
    if condition { Ok(()) } else { Err(message()) }
}

pub(crate) fn binding(org: Option<&str>, label: &str, version: u32) -> Binding {
    Binding {
        org_id: org.map(str::to_owned),
        key_label: label.to_owned(),
        key_version: version,
    }
}

pub(crate) fn spec() -> KeySetSpec {
    KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: Some("HMAC-SHA512".into()),
        subject_kek: false,
    }
}

pub(crate) fn policy(label: &str) -> FieldPolicy {
    FieldPolicy {
        key_label: label.to_owned(),
        data_subject_scope: false,
        blind_index: BlindIndexMode::Standalone,
        normalization_rule: Some("nfc_trim_lower".into()),
        compound_columns: Vec::new(),
        active: true,
    }
}

pub(crate) fn subject_key(
    cx: &Ctx<'_>,
    org: Option<&str>,
    subject: &str,
    label: &str,
    version: u32,
) -> Result<WrappedSubjectKey, String> {
    Ok(WrappedSubjectKey {
        subject_key_id: cx.uuid()?,
        org_id: org.map(str::to_owned),
        data_subject_id: subject.to_owned(),
        key_label: label.to_owned(),
        wrapping_key_version: version,
        wrap_algorithm: "AES-256-KW".into(),
        wrapped_key: cx.random(40)?,
        legal_hold: false,
        legal_hold_reason: None,
        erasure_deferred: false,
    })
}

pub(crate) fn stored(
    cx: &Ctx<'_>,
    b: Binding,
    blind_index: Option<&str>,
) -> Result<StoredValue, String> {
    let hex = |v: Vec<u8>| v.iter().map(|x| format!("{x:02x}")).collect::<String>();
    Ok(StoredValue {
        binding: b,
        ciphertext: hex(cx.random(24)?),
        signature: hex(cx.random(32)?),
        blind_index: blind_index.map(str::to_owned),
        row_version: None,
    })
}

pub(crate) fn field(table: &str, column: &str, pk: &str) -> FieldContext {
    FieldContext {
        table: table.to_owned(),
        column: column.to_owned(),
        record_pk: vec![pk.to_owned()],
        row_version: None,
    }
}

pub(crate) const CHANNELS: [Channel; 2] = [Channel::B2b, Channel::Webhook];
