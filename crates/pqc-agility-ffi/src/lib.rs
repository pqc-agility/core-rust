//! C ABI of the PQC Agility library, for language bindings (Blueprint Section 6.4; contracts
//! Section 1). The C declarations are in `include/pqc_agility.h`; [`abi`] implements them.
//!
//! This module is the safe layer behind the ABI: configuration, the two handles, and the
//! operations, all as JSON text in and out. The C boundary only converts pointers and strings.
//!
//! * **Engine** ([`EngineHandle`]): the blocking engine over a Rust store adapter (PostgreSQL or
//!   MySQL/MariaDB) for one service: `protect_field`, `open_field`, `blind_index_query`.
//! * **Provisioning** ([`ProvisioningHandle`]): `add_key_version`, `change_key_status`,
//!   `upsert_field_policy`, `assign_profile`, `evaluate_policy`, `verify_audit_chain`.
//!
//! Operations are selected by name, so new ones never change the C ABI. Byte strings (plaintext)
//! are Base64 in JSON. Database credentials are read from the environment (`{prefix}_PASSWORD_FILE`
//! or `{prefix}_PASSWORD`, see the store adapters' `from_env`), never from configuration strings.
//! Errors carry a reason code and a message without secrets or personal data.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, CryptoError, FieldContext, KeyStatus};
use pqc_agility_core::engine::{
    Engine, FieldPolicyRepository, KeyMetadataRepository, SecretKeyStore, SecretKeyWriter,
    StoreError, SystemClock,
};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::provisioning::{
    ActorContext, AssignmentSubject, FieldPolicySpec, KeyVersionRequest, ProvisioningConfig,
    ProvisioningError,
};
use pqc_agility_core::storage::StoredValue;
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub mod abi;

/// Library version.
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// An error crossing the ABI: a stable reason code and a message without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiError {
    /// Reason code (e.g., `invalid_config`, `invalid_request`, `key_not_found`).
    pub reason: String,
    /// Description for logs.
    pub message: String,
    /// Correlation identifier of a cryptographic failure, when known.
    pub correlation_id: Option<String>,
}

impl FfiError {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
            correlation_id: None,
        }
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new("invalid_config", message)
    }

    fn request(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }

    /// The error as JSON (`{"reason", "message", "correlation_id"}`).
    pub fn to_json(&self) -> String {
        json!({
            "reason": self.reason,
            "message": self.message,
            "correlation_id": self.correlation_id,
        })
        .to_string()
    }
}

impl From<CryptoError> for FfiError {
    fn from(e: CryptoError) -> Self {
        Self {
            reason: e.reason().as_str().to_owned(),
            message: format!("operation failed: {}", e.reason().as_str()),
            correlation_id: e.correlation_id(),
        }
    }
}

impl From<StoreError> for FfiError {
    fn from(e: StoreError) -> Self {
        Self::new("store_error", e.0)
    }
}

impl From<ProvisioningError> for FfiError {
    fn from(e: ProvisioningError) -> Self {
        let reason = match &e {
            ProvisioningError::Invalid(_) => "invalid_request",
            ProvisioningError::NotFound(_) => "not_found",
            ProvisioningError::Transition(_) => "transition_not_allowed",
            ProvisioningError::SameActor => "same_actor",
            ProvisioningError::Algorithm(_) => "algorithm_not_allowed",
            ProvisioningError::Policy(_) => "policy_refused",
            ProvisioningError::Store(_) => "store_error",
        };
        Self::new(reason, e.to_string())
    }
}

/// Result type of the safe layer.
pub type FfiResult<T> = Result<T, FfiError>;

// ----------------------------------------------------------------------------- JSON helpers

fn parse(json: &str) -> FfiResult<Value> {
    if json.len() > pqc_agility_core::limits::MAX_WIRE_ENVELOPE {
        return Err(FfiError::request("request too large"));
    }
    serde_json::from_str(json).map_err(|_| FfiError::request("request is not JSON"))
}

fn str_field<'a>(v: &'a Value, key: &str) -> FfiResult<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| FfiError::request(format!("{key} is required")))
}

fn opt_str<'a>(v: &'a Value, key: &str) -> FfiResult<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(FfiError::request(format!("{key} must be a string"))),
    }
}

fn opt_u32(v: &Value, key: &str) -> FfiResult<Option<u32>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| FfiError::request(format!("{key} must be an unsigned integer"))),
    }
}

fn u32_field(v: &Value, key: &str) -> FfiResult<u32> {
    opt_u32(v, key)?.ok_or_else(|| FfiError::request(format!("{key} is required")))
}

fn bool_field(v: &Value, key: &str, default: bool) -> FfiResult<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(FfiError::request(format!("{key} must be a boolean"))),
    }
}

fn strings(v: &Value, key: &str) -> FfiResult<Vec<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| FfiError::request(format!("{key} must hold strings")))
            })
            .collect(),
        Some(_) => Err(FfiError::request(format!("{key} must be an array"))),
    }
}

fn field_context(v: &Value) -> FfiResult<FieldContext> {
    let record_pk = strings(v, "record_pk")?;
    if record_pk.is_empty() {
        return Err(FfiError::request("record_pk is required"));
    }
    Ok(FieldContext {
        table: str_field(v, "table")?.to_owned(),
        column: str_field(v, "column")?.to_owned(),
        record_pk,
        row_version: opt_u32(v, "row_version")?,
    })
}

fn stored_to_json(s: &StoredValue) -> Value {
    json!({
        "org_id": s.binding.org_id,
        "key_label": s.binding.key_label,
        "key_version": s.binding.key_version,
        "ciphertext": s.ciphertext,
        "signature": s.signature,
        "blind_index": s.blind_index,
        "row_version": s.row_version,
    })
}

fn stored_from_json(v: &Value) -> FfiResult<StoredValue> {
    Ok(StoredValue {
        binding: Binding {
            org_id: opt_str(v, "org_id")?.map(str::to_owned),
            key_label: str_field(v, "key_label")?.to_owned(),
            key_version: u32_field(v, "key_version")?,
        },
        ciphertext: str_field(v, "ciphertext")?.to_owned(),
        signature: str_field(v, "signature")?.to_owned(),
        blind_index: opt_str(v, "blind_index")?.map(str::to_owned),
        row_version: opt_u32(v, "row_version")?,
    })
}

fn binding_json(b: &Binding) -> Value {
    json!({ "org_id": b.org_id, "key_label": b.key_label, "key_version": b.key_version })
}

// ----------------------------------------------------------------------------- configuration

/// Builds the provider chain named by `providers` (default: aws-lc-rs, then RustCrypto).
fn chain(config: &Value) -> FfiResult<Arc<ProviderChain>> {
    let names = match config.get("providers") {
        None | Some(Value::Null) => vec!["aws-lc".to_owned(), "rustcrypto".to_owned()],
        Some(_) => strings(config, "providers")?,
    };
    if names.is_empty() {
        return Err(FfiError::config("providers must not be empty"));
    }
    let mut providers: Vec<Arc<dyn CryptoProvider>> = Vec::new();
    for n in names {
        providers.push(match n.as_str() {
            "aws-lc" => Arc::new(
                pqc_agility_provider_aws_lc::AwsLcProvider::new()
                    .map_err(|_| FfiError::config("aws-lc provider unavailable"))?,
            ),
            "rustcrypto" => Arc::new(pqc_agility_provider_rustcrypto::RustCryptoProvider::new()),
            other => return Err(FfiError::config(format!("unknown provider {other}"))),
        });
    }
    let require_validated = bool_field(config, "require_validated_module", false)?;
    let chain = ProviderChain::new(providers, require_validated);
    // Startup capability check for the algorithms the deployment enables (Section 6.1).
    let required = strings(config, "required_algorithms")?;
    if !required.is_empty() {
        let refs: Vec<&str> = required.iter().map(String::as_str).collect();
        let report = chain.check(&refs);
        if !report.is_complete() {
            let missing: Vec<&str> = report.unresolved.iter().map(|(a, _)| a.as_str()).collect();
            return Err(FfiError::config(format!(
                "no provider serves {}",
                missing.join(", ")
            )));
        }
    }
    Ok(Arc::new(chain))
}

/// The database section: `{"kind": "postgresql" | "mysql", "env_prefix": "PQCA_DB"}`.
fn database(config: &Value) -> FfiResult<(String, String)> {
    let db = config
        .get("database")
        .ok_or_else(|| FfiError::config("database is required"))?;
    let kind = str_field(db, "kind").map_err(|e| FfiError::config(e.message))?;
    let prefix = str_field(db, "env_prefix").map_err(|e| FfiError::config(e.message))?;
    if !matches!(kind, "postgresql" | "mysql") {
        return Err(FfiError::config(
            "database.kind must be postgresql or mysql",
        ));
    }
    Ok((kind.to_owned(), prefix.to_owned()))
}

/// The secrets section. Only the development store exists today; it requires
/// `"profile": "development"`, so a production configuration cannot use it by accident.
fn dev_secrets_schema(config: &Value) -> FfiResult<String> {
    let s = config
        .get("secrets")
        .ok_or_else(|| FfiError::config("secrets is required"))?;
    match str_field(s, "kind").map_err(|e| FfiError::config(e.message))? {
        "dev_database" => {
            if opt_str(config, "profile")? != Some("development") {
                return Err(FfiError::config(
                    "the development secret store requires \"profile\": \"development\"",
                ));
            }
            Ok(opt_str(s, "schema")?
                .unwrap_or("security_keys_dev")
                .to_owned())
        }
        other => Err(FfiError::config(format!("unknown secrets.kind {other}"))),
    }
}

// ----------------------------------------------------------------------------- engine

/// The runtime handle: the blocking engine of one service.
pub struct EngineHandle {
    engine: Engine,
}

impl std::fmt::Debug for EngineHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngineHandle")
    }
}

impl EngineHandle {
    /// Opens the engine from a JSON configuration:
    ///
    /// ```json
    /// {"service_name": "crm", "profile": "development",
    ///  "database": {"kind": "postgresql", "env_prefix": "PQCA_DB"},
    ///  "secrets": {"kind": "dev_database", "schema": "security_keys_dev"},
    ///  "providers": ["aws-lc", "rustcrypto"], "required_algorithms": ["AES-256-CTR"],
    ///  "key_cache_ttl_seconds": 300}
    /// ```
    pub fn open(config_json: &str) -> FfiResult<Self> {
        let config = parse(config_json).map_err(|_| FfiError::config("config is not JSON"))?;
        let service =
            str_field(&config, "service_name").map_err(|e| FfiError::config(e.message))?;
        let ttl = match config.get("key_cache_ttl_seconds") {
            None | Some(Value::Null) => 300,
            Some(n) => n
                .as_u64()
                .ok_or_else(|| FfiError::config("key_cache_ttl_seconds"))?,
        };
        let chain = chain(&config)?;
        let (kind, prefix) = database(&config)?;
        let schema = dev_secrets_schema(&config)?;
        type Ports = (
            Arc<dyn KeyMetadataRepository>,
            Arc<dyn SecretKeyStore>,
            Arc<dyn FieldPolicyRepository>,
        );
        let (metadata, secrets, policies): Ports = if kind == "postgresql" {
            let cfg = pqc_agility_store_postgres::PgConfig::from_env(&prefix)?;
            let pool = cfg.pool()?;
            let secrets = Arc::new(pqc_agility_store_postgres::dev::DevSecretStore::new(
                pool.clone(),
                &schema,
            )?);
            let store = Arc::new(pqc_agility_store_postgres::PgStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            )?);
            (store.clone(), secrets, store)
        } else {
            let cfg = pqc_agility_store_mysql::MySqlConfig::from_env(&prefix)?;
            let pool = cfg.pool()?;
            let secrets = Arc::new(pqc_agility_store_mysql::dev::DevSecretStore::new(
                pool.clone(),
                &schema,
            )?);
            let store = Arc::new(pqc_agility_store_mysql::MySqlStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            ));
            (store.clone(), secrets, store)
        };
        Ok(Self {
            engine: Engine::new(
                service,
                chain,
                metadata,
                secrets,
                policies,
                Arc::new(SystemClock),
                ttl,
            ),
        })
    }

    /// Runs an operation; returns the response JSON. Responses holding plaintext are wrapped in
    /// [`Zeroizing`] so they are wiped when dropped.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        let req = parse(request_json)?;
        let out = match operation {
            "protect_field" => {
                let ctx = field_context(&req)?;
                let plaintext = Zeroizing::new(
                    B64.decode(str_field(&req, "plaintext_b64")?)
                        .map_err(|_| FfiError::request("plaintext_b64 is not Base64"))?,
                );
                let v = self
                    .engine
                    .protect_field(&ctx, &plaintext, opt_str(&req, "org_id")?)?;
                stored_to_json(&self.engine.to_stored(&v)?).to_string()
            }
            "open_field" => {
                let ctx = field_context(&req)?;
                let stored = stored_from_json(
                    req.get("value")
                        .ok_or_else(|| FfiError::request("value is required"))?,
                )?;
                let pv = self.engine.from_stored(&stored)?;
                let plaintext = self.engine.open_field(&ctx, &pv)?;
                let encoded = Zeroizing::new(B64.encode(plaintext.as_slice()));
                return Ok(Zeroizing::new(format!(
                    "{{\"plaintext_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "blind_index_query" => {
                let values = self.engine.blind_index_query_values(
                    str_field(&req, "table")?,
                    str_field(&req, "column")?,
                    str_field(&req, "value")?,
                    opt_str(&req, "org_id")?,
                )?;
                json!({ "blind_indexes": values }).to_string()
            }
            other => return Err(FfiError::request(format!("unknown operation {other}"))),
        };
        Ok(Zeroizing::new(out))
    }
}

// ----------------------------------------------------------------------------- provisioning

enum Provisioning {
    Postgres(pqc_agility_store_postgres::provisioning::PgProvisioning),
    MySql(pqc_agility_store_mysql::provisioning::MySqlProvisioning),
}

/// The provisioning handle (provisioning or policy administration credential).
pub struct ProvisioningHandle {
    inner: Provisioning,
}

impl std::fmt::Debug for ProvisioningHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProvisioningHandle")
    }
}

macro_rules! both {
    ($self:expr, $p:ident => $e:expr) => {
        match &$self.inner {
            Provisioning::Postgres($p) => $e,
            Provisioning::MySql($p) => $e,
        }
    };
}

fn actor(req: &Value) -> FfiResult<ActorContext> {
    let a = req
        .get("actor")
        .ok_or_else(|| FfiError::request("actor is required"))?;
    let actor = ActorContext {
        actor_id: str_field(a, "actor_id")?.to_owned(),
        request_ref: opt_str(a, "request_ref")?.map(str::to_owned),
        correlation_id: str_field(a, "correlation_id")?.to_owned(),
    };
    actor.check()?;
    Ok(actor)
}

fn key_status(s: &str) -> FfiResult<KeyStatus> {
    Ok(match s {
        "active" => KeyStatus::Active,
        "verify_decrypt_only" => KeyStatus::VerifyDecryptOnly,
        "compromised_revoked" => KeyStatus::CompromisedRevoked,
        "disabled" => KeyStatus::Disabled,
        "destroyed" => KeyStatus::Destroyed,
        _ => return Err(FfiError::request("unknown key status")),
    })
}

impl ProvisioningHandle {
    /// Opens the provisioning service from a JSON configuration (as for the engine, plus
    /// `"provisioning": {"enforce_policy": true, "allow_key_destruction": false,
    /// "inventory_window_days": 7}`). The production setting follows `profile`: anything other
    /// than `development` is production, which refuses the development secret store.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        let config = parse(config_json).map_err(|_| FfiError::config("config is not JSON"))?;
        let chain = chain(&config)?;
        let (kind, prefix) = database(&config)?;
        let schema = dev_secrets_schema(&config)?;
        let p = config.get("provisioning").cloned().unwrap_or(Value::Null);
        let settings = ProvisioningConfig {
            allow_key_destruction: bool_field(&p, "allow_key_destruction", false)?,
            production: opt_str(&config, "profile")? != Some("development"),
            enforce_policy: bool_field(&p, "enforce_policy", true)?,
            inventory_window_days: opt_u32(&p, "inventory_window_days")?.unwrap_or(7),
        };
        let inner = if kind == "postgresql" {
            use pqc_agility_store_postgres as pg;
            let cfg = pg::PgConfig::from_env(&prefix)?;
            let pool = cfg.pool()?;
            let store = Arc::new(pg::dev::DevSecretStore::new(pool.clone(), &schema)?);
            let writer: Arc<dyn SecretKeyWriter> = Arc::new(pg::dev::DevSecretWriter::new(
                store,
                chain.clone(),
                &schema,
            )?);
            Provisioning::Postgres(pg::provisioning::PgProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?)
        } else {
            use pqc_agility_store_mysql as my;
            let cfg = my::MySqlConfig::from_env(&prefix)?;
            let pool = cfg.pool()?;
            let store = Arc::new(my::dev::DevSecretStore::new(pool.clone(), &schema)?);
            let writer: Arc<dyn SecretKeyWriter> = Arc::new(my::dev::DevSecretWriter::new(
                store,
                chain.clone(),
                &schema,
            )?);
            Provisioning::MySql(my::provisioning::MySqlProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?)
        };
        Ok(Self { inner })
    }

    /// Runs an operation; returns the response JSON.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        let req = parse(request_json)?;
        let out = match operation {
            "add_key_version" => {
                let r = KeyVersionRequest {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    encryption_algorithm: str_field(&req, "encryption_algorithm")?.to_owned(),
                    kem_algorithm: opt_str(&req, "kem_algorithm")?.map(str::to_owned),
                    ds_algorithm: str_field(&req, "ds_algorithm")?.to_owned(),
                    blind_index_algorithm: opt_str(&req, "blind_index_algorithm")?
                        .map(str::to_owned),
                    subject_kek: bool_field(&req, "subject_kek", false)?,
                };
                let a = actor(&req)?;
                let b = both!(self, p => p.add_key_version(&r, &a))?;
                binding_json(&b).to_string()
            }
            "change_key_status" => {
                let b = Binding {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    key_version: u32_field(&req, "key_version")?,
                };
                let status = key_status(str_field(&req, "status")?)?;
                let reason = str_field(&req, "reason")?;
                let a = actor(&req)?;
                both!(self, p => p.change_key_status(&b, status, reason, &a))?;
                "{}".to_owned()
            }
            "upsert_field_policy" => {
                let spec = FieldPolicySpec {
                    service_name: str_field(&req, "service_name")?.to_owned(),
                    table_name: str_field(&req, "table_name")?.to_owned(),
                    column_name: str_field(&req, "column_name")?.to_owned(),
                    classification: str_field(&req, "classification")?.to_owned(),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    data_subject_scope: bool_field(&req, "data_subject_scope", false)?,
                    blind_index_mode: opt_str(&req, "blind_index_mode")?
                        .unwrap_or("none")
                        .to_owned(),
                    normalization_rule: opt_str(&req, "normalization_rule")?.map(str::to_owned),
                    compound_columns: strings(&req, "compound_columns")?,
                    active: bool_field(&req, "active", true)?,
                };
                let a = actor(&req)?;
                both!(self, p => p.upsert_field_policy(&spec, &a))?;
                "{}".to_owned()
            }
            "assign_profile" => {
                let subject = match (opt_str(&req, "org_id")?, opt_str(&req, "counterparty_id")?) {
                    (None, None) => AssignmentSubject::Default,
                    (Some(org), None) => AssignmentSubject::Tenant(org.to_owned()),
                    (org, Some(cp)) => AssignmentSubject::Counterparty {
                        org_id: org.map(str::to_owned),
                        counterparty_id: cp.to_owned(),
                    },
                };
                let a = actor(&req)?;
                let id = both!(self, p => p.assign_profile(
                    &subject,
                    str_field(&req, "profile_name")?,
                    str_field(&req, "effective_from")?,
                    &a,
                ))?;
                json!({ "assignment_id": id }).to_string()
            }
            "evaluate_policy" => {
                let a = actor(&req)?;
                let r = both!(self, p => p.evaluate_policy(str_field(&req, "as_of")?, &a))?;
                json!({
                    "proposed": r.proposed,
                    "already_open": r.already_open,
                    "unassigned_orgs": r.unassigned_orgs,
                    "out_of_band": r.out_of_band,
                    "inventory_observations": r.inventory_observations,
                })
                .to_string()
            }
            "verify_audit_chain" => {
                let n = both!(self, p => p.verify_audit_chain())?;
                json!({ "events": n }).to_string()
            }
            other => return Err(FfiError::request(format!("unknown operation {other}"))),
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn err<T: std::fmt::Debug>(r: FfiResult<T>) -> FfiError {
        r.unwrap_err()
    }

    #[test]
    fn configuration_is_checked_before_connecting() {
        assert_eq!(err(EngineHandle::open("not json")).reason, "invalid_config");
        let base = json!({
            "service_name": "crm",
            "database": {"kind": "postgresql", "env_prefix": "PQCA_FFI_UNSET"},
            "secrets": {"kind": "dev_database"},
        });
        // The development store needs the development profile.
        let e = err(EngineHandle::open(&base.to_string()));
        assert!(e.message.contains("development"), "{e:?}");
        let mut c = base.clone();
        c["database"]["kind"] = json!("oracle");
        assert_eq!(
            err(EngineHandle::open(&c.to_string())).reason,
            "invalid_config"
        );
        let mut c = base.clone();
        c["providers"] = json!(["nope"]);
        assert!(
            err(EngineHandle::open(&c.to_string()))
                .message
                .contains("unknown provider")
        );
        let mut c = base.clone();
        c["providers"] = json!(["aws-lc"]);
        c["required_algorithms"] = json!(["SLH-DSA-SHA2-192s"]);
        assert!(
            err(EngineHandle::open(&c.to_string()))
                .message
                .contains("SLH-DSA")
        );
        // With a valid configuration, the missing environment is reported, not a panic.
        let mut c = base;
        c["profile"] = json!("development");
        assert_eq!(
            err(EngineHandle::open(&c.to_string())).reason,
            "store_error"
        );
    }

    #[test]
    fn errors_are_json_without_secrets() {
        let e = FfiError::request("table is required");
        let v: Value = serde_json::from_str(&e.to_json()).unwrap();
        assert_eq!(v["reason"], "invalid_request");
        let c: FfiError =
            CryptoError::new(pqc_agility_core::crypto_core::Reason::KeyNotFound).into();
        assert_eq!(c.reason, "key_not_found");
    }

    #[test]
    fn request_helpers() {
        let v = json!({"table": "t", "column": "c", "record_pk": ["1"], "row_version": 2});
        let ctx = field_context(&v).unwrap();
        assert_eq!((ctx.record_pk.len(), ctx.row_version), (1, Some(2)));
        assert!(field_context(&json!({"table": "t", "column": "c", "record_pk": []})).is_err());
        let s = StoredValue {
            binding: Binding {
                org_id: None,
                key_label: "k".into(),
                key_version: 3,
            },
            ciphertext: "a".into(),
            signature: "b".into(),
            blind_index: None,
            row_version: Some(1),
        };
        assert_eq!(stored_from_json(&stored_to_json(&s)).unwrap(), s);
        assert!(opt_u32(&json!({"x": -1}), "x").is_err());
    }
}
