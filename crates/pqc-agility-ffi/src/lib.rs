//! C ABI of the PQC Agility library, for language bindings (Blueprint Section 6.4; contracts
//! Section 1). The C declarations are in `include/pqc_agility.h`; [`abi`] implements them.
//!
//! This module is the safe layer behind the ABI: configuration, the two handles, and the
//! operations, all as JSON text in and out. The C boundary only converts pointers and strings.
//!
//! * **Engine** ([`EngineHandle`]): the blocking engine over a Rust store adapter (PostgreSQL or
//!   MySQL/MariaDB) for one service: `protect_field`, `open_field`, `blind_index_query`.
//! * **Provisioning** ([`ProvisioningHandle`]): `add_key_version`, `change_key_status`,
//!   `upsert_field_policy`, `assign_profile`, `evaluate_policy`, `verify_audit_chain`,
//!   `export_cbom` (the live CBOM, CycloneDX 1.6).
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
    StoreError, SubjectPorts, SystemClock, WirePorts,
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
pub mod core_form;

pub use core_form::CoreHandle;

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

/// Wipes every string in a parsed request (requests may carry key material or plaintext).
fn wipe_json(v: &mut Value) {
    use zeroize::Zeroize as _;
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_json),
        Value::Object(m) => m.values_mut().for_each(wipe_json),
        _ => {}
    }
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

/// Rejects keys a section does not define (the schema's `additionalProperties: false`).
fn only_keys(v: &Value, section: &str, allowed: &[&str]) -> FfiResult<()> {
    match v {
        Value::Object(m) => {
            if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
                return Err(FfiError::config(format!("{section}: unknown key {k}")));
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err(FfiError::config(format!("{section} must be an object"))),
    }
}

fn cfg<T>(r: FfiResult<T>) -> FfiResult<T> {
    r.map_err(|e| FfiError::config(e.message))
}

/// `[A-Z][A-Z0-9_]{0,47}`: environment variable prefixes.
fn env_prefix(v: &Value, section: &str) -> FfiResult<String> {
    let p = cfg(str_field(v, "env_prefix"))?;
    let ok = p.len() <= 48
        && p.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && p.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(FfiError::config(format!("{section}.env_prefix is invalid")));
    }
    Ok(p.to_owned())
}

/// A database adapter the C ABI provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatabaseKind {
    Postgres,
    /// MySQL 8.4 and MariaDB 12.3 LTS share one adapter.
    MySql,
}

/// Where key material is stored.
#[derive(Debug, Clone)]
enum Secrets {
    /// The development table (schema name); development profile only.
    DevDatabase(String),
    /// HashiCorp Vault / OpenBao KV version 2.
    VaultKv {
        env_prefix: String,
        mount: Option<String>,
        path_prefix: Option<String>,
    },
    /// AWS Secrets Manager.
    AwsSecretsManager {
        env_prefix: String,
        name_prefix: String,
    },
}

/// Both secrets-store ports of an external store (reading for the engine, writing for
/// provisioning).
type ExternalStore = (Arc<dyn SecretKeyStore>, Arc<dyn SecretKeyWriter>);

fn kv_path(v: &Value, key: &str) -> FfiResult<Option<String>> {
    match cfg(opt_str(v, key))? {
        None => Ok(None),
        Some(p)
            if !p.is_empty()
                && p.len() <= 128
                && p.split('/').all(|s| {
                    !s.is_empty()
                        && s != "."
                        && s != ".."
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                }) =>
        {
            Ok(Some(p.to_owned()))
        }
        Some(_) => Err(FfiError::config(format!("secrets.{key} is invalid"))),
    }
}

/// The `crypto` section: through the C ABI the backend is the Rust core.
#[derive(Debug, Clone)]
pub(crate) struct CryptoSettings {
    core_providers: Vec<String>,
    required_algorithms: Vec<String>,
    require_validated_module: bool,
}

impl CryptoSettings {
    /// Reads the `crypto` section of a configuration document.
    pub(crate) fn parse(c: &Value) -> FfiResult<Self> {
        let crypto = c.get("crypto").cloned().unwrap_or(Value::Null);
        only_keys(
            &crypto,
            "crypto",
            &[
                "backend",
                "provider_order",
                "algorithm_backends",
                "core_providers",
                "required_algorithms",
                "require_validated_module",
            ],
        )?;
        match cfg(opt_str(&crypto, "backend"))? {
            None | Some("auto" | "core") => {}
            Some("native") => {
                return Err(FfiError::config(
                    "crypto.backend native is provided by language packages, not by the C ABI",
                ));
            }
            Some(other) => return Err(FfiError::config(format!("crypto.backend {other}"))),
        }
        let order = cfg(strings(&crypto, "provider_order"))?;
        if !order.is_empty() && !order.iter().any(|p| p == "core") {
            return Err(FfiError::config(
                "crypto.provider_order without core cannot be served through the C ABI",
            ));
        }
        if let Some(Value::Object(pins)) = crypto.get("algorithm_backends")
            && let Some((alg, _)) = pins.iter().find(|(_, b)| b.as_str() != Some("core"))
        {
            return Err(FfiError::config(format!(
                "crypto.algorithm_backends: {alg} is pinned to a backend the C ABI does not provide"
            )));
        }
        let mut core_providers = cfg(strings(&crypto, "core_providers"))?;
        if crypto.get("core_providers").is_none() {
            core_providers = vec!["aws-lc".to_owned(), "rustcrypto".to_owned()];
        }
        if core_providers.is_empty() {
            return Err(FfiError::config("crypto.core_providers must not be empty"));
        }

        Ok(Self {
            core_providers,
            required_algorithms: cfg(strings(&crypto, "required_algorithms"))?,
            require_validated_module: cfg(bool_field(&crypto, "require_validated_module", false))?,
        })
    }

    /// The provider chain, with the startup capability check (Section 6.1).
    pub(crate) fn chain(&self) -> FfiResult<Arc<ProviderChain>> {
        let mut providers: Vec<Arc<dyn CryptoProvider>> = Vec::new();
        for n in &self.core_providers {
            providers.push(match n.as_str() {
                "aws-lc" => Arc::new(
                    pqc_agility_provider_aws_lc::AwsLcProvider::new()
                        .map_err(|_| FfiError::config("aws-lc provider unavailable"))?,
                ),
                "rustcrypto" => {
                    Arc::new(pqc_agility_provider_rustcrypto::RustCryptoProvider::new())
                }
                "openssl" => {
                    return Err(FfiError::config(
                        "crypto.core_providers openssl is not available in this build",
                    ));
                }
                other => {
                    return Err(FfiError::config(format!(
                        "crypto.core_providers: unknown provider {other}"
                    )));
                }
            });
        }
        let chain = ProviderChain::new(providers, self.require_validated_module);
        if !self.required_algorithms.is_empty() {
            let refs: Vec<&str> = self
                .required_algorithms
                .iter()
                .map(String::as_str)
                .collect();
            let report = chain.check(&refs);
            if !report.is_complete() {
                let missing: Vec<&str> =
                    report.unresolved.iter().map(|(a, _)| a.as_str()).collect();
                return Err(FfiError::config(format!(
                    "no installed provider serves {}",
                    missing.join(", ")
                )));
            }
        }
        Ok(Arc::new(chain))
    }
}

/// A store adapter that implements the Mode C and wire ports (PostgreSQL and MySQL stores).
trait StorePorts: Send + Sync {
    fn subject_keys(
        self: Arc<Self>,
    ) -> Arc<dyn pqc_agility_core::subject::DataSubjectKeyRepository>;
    fn counterparties(self: Arc<Self>)
    -> Arc<dyn pqc_agility_core::engine::CounterpartyRepository>;
    fn wire_policies(
        self: Arc<Self>,
    ) -> Arc<dyn pqc_agility_core::engine::WireChannelPolicyRepository>;
    fn replay(self: Arc<Self>) -> Arc<dyn pqc_agility_core::engine::ReplayGuardStore>;
}

macro_rules! store_ports {
    ($t:ty) => {
        impl StorePorts for $t {
            fn subject_keys(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::subject::DataSubjectKeyRepository> {
                self
            }
            fn counterparties(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::engine::CounterpartyRepository> {
                self
            }
            fn wire_policies(
                self: Arc<Self>,
            ) -> Arc<dyn pqc_agility_core::engine::WireChannelPolicyRepository> {
                self
            }
            fn replay(self: Arc<Self>) -> Arc<dyn pqc_agility_core::engine::ReplayGuardStore> {
                self
            }
        }
    };
}
store_ports!(pqc_agility_store_postgres::PgStore);
store_ports!(pqc_agility_store_mysql::MySqlStore);

/// Key-encryption keys for Mode C subject keys.
#[derive(Debug, Clone)]
enum KeyWrapping {
    /// KEK from the secrets store, used in process.
    Local,
    /// Vault / OpenBao Transit (`env_prefix`).
    VaultTransit(String),
    /// AWS KMS (`env_prefix`).
    AwsKms(String),
}

/// The deployment configuration (`spec/interfaces/schemas/deployment-config-v1.schema.json`),
/// checked strictly: unknown keys are refused, and options this build does not provide are
/// refused by name rather than ignored.
#[derive(Debug, Clone)]
struct Deployment {
    development: bool,
    service_name: Option<String>,
    crypto: CryptoSettings,
    database: DatabaseKind,
    database_prefix: String,
    /// `vault_dynamic`: (env_prefix, mount, role) of the database secrets engine.
    database_credentials: Option<(String, String, String)>,
    secrets: Secrets,
    key_wrapping: KeyWrapping,
    key_ttl_seconds: u64,
    provisioning: Value,
}

impl Deployment {
    fn parse(config_json: &str) -> FfiResult<Self> {
        let c = parse(config_json).map_err(|_| FfiError::config("config is not JSON"))?;
        only_keys(
            &c,
            "config",
            &[
                "config_version",
                "profile",
                "service_name",
                "crypto",
                "io",
                "database",
                "secrets",
                "key_wrapping",
                "cache",
                "provisioning",
            ],
        )?;
        if c.get("config_version").and_then(Value::as_u64) != Some(1) {
            return Err(FfiError::config("config_version must be 1"));
        }
        let development = match cfg(str_field(&c, "profile"))? {
            "development" => true,
            "production" => false,
            _ => {
                return Err(FfiError::config(
                    "profile must be development or production",
                ));
            }
        };

        let crypto = CryptoSettings::parse(&c)?;

        // io: the engine form performs I/O with the Rust adapters.
        match cfg(opt_str(&c, "io"))? {
            None | Some("rust") => {}
            Some("native") => {
                return Err(FfiError::config(
                    "io native performs I/O in the host: use the sans-I/O core handle (pqca_core_open)",
                ));
            }
            Some(other) => return Err(FfiError::config(format!("io {other}"))),
        }

        let db = c
            .get("database")
            .ok_or_else(|| FfiError::config("database is required"))?;
        only_keys(
            db,
            "database",
            &["kind", "env_prefix", "authentication", "credentials"],
        )?;
        let database = match cfg(str_field(db, "kind"))? {
            "postgresql" => DatabaseKind::Postgres,
            "mysql" | "mariadb" => DatabaseKind::MySql,
            other => return Err(FfiError::config(format!("database.kind {other}"))),
        };
        let database_credentials = match cfg(opt_str(db, "authentication"))? {
            None | Some("password") => {
                if db.get("credentials").is_some() {
                    return Err(FfiError::config(
                        "database.credentials is only used with vault_dynamic",
                    ));
                }
                None
            }
            Some("vault_dynamic") => {
                let cr = db
                    .get("credentials")
                    .ok_or_else(|| FfiError::config("database.credentials is required"))?;
                only_keys(cr, "database.credentials", &["env_prefix", "mount", "role"])?;
                let role = cfg(str_field(cr, "role"))?;
                if role.is_empty()
                    || role.len() > 128
                    || !role
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                {
                    return Err(FfiError::config("database.credentials.role is invalid"));
                }
                Some((
                    env_prefix(cr, "database.credentials")?,
                    kv_path(cr, "mount")?.unwrap_or_else(|| "database".into()),
                    role.to_owned(),
                ))
            }
            Some(other) => {
                return Err(FfiError::config(format!(
                    "database.authentication {other} is not available in this build"
                )));
            }
        };
        let database_prefix = env_prefix(db, "database")?;

        let secrets = c
            .get("secrets")
            .ok_or_else(|| FfiError::config("secrets is required"))?;
        let secrets = match cfg(str_field(secrets, "kind"))? {
            "dev_database" => {
                only_keys(secrets, "secrets", &["kind", "schema"])?;
                if !development {
                    return Err(FfiError::config(
                        "the development secret store requires \"profile\": \"development\"",
                    ));
                }
                let schema = cfg(opt_str(secrets, "schema"))?.unwrap_or("security_keys_dev");
                ident_check(schema)?;
                Secrets::DevDatabase(schema.to_owned())
            }
            "vault_kv" => {
                only_keys(
                    secrets,
                    "secrets",
                    &["kind", "env_prefix", "mount", "path_prefix"],
                )?;
                Secrets::VaultKv {
                    env_prefix: env_prefix(secrets, "secrets")?,
                    mount: kv_path(secrets, "mount")?,
                    path_prefix: kv_path(secrets, "path_prefix")?,
                }
            }
            "aws_secrets_manager" => {
                only_keys(secrets, "secrets", &["kind", "env_prefix", "name_prefix"])?;
                let name_prefix = cfg(opt_str(secrets, "name_prefix"))?.unwrap_or("pqc-agility/");
                let ok = !name_prefix.is_empty()
                    && name_prefix.len() <= 128
                    && name_prefix.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'/' | b'_' | b'+' | b'=' | b'.' | b'@' | b'-')
                    });
                if !ok {
                    return Err(FfiError::config("secrets.name_prefix is invalid"));
                }
                Secrets::AwsSecretsManager {
                    env_prefix: env_prefix(secrets, "secrets")?,
                    name_prefix: name_prefix.to_owned(),
                }
            }
            other => return Err(FfiError::config(format!("secrets.kind {other}"))),
        };

        let kw = c.get("key_wrapping").cloned().unwrap_or(Value::Null);
        let key_wrapping = if kw.is_null() {
            KeyWrapping::Local
        } else {
            match cfg(str_field(&kw, "kind"))? {
                "local" => {
                    only_keys(&kw, "key_wrapping", &["kind"])?;
                    KeyWrapping::Local
                }
                "vault_transit" => {
                    only_keys(&kw, "key_wrapping", &["kind", "env_prefix"])?;
                    KeyWrapping::VaultTransit(env_prefix(&kw, "key_wrapping")?)
                }
                "aws_kms" => {
                    only_keys(&kw, "key_wrapping", &["kind", "env_prefix"])?;
                    KeyWrapping::AwsKms(env_prefix(&kw, "key_wrapping")?)
                }
                other => return Err(FfiError::config(format!("key_wrapping.kind {other}"))),
            }
        };

        let cache = c.get("cache").cloned().unwrap_or(Value::Null);
        only_keys(&cache, "cache", &["key_ttl_seconds"])?;
        let key_ttl_seconds = match cache.get("key_ttl_seconds") {
            None | Some(Value::Null) => 300,
            Some(n) => n
                .as_u64()
                .filter(|n| *n <= 86_400)
                .ok_or_else(|| FfiError::config("cache.key_ttl_seconds must be 0 to 86400"))?,
        };

        let provisioning = c.get("provisioning").cloned().unwrap_or(Value::Null);
        only_keys(
            &provisioning,
            "provisioning",
            &[
                "enforce_policy",
                "allow_key_destruction",
                "inventory_window_days",
            ],
        )?;

        Ok(Self {
            development,
            service_name: cfg(opt_str(&c, "service_name"))?.map(str::to_owned),
            crypto,
            database,
            database_prefix,
            database_credentials,
            secrets,
            key_wrapping,
            key_ttl_seconds,
            provisioning,
        })
    }

    /// The key-encryption-key adapter for Mode C subject keys when it is a key service (Transit
    /// or KMS); `None` for local wrapping, which needs the secrets store. Built before any
    /// database connection, so its configuration errors are reported first.
    fn remote_key_wrapper(
        &self,
        chain: &Arc<ProviderChain>,
    ) -> FfiResult<Option<Arc<dyn pqc_agility_core::subject::KeyWrapper>>> {
        Ok(Some(match &self.key_wrapping {
            KeyWrapping::Local => return Ok(None),
            KeyWrapping::VaultTransit(prefix) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    FfiError::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                if !self.development && server.allow_plain_http {
                    return Err(FfiError::config(
                        "key_wrapping: plain HTTP is refused in the production profile",
                    ));
                }
                let token = pqc_agility_secrets_vault::token_from_env(prefix).map_err(vault)?;
                Arc::new(
                    pqc_agility_keywrap_transit::TransitKeyWrapper::new(
                        &server,
                        token,
                        chain.clone(),
                    )
                    .map_err(|e| FfiError::config(format!("key_wrapping ({prefix}): {e}")))?,
                )
            }
            KeyWrapping::AwsKms(prefix) => {
                let kms = |e: pqc_agility_keywrap_awskms::AwsKmsError| {
                    FfiError::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let c = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(prefix)
                    .map_err(|e| FfiError::config(format!("key_wrapping ({prefix}): {e}")))?;
                if !self.development && c.allow_plain_http {
                    return Err(FfiError::config(
                        "key_wrapping: plain HTTP is refused in the production profile",
                    ));
                }
                Arc::new(
                    pqc_agility_keywrap_awskms::AwsKmsKeyWrapper::new(
                        &c,
                        Arc::new(pqc_agility_keywrap_awskms::EnvCredentials),
                        chain.clone(),
                    )
                    .map_err(kms)?,
                )
            }
        }))
    }

    /// Dynamic database credentials (`vault_dynamic`), when configured.
    fn dynamic_credentials(
        &self,
    ) -> FfiResult<Option<Arc<dyn pqc_agility_core::credentials::DatabaseCredentials>>> {
        Ok(match &self.database_credentials {
            Some((prefix, mount, role)) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    FfiError::config(format!("database.credentials ({prefix}): {e}"))
                };
                let server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                if !self.development && server.allow_plain_http {
                    return Err(FfiError::config(
                        "database.credentials: plain HTTP is refused in the production profile",
                    ));
                }
                let token = pqc_agility_secrets_vault::token_from_env(prefix).map_err(vault)?;
                Some(Arc::new(
                    pqc_agility_secrets_vault::VaultDatabaseCredentials::new(
                        &server, token, mount, role,
                    )
                    .map_err(vault)?,
                ))
            }
            None => None,
        })
    }

    /// PostgreSQL settings, with dynamic credentials and the production TLS rule.
    fn pg_config(&self) -> FfiResult<pqc_agility_store_postgres::PgConfig> {
        // The credentials source first, so configuration errors surface before environment ones.
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_postgres::PgConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// The production profile always connects to the database over verified TLS.
    fn check_database_tls(&self, require_tls: bool) -> FfiResult<()> {
        if !self.development && !require_tls {
            return Err(FfiError::config(format!(
                "database ({}): REQUIRE_TLS=false is refused in the production profile",
                self.database_prefix
            )));
        }
        Ok(())
    }

    /// MySQL / MariaDB settings, with dynamic credentials and the production TLS rule.
    fn mysql_config(&self) -> FfiResult<pqc_agility_store_mysql::MySqlConfig> {
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_mysql::MySqlConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// The external secrets store (Vault / OpenBao KV or AWS Secrets Manager), when configured.
    fn external_store(&self, chain: &Arc<ProviderChain>) -> FfiResult<Option<ExternalStore>> {
        match &self.secrets {
            Secrets::DevDatabase(_) => Ok(None),
            Secrets::VaultKv {
                env_prefix,
                mount,
                path_prefix,
            } => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    FfiError::config(format!("secrets ({env_prefix}): {e}"))
                };
                let mut c = pqc_agility_secrets_vault::VaultKvConfig::from_env(env_prefix)
                    .map_err(vault)?;
                if let Some(m) = mount {
                    c.mount.clone_from(m);
                }
                if let Some(p) = path_prefix {
                    c.path_prefix.clone_from(p);
                }
                if !self.development && c.server.allow_plain_http {
                    return Err(FfiError::config(
                        "secrets: plain HTTP is refused in the production profile",
                    ));
                }
                let token = pqc_agility_secrets_vault::token_from_env(env_prefix).map_err(vault)?;
                let store = Arc::new(
                    pqc_agility_secrets_vault::VaultKvStore::new(&c, token, chain.clone())
                        .map_err(vault)?,
                );
                Ok(Some((store.clone(), store)))
            }
            Secrets::AwsSecretsManager {
                env_prefix,
                name_prefix,
            } => {
                let aws = |e: pqc_agility_secrets_aws::AwsError| {
                    FfiError::config(format!("secrets ({env_prefix}): {e}"))
                };
                let c = pqc_agility_secrets_aws::AwsConfig::from_env(env_prefix).map_err(aws)?;
                if !self.development && c.allow_plain_http {
                    return Err(FfiError::config(
                        "secrets: plain HTTP is refused in the production profile",
                    ));
                }
                let store = Arc::new(
                    pqc_agility_secrets_aws::AwsSecretsStore::new(
                        &c,
                        Arc::new(pqc_agility_secrets_aws::EnvCredentials),
                        name_prefix,
                        chain.clone(),
                    )
                    .map_err(aws)?,
                );
                Ok(Some((store.clone(), store)))
            }
        }
    }

    /// The provider chain, with the startup capability check (Section 6.1).
    fn chain(&self) -> FfiResult<Arc<ProviderChain>> {
        self.crypto.chain()
    }
}

/// Schema names: `[a-z0-9_]{1,63}`.
fn ident_check(s: &str) -> FfiResult<()> {
    if s.is_empty()
        || s.len() > 63
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(FfiError::config("secrets.schema is invalid"));
    }
    Ok(())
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
    /// Opens the engine from a deployment configuration
    /// (`spec/interfaces/schemas/deployment-config-v1.schema.json`; `service_name` required).
    pub fn open(config_json: &str) -> FfiResult<Self> {
        let d = Deployment::parse(config_json)?;
        let service = d
            .service_name
            .clone()
            .ok_or_else(|| FfiError::config("service_name is required to open an engine"))?;
        let ttl = d.key_ttl_seconds;
        let chain = d.chain()?;
        let external = d.external_store(&chain)?;
        let kind = d.database;
        type Ports = (
            Arc<dyn KeyMetadataRepository>,
            Arc<dyn SecretKeyStore>,
            Arc<dyn FieldPolicyRepository>,
            SubjectPorts,
            WirePorts,
        );
        let remote_wrapper = d.remote_key_wrapper(&chain)?;
        let ports = |store: Arc<dyn StorePorts>,
                     secrets: &Arc<dyn SecretKeyStore>|
         -> FfiResult<_> {
            let wrapper: Arc<dyn pqc_agility_core::subject::KeyWrapper> = match &remote_wrapper {
                Some(w) => w.clone(),
                None => Arc::new(pqc_agility_core::subject::LocalKeyWrapper::new(
                    chain.clone(),
                    secrets.clone(),
                )),
            };
            let subject = SubjectPorts {
                keys: store.clone().subject_keys(),
                wrapper,
            };
            let wire = WirePorts {
                counterparties: store.clone().counterparties(),
                policies: store.clone().wire_policies(),
                replay: store.replay(),
            };
            Ok((subject, wire))
        };
        let (metadata, secrets, policies, subject, wire): Ports = if kind == DatabaseKind::Postgres
        {
            let cfg = d.pg_config()?;
            let pool = cfg.pool()?;
            let secrets: Arc<dyn SecretKeyStore> = match (&external, &d.secrets) {
                (Some((reader, _)), _) => reader.clone(),
                (None, Secrets::DevDatabase(schema)) => Arc::new(
                    pqc_agility_store_postgres::dev::DevSecretStore::new(pool.clone(), schema)?,
                ),
                (None, _) => return Err(FfiError::config("secrets")),
            };
            let store = Arc::new(pqc_agility_store_postgres::PgStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            )?);
            let (subject, wire) = ports(store.clone(), &secrets)?;
            (store.clone(), secrets, store, subject, wire)
        } else {
            let cfg = d.mysql_config()?;
            let pool = cfg.pool()?;
            let secrets: Arc<dyn SecretKeyStore> = match (&external, &d.secrets) {
                (Some((reader, _)), _) => reader.clone(),
                (None, Secrets::DevDatabase(schema)) => Arc::new(
                    pqc_agility_store_mysql::dev::DevSecretStore::new(pool.clone(), schema)?,
                ),
                (None, _) => return Err(FfiError::config("secrets")),
            };
            let store = Arc::new(pqc_agility_store_mysql::MySqlStore::with_pool(
                pool,
                &cfg,
                secrets.clone(),
            ));
            let (subject, wire) = ports(store.clone(), &secrets)?;
            (store.clone(), secrets, store, subject, wire)
        };
        let chain_for_engine = chain.clone();
        Ok(Self {
            engine: Engine::new(
                &service,
                chain_for_engine,
                metadata,
                secrets,
                policies,
                Arc::new(SystemClock),
                ttl,
            )
            .with_data_subjects(subject)
            .with_wire(wire),
        })
    }

    /// Runs an operation; returns the response JSON. Responses holding plaintext are wrapped in
    /// [`Zeroizing`] so they are wiped when dropped.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        let mut req = parse(request_json)?;
        let result = self.dispatch(operation, &req);
        wipe_json(&mut req);
        result
    }

    fn dispatch(&self, operation: &str, req: &Value) -> FfiResult<Zeroizing<String>> {
        let out = match operation {
            "protect_field" => {
                let ctx = field_context(req)?;
                let plaintext = Zeroizing::new(
                    B64.decode(str_field(req, "plaintext_b64")?)
                        .map_err(|_| FfiError::request("plaintext_b64 is not Base64"))?,
                );
                let v = self
                    .engine
                    .protect_field(&ctx, &plaintext, opt_str(req, "org_id")?)?;
                stored_to_json(&self.engine.to_stored(&v)?).to_string()
            }
            "open_field" => {
                let ctx = field_context(req)?;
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
            "protect_subject_field" => {
                let ctx = field_context(req)?;
                let plaintext = Zeroizing::new(
                    B64.decode(str_field(req, "plaintext_b64")?)
                        .map_err(|_| FfiError::request("plaintext_b64 is not Base64"))?,
                );
                let v = self.engine.protect_subject_field(
                    &ctx,
                    &plaintext,
                    str_field(req, "data_subject_id")?,
                    opt_str(req, "org_id")?,
                )?;
                stored_to_json(&self.engine.to_stored(&v)?).to_string()
            }
            "open_subject_field" => {
                let ctx = field_context(req)?;
                let stored = stored_from_json(
                    req.get("value")
                        .ok_or_else(|| FfiError::request("value is required"))?,
                )?;
                let pv = self.engine.from_stored(&stored)?;
                let plaintext = self.engine.open_subject_field(
                    &ctx,
                    &pv,
                    str_field(req, "data_subject_id")?,
                )?;
                let encoded = Zeroizing::new(B64.encode(plaintext.as_slice()));
                return Ok(Zeroizing::new(format!(
                    "{{\"plaintext_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "seal_wire" => {
                let payload = Zeroizing::new(
                    B64.decode(str_field(req, "payload_b64")?)
                        .map_err(|_| FfiError::request("payload_b64 is not Base64"))?,
                );
                let own = |k: &str| opt_str(req, k).map(|o| o.map(str::to_owned));
                let send = pqc_agility_core::engine::WireSendRequest {
                    channel: core_form::channel(str_field(req, "channel")?)?,
                    org_id: str_field(req, "org_id")?.to_owned(),
                    counterparty_id: own("counterparty_id")?,
                    internal_receiver_org_id: own("internal_receiver_org_id")?,
                    message_id: own("message_id")?,
                    endpoint: own("endpoint")?,
                    session_id: own("session_id")?,
                    stream_id: core_form::opt_u64_any(req, "stream_id")?,
                    sequence: core_form::opt_u64_any(req, "sequence")?,
                };
                json!({ "envelope": self.engine.seal_wire(&send, &payload)? }).to_string()
            }
            "open_wire" => {
                let rx = pqc_agility_core::engine::WireReceiveContext {
                    channel: core_form::channel(str_field(req, "channel")?)?,
                    org_id: str_field(req, "org_id")?.to_owned(),
                    endpoint: opt_str(req, "endpoint")?.map(str::to_owned),
                };
                let o = self.engine.open_wire(str_field(req, "envelope")?, &rx)?;
                let encoded = Zeroizing::new(B64.encode(o.payload.as_slice()));
                let head = json!({
                    "sender_org_id": o.sender_org_id,
                    "message_id": o.message_id,
                    "sequence": o.sequence.map(|v| v.to_string()),
                })
                .to_string();
                let head = head.strip_suffix('}').unwrap_or(&head);
                return Ok(Zeroizing::new(format!(
                    "{head},\"payload_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "public_keys" => {
                let b = Binding {
                    org_id: opt_str(req, "org_id")?.map(str::to_owned),
                    key_label: str_field(req, "key_label")?.to_owned(),
                    key_version: u32_field(req, "key_version")?,
                };
                let keys = self.engine.resolve_keys(&b)?;
                let encryption = match &keys.encryption.mode {
                    pqc_agility_core::crypto_core::EncryptionMode::Kem {
                        algorithm,
                        public_key,
                        ..
                    } => json!({
                        "cipher": keys.encryption.cipher,
                        "kem_algorithm": algorithm,
                        "public_key_b64": B64.encode(public_key),
                    }),
                    pqc_agility_core::crypto_core::EncryptionMode::Symmetric(_) => Value::Null,
                };
                let signature = keys.authentication.public_key.as_ref().map(|pk| {
                    json!({
                        "algorithm": keys.authentication.algorithm,
                        "public_key_b64": B64.encode(pk),
                    })
                });
                json!({
                    "binding": binding_json(&b),
                    "encryption": encryption,
                    "signature": signature,
                })
                .to_string()
            }
            "invalidate_counterparty" => {
                self.engine
                    .invalidate_counterparty(str_field(req, "counterparty_id")?);
                "{}".to_owned()
            }
            "clear_wire_cache" => {
                self.engine.clear_wire_cache();
                "{}".to_owned()
            }
            "blind_index_query" => {
                let values = self.engine.blind_index_query_values(
                    str_field(req, "table")?,
                    str_field(req, "column")?,
                    str_field(req, "value")?,
                    opt_str(req, "org_id")?,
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
    /// Opens the provisioning service from a deployment configuration. The production setting
    /// follows `profile`; `provisioning` sets policy enforcement, key destruction, and the
    /// inventory window.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        let d = Deployment::parse(config_json)?;
        let chain = d.chain()?;
        let p = d.provisioning.clone();
        let settings = ProvisioningConfig {
            allow_key_destruction: cfg(bool_field(&p, "allow_key_destruction", false))?,
            production: !d.development,
            enforce_policy: cfg(bool_field(&p, "enforce_policy", true))?,
            inventory_window_days: cfg(opt_u32(&p, "inventory_window_days"))?.unwrap_or(7),
        };
        let external = d.external_store(&chain)?;
        let kind = d.database;
        let inner = if kind == DatabaseKind::Postgres {
            use pqc_agility_store_postgres as pg;
            let cfg = d.pg_config()?;
            let pool = cfg.pool()?;
            let writer: Arc<dyn SecretKeyWriter> = match (&external, &d.secrets) {
                (Some((_, writer)), _) => writer.clone(),
                (None, Secrets::DevDatabase(schema)) => {
                    let store = Arc::new(pg::dev::DevSecretStore::new(pool.clone(), schema)?);
                    Arc::new(pg::dev::DevSecretWriter::new(store, chain.clone(), schema)?)
                }
                (None, _) => return Err(FfiError::config("secrets")),
            };
            Provisioning::Postgres(pg::provisioning::PgProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?)
        } else {
            use pqc_agility_store_mysql as my;
            let cfg = d.mysql_config()?;
            let pool = cfg.pool()?;
            let writer: Arc<dyn SecretKeyWriter> = match (&external, &d.secrets) {
                (Some((_, writer)), _) => writer.clone(),
                (None, Secrets::DevDatabase(schema)) => {
                    let store = Arc::new(my::dev::DevSecretStore::new(pool.clone(), schema)?);
                    Arc::new(my::dev::DevSecretWriter::new(store, chain.clone(), schema)?)
                }
                (None, _) => return Err(FfiError::config("secrets")),
            };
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
            "register_counterparty" => {
                let a = actor(&req)?;
                let id = both!(self, p => p.register_counterparty(
                    opt_str(&req, "org_id")?,
                    str_field(&req, "partner_org_id")?,
                    str_field(&req, "display_name")?,
                    &a,
                ))?;
                json!({ "counterparty_id": id }).to_string()
            }
            "set_counterparty_status" => {
                let a = actor(&req)?;
                both!(self, p => p.set_counterparty_status(
                    str_field(&req, "counterparty_id")?,
                    str_field(&req, "status")?,
                    str_field(&req, "reason")?,
                    &a,
                ))?;
                "{}".to_owned()
            }
            "import_counterparty_keys" => {
                let b64 = |v: &Value, k: &str| -> FfiResult<Vec<u8>> {
                    B64.decode(str_field(v, k)?)
                        .map_err(|_| FfiError::request(format!("{k} is not Base64")))
                };
                let encryption = match req.get("encryption").filter(|v| !v.is_null()) {
                    Some(e) => Some((
                        str_field(e, "cipher")?.to_owned(),
                        str_field(e, "kem_algorithm")?.to_owned(),
                        b64(e, "public_key_b64")?,
                    )),
                    None => None,
                };
                let signature = match req.get("signature").filter(|v| !v.is_null()) {
                    Some(sg) => Some((
                        str_field(sg, "algorithm")?.to_owned(),
                        b64(sg, "public_key_b64")?,
                    )),
                    None => None,
                };
                let r = pqc_agility_core::provisioning::CounterpartyKeyImport {
                    counterparty_id: str_field(&req, "counterparty_id")?.to_owned(),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    key_version: u32_field(&req, "key_version")?,
                    encryption,
                    signature,
                };
                let a = actor(&req)?;
                both!(self, p => p.import_counterparty_keys(&r, &a))?;
                "{}".to_owned()
            }
            "upsert_wire_channel_policy" => {
                let spec = pqc_agility_core::provisioning::WirePolicySpec {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    counterparty_id: opt_str(&req, "counterparty_id")?.map(str::to_owned),
                    channel: str_field(&req, "channel")?.to_owned(),
                    direction: str_field(&req, "direction")?.to_owned(),
                    signer_key_label: str_field(&req, "signer_key_label")?.to_owned(),
                    recipient_key_label: str_field(&req, "recipient_key_label")?.to_owned(),
                    replay_window_seconds: opt_u32(&req, "replay_window_seconds")?.unwrap_or(300),
                    enabled: bool_field(&req, "enabled", true)?,
                };
                let a = actor(&req)?;
                both!(self, p => p.upsert_wire_channel_policy(&spec, &a))?;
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
            "export_cbom" => {
                let options = pqc_agility_core::cbom::CbomOptions {
                    include_tenants: bool_field(&req, "include_tenants", false)?,
                    include_nodes: bool_field(&req, "include_nodes", false)?,
                };
                both!(self, p => p.export_cbom(options))?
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

    fn base() -> Value {
        json!({
            "config_version": 1,
            "profile": "development",
            "service_name": "crm",
            "database": {"kind": "postgresql", "env_prefix": "PQCA_FFI_UNSET"},
            "secrets": {"kind": "dev_database"},
        })
    }

    fn reason_and_message(c: &Value) -> (String, String) {
        let e = err(EngineHandle::open(&c.to_string()));
        (e.reason, e.message)
    }

    #[test]
    fn configuration_is_checked_before_connecting() {
        assert_eq!(err(EngineHandle::open("not json")).reason, "invalid_config");
        // A valid configuration reaches the connection step: the missing environment is reported.
        assert_eq!(reason_and_message(&base()).0, "store_error");
        let refused = |edit: &dyn Fn(&mut Value), needle: &str| {
            let mut c = base();
            edit(&mut c);
            let (reason, message) = reason_and_message(&c);
            assert_eq!(reason, "invalid_config", "{message}");
            assert!(message.contains(needle), "{needle}: {message}");
        };
        refused(&|c| c["profile"] = json!("production"), "development");
        refused(&|c| c["config_version"] = json!(2), "config_version");
        refused(
            &|c| c["providers"] = json!(["aws-lc"]),
            "unknown key providers",
        );
        refused(
            &|c| c["database"]["password"] = json!("x"),
            "unknown key password",
        );
        refused(
            &|c| c["database"]["kind"] = json!("oracle"),
            "database.kind",
        );
        refused(
            &|c| c["database"]["env_prefix"] = json!("lower"),
            "env_prefix",
        );
        refused(
            &|c| c["database"]["authentication"] = json!("iam_token"),
            "not available",
        );
        refused(
            &|c| c["database"]["authentication"] = json!("vault_dynamic"),
            "database.credentials is required",
        );
        refused(
            &|c| c["database"]["credentials"] = json!({"env_prefix": "X", "role": "r"}),
            "only used with vault_dynamic",
        );
        refused(
            &|c| {
                c["database"]["authentication"] = json!("vault_dynamic");
                c["database"]["credentials"] =
                    json!({"env_prefix": "PQCA_FFI_UNSET_DBCREDS", "role": "pqca-runtime"});
            },
            "ADDR is required",
        );
        refused(
            &|c| {
                c["database"]["kind"] = json!("mysql");
                c["database"]["authentication"] = json!("vault_dynamic");
                c["database"]["credentials"] = json!({"env_prefix": "X", "role": "r"});
            },
            "ADDR is required",
        );
        refused(
            &|c| c["crypto"] = json!({"backend": "native"}),
            "language packages",
        );
        refused(
            &|c| c["crypto"] = json!({"provider_order": ["native"]}),
            "provider_order",
        );
        refused(
            &|c| c["crypto"] = json!({"algorithm_backends": {"ML-DSA-65": "native"}}),
            "ML-DSA-65",
        );
        refused(
            &|c| c["crypto"] = json!({"core_providers": ["nope"]}),
            "unknown provider",
        );
        refused(
            &|c| {
                c["crypto"] = json!({"core_providers": ["aws-lc"], "required_algorithms": ["SLH-DSA-SHA2-192s"]})
            },
            "SLH-DSA",
        );
        refused(&|c| c["io"] = json!("native"), "sans-I/O");
        // AWS Secrets Manager is available: without its environment, the missing region is reported.
        refused(
            &|c| {
                c["secrets"] =
                    json!({"kind": "aws_secrets_manager", "env_prefix": "PQCA_FFI_UNSET_AWS"})
            },
            "REGION is required",
        );
        refused(
            &|c| c["secrets"] = json!({"kind": "aws_secrets_manager", "env_prefix": "PQCA_AWS", "name_prefix": "bad prefix"}),
            "name_prefix",
        );
        // Vault KV is available: without its environment, the missing address is reported.
        refused(
            &|c| c["secrets"] = json!({"kind": "vault_kv", "env_prefix": "PQCA_FFI_UNSET_VAULT"}),
            "ADDR is required",
        );
        refused(
            &|c| c["secrets"] = json!({"kind": "vault_kv", "env_prefix": "PQCA_FFI_UNSET_VAULT", "mount": "../sys"}),
            "secrets.mount",
        );
        refused(
            &|c| c["key_wrapping"] = json!({"kind": "aws_kms", "env_prefix": "PQCA_FFI_UNSET_KMS"}),
            "REGION is required",
        );
        refused(
            &|c| {
                c["key_wrapping"] =
                    json!({"kind": "vault_transit", "env_prefix": "PQCA_FFI_UNSET_TRANSIT"})
            },
            "ADDR is required",
        );
        refused(
            &|c| c["key_wrapping"] = json!({"kind": "hsm"}),
            "key_wrapping.kind hsm",
        );
        refused(
            &|c| c["cache"] = json!({"key_ttl_seconds": 100_000}),
            "key_ttl_seconds",
        );
        refused(
            &|c| c["provisioning"] = json!({"surprise": true}),
            "unknown key surprise",
        );
        let mut c = base();
        c.as_object_mut().unwrap().remove("service_name");
        assert!(reason_and_message(&c).1.contains("service_name"));
    }

    /// The spec's deployment examples: invalid ones are refused as configuration errors; valid
    /// ones either reach the connection step or are refused only for options this build lacks.
    #[test]
    fn spec_deployment_examples() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/interfaces/examples/deployment");
        let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap();
        let mut seen = 0;
        for entry in std::fs::read_dir(dir.join("invalid")).unwrap() {
            let e = err(EngineHandle::open(&read(&entry.unwrap().path())));
            assert_eq!(e.reason, "invalid_config", "{e:?}");
            seen += 1;
        }
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let e = err(EngineHandle::open(&read(&path)));
            let accepted = e.reason == "store_error"
                || e.message.contains("not available in this build")
                || e.message.contains("sans-I/O");
            assert!(accepted, "{}: {e:?}", path.display());
            seen += 1;
        }
        assert!(seen >= 7);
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
