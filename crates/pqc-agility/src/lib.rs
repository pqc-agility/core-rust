//! PQC Agility for Rust: the engine and the provisioning service built from a deployment
//! configuration file, the same file the Python and PHP packages read
//! (`spec/interfaces/schemas/deployment-config-v1.schema.json`).
//!
//! ```no_run
//! use pqc_agility::{Engine, FromConfig, Provisioning};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = std::fs::read_to_string("pqc-agility.json")?;
//! let engine = Engine::from_config(&config)?;
//! let provisioning = Provisioning::from_config(&config)?;
//! # let _ = (engine, provisioning);
//! # Ok(())
//! # }
//! ```
//!
//! The configuration is checked strictly: unknown keys are refused, and options this build does
//! not provide are refused by name rather than ignored. The production profile refuses a
//! database without TLS, plain HTTP to a key service, and the development secrets store.
//! Database credentials are read from the environment (`{prefix}_PASSWORD_FILE` or
//! `{prefix}_PASSWORD`), never from the configuration.
//!
//! The types of the core library are re-exported: [`Engine`], [`FieldContext`], [`Binding`],
//! and the provisioning requests.

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{AuditCheckpoint, CheckpointSigner};
use pqc_agility_core::engine::{
    FieldPolicyRepository, KeyMetadataRepository, SecretKeyStore, SecretKeyWriter, StoreError,
    SubjectPorts, SystemClock, WirePorts,
};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::provisioning::{ProvisioningConfig, ProvisioningError, ProvisioningResult};
use serde_json::Value;

pub mod erasure;
pub mod rotation;

pub use pqc_agility_core;
pub use pqc_agility_core::cbom::CbomOptions;
pub use pqc_agility_core::checkpoint;

mod checkpoints;
pub use checkpoints::{AuditCheckpoints, generate_checkpoint_key};
pub use pqc_agility_core::crypto_core::{Binding, CryptoError, FieldContext, KeyStatus};
pub use pqc_agility_core::engine::{
    EncryptionPublicKey, Engine, PublicKeys, RotationBatch, RotationProgress, SignaturePublicKey,
    SubjectValueCount, ValidationCheck, ValidationReport,
};
pub use pqc_agility_core::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, EvaluationReport,
    FieldPolicySpec, KeyVersionRequest, TransitionAction, WirePolicySpec,
};
pub use pqc_agility_core::storage::StoredValue;

/// A configuration or setup error: a stable reason code (`invalid_config`, a store error kind's
/// reason such as `store_unavailable` or `store_refused`, or a provisioning reason) and a message
/// without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Reason code.
    pub reason: String,
    /// Description for logs.
    pub message: String,
}

impl Error {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
        }
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new("invalid_config", message)
    }

    fn request(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.message)
    }
}

impl std::error::Error for Error {}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        Self::new(e.kind().reason().as_str(), e.message())
    }
}

impl From<ProvisioningError> for Error {
    fn from(e: ProvisioningError) -> Self {
        let reason = match &e {
            ProvisioningError::Invalid(_) => "invalid_request",
            ProvisioningError::NotFound(_) => "not_found",
            ProvisioningError::Transition(_) => "transition_not_allowed",
            ProvisioningError::SameActor => "same_actor",
            ProvisioningError::Algorithm(_) => "algorithm_not_allowed",
            ProvisioningError::Policy(_) => "policy_refused",
            ProvisioningError::Store(s) => s.kind().reason().as_str(),
        };
        Self::new(reason, e.to_string())
    }
}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

// ----------------------------------------------------------------------------- JSON helpers

fn parse(json: &str) -> Result<Value> {
    if json.len() > pqc_agility_core::limits::MAX_WIRE_ENVELOPE {
        return Err(Error::request("request too large"));
    }
    pqc_agility_core::json::from_str_strict(json).map_err(|e| match e {
        pqc_agility_core::json::StrictJsonError::DuplicateKey => {
            Error::request("a name appears twice in one object of the request")
        }
        pqc_agility_core::json::StrictJsonError::Syntax => Error::request("request is not JSON"),
    })
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::request(format!("{key} is required")))
}

fn opt_str<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(Error::request(format!("{key} must be a string"))),
    }
}

fn opt_u32(v: &Value, key: &str) -> Result<Option<u32>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| Error::request(format!("{key} must be an unsigned integer"))),
    }
}

fn bool_field(v: &Value, key: &str, default: bool) -> Result<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(Error::request(format!("{key} must be a boolean"))),
    }
}

fn strings(v: &Value, key: &str) -> Result<Vec<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::request(format!("{key} must hold strings")))
            })
            .collect(),
        Some(_) => Err(Error::request(format!("{key} must be an array"))),
    }
}

// ----------------------------------------------------------------------------- configuration

fn only_keys(v: &Value, section: &str, allowed: &[&str]) -> Result<()> {
    match v {
        Value::Object(m) => {
            if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
                return Err(Error::config(format!("{section}: unknown key {k}")));
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err(Error::config(format!("{section} must be an object"))),
    }
}

fn cfg<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| Error::config(e.message))
}

/// `[A-Z][A-Z0-9_]{0,47}`: environment variable prefixes.
fn env_prefix(v: &Value, section: &str) -> Result<String> {
    let p = cfg(str_field(v, "env_prefix"))?;
    let ok = p.len() <= 48
        && p.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && p.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(Error::config(format!("{section}.env_prefix is invalid")));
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

fn kv_path(v: &Value, key: &str) -> Result<Option<String>> {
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
        Some(_) => Err(Error::config(format!("secrets.{key} is invalid"))),
    }
}

/// The `crypto` section: through the C ABI the backend is the Rust core.
#[derive(Debug, Clone)]
pub struct CryptoSettings {
    core_providers: Vec<String>,
    required_algorithms: Vec<String>,
    require_validated_module: bool,
}

impl CryptoSettings {
    /// Reads the `crypto` section of a configuration document (parsed JSON).
    pub fn parse(c: &Value) -> Result<Self> {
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
                return Err(Error::config(
                    "crypto.backend native is provided by language packages, not by the C ABI",
                ));
            }
            Some(other) => return Err(Error::config(format!("crypto.backend {other}"))),
        }
        let order = cfg(strings(&crypto, "provider_order"))?;
        if !order.is_empty() && !order.iter().any(|p| p == "core") {
            return Err(Error::config(
                "crypto.provider_order without core cannot be served through the C ABI",
            ));
        }
        if let Some(Value::Object(pins)) = crypto.get("algorithm_backends")
            && let Some((alg, _)) = pins.iter().find(|(_, b)| b.as_str() != Some("core"))
        {
            return Err(Error::config(format!(
                "crypto.algorithm_backends: {alg} is pinned to a backend the C ABI does not provide"
            )));
        }
        let mut core_providers = cfg(strings(&crypto, "core_providers"))?;
        if crypto.get("core_providers").is_none() {
            core_providers = vec!["aws-lc".to_owned(), "rustcrypto".to_owned()];
        }
        if core_providers.is_empty() {
            return Err(Error::config("crypto.core_providers must not be empty"));
        }

        Ok(Self {
            core_providers,
            required_algorithms: cfg(strings(&crypto, "required_algorithms"))?,
            require_validated_module: cfg(bool_field(&crypto, "require_validated_module", false))?,
        })
    }

    /// The provider chain, with the startup capability check (Section 6.1).
    pub fn chain(&self) -> Result<Arc<ProviderChain>> {
        let mut providers: Vec<Arc<dyn CryptoProvider>> = Vec::new();
        for n in &self.core_providers {
            providers.push(match n.as_str() {
                "aws-lc" => Arc::new(
                    pqc_agility_provider_aws_lc::AwsLcProvider::new()
                        .map_err(|_| Error::config("aws-lc provider unavailable"))?,
                ),
                "rustcrypto" => {
                    Arc::new(pqc_agility_provider_rustcrypto::RustCryptoProvider::new())
                }
                "openssl" => {
                    return Err(Error::config(
                        "crypto.core_providers openssl is not available in this build",
                    ));
                }
                other => {
                    return Err(Error::config(format!(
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
                return Err(Error::config(format!(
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
    accept_v1_subject_values: bool,
    audit_checkpoints: Value,
    provisioning: Value,
}

impl Deployment {
    fn parse(config_json: &str) -> Result<Self> {
        let c = parse(config_json).map_err(|_| Error::config("config is not JSON"))?;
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
                "subject_values",
                "audit_checkpoints",
                "provisioning",
            ],
        )?;
        if c.get("config_version").and_then(Value::as_u64) != Some(1) {
            return Err(Error::config("config_version must be 1"));
        }
        let development = match cfg(str_field(&c, "profile"))? {
            "development" => true,
            "production" => false,
            _ => {
                return Err(Error::config("profile must be development or production"));
            }
        };

        let crypto = CryptoSettings::parse(&c)?;

        // io: the engine form performs I/O with the Rust adapters.
        match cfg(opt_str(&c, "io"))? {
            None | Some("rust") => {}
            Some("native") => {
                return Err(Error::config(
                    "io native performs I/O in the host: use the sans-I/O core handle (pqca_core_open)",
                ));
            }
            Some(other) => return Err(Error::config(format!("io {other}"))),
        }

        let db = c
            .get("database")
            .ok_or_else(|| Error::config("database is required"))?;
        only_keys(
            db,
            "database",
            &["kind", "env_prefix", "authentication", "credentials"],
        )?;
        let database = match cfg(str_field(db, "kind"))? {
            "postgresql" => DatabaseKind::Postgres,
            "mysql" | "mariadb" => DatabaseKind::MySql,
            other => return Err(Error::config(format!("database.kind {other}"))),
        };
        let database_credentials = match cfg(opt_str(db, "authentication"))? {
            None | Some("password") => {
                if db.get("credentials").is_some() {
                    return Err(Error::config(
                        "database.credentials is only used with vault_dynamic",
                    ));
                }
                None
            }
            Some("vault_dynamic") => {
                let cr = db
                    .get("credentials")
                    .ok_or_else(|| Error::config("database.credentials is required"))?;
                only_keys(cr, "database.credentials", &["env_prefix", "mount", "role"])?;
                let role = cfg(str_field(cr, "role"))?;
                if role.is_empty()
                    || role.len() > 128
                    || !role
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                {
                    return Err(Error::config("database.credentials.role is invalid"));
                }
                Some((
                    env_prefix(cr, "database.credentials")?,
                    kv_path(cr, "mount")?.unwrap_or_else(|| "database".into()),
                    role.to_owned(),
                ))
            }
            Some(other) => {
                return Err(Error::config(format!(
                    "database.authentication {other} is not available in this build"
                )));
            }
        };
        let database_prefix = env_prefix(db, "database")?;

        let secrets = c
            .get("secrets")
            .ok_or_else(|| Error::config("secrets is required"))?;
        let secrets = match cfg(str_field(secrets, "kind"))? {
            "dev_database" => {
                only_keys(secrets, "secrets", &["kind", "schema"])?;
                if !development {
                    return Err(Error::config(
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
                    return Err(Error::config("secrets.name_prefix is invalid"));
                }
                Secrets::AwsSecretsManager {
                    env_prefix: env_prefix(secrets, "secrets")?,
                    name_prefix: name_prefix.to_owned(),
                }
            }
            other => return Err(Error::config(format!("secrets.kind {other}"))),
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
                other => return Err(Error::config(format!("key_wrapping.kind {other}"))),
            }
        };

        let cache = c.get("cache").cloned().unwrap_or(Value::Null);
        only_keys(&cache, "cache", &["key_ttl_seconds"])?;
        let key_ttl_seconds = match cache.get("key_ttl_seconds") {
            None | Some(Value::Null) => 300,
            Some(n) => n
                .as_u64()
                .filter(|n| *n <= 86_400)
                .ok_or_else(|| Error::config("cache.key_ttl_seconds must be 0 to 86400"))?,
        };

        let subject_values = c.get("subject_values").cloned().unwrap_or(Value::Null);
        only_keys(&subject_values, "subject_values", &["accept_v1"])?;
        let accept_v1_subject_values = cfg(bool_field(&subject_values, "accept_v1", true))?;
        let audit_checkpoints = c.get("audit_checkpoints").cloned().unwrap_or(Value::Null);
        AuditCheckpoints::check(&audit_checkpoints)?;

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
            accept_v1_subject_values,
            audit_checkpoints,
            provisioning,
        })
    }

    /// The key-encryption-key adapter for Mode C subject keys when it is a key service (Transit
    /// or KMS); `None` for local wrapping, which needs the secrets store. Built before any
    /// database connection, so its configuration errors are reported first.
    fn remote_key_wrapper(
        &self,
        chain: &Arc<ProviderChain>,
    ) -> Result<Option<Arc<dyn pqc_agility_core::subject::KeyWrapper>>> {
        Ok(Some(match &self.key_wrapping {
            KeyWrapping::Local => return Ok(None),
            KeyWrapping::VaultTransit(prefix) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let mut server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                self.production_tls13(&mut server.tls13_only);
                if !self.development && server.allow_plain_http {
                    return Err(Error::config(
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
                    .map_err(|e| Error::config(format!("key_wrapping ({prefix}): {e}")))?,
                )
            }
            KeyWrapping::AwsKms(prefix) => {
                let kms = |e: pqc_agility_keywrap_awskms::AwsKmsError| {
                    Error::config(format!("key_wrapping ({prefix}): {e}"))
                };
                let mut c = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(prefix)
                    .map_err(|e| Error::config(format!("key_wrapping ({prefix}): {e}")))?;
                self.production_tls13(&mut c.tls13_only);
                if !self.development && c.allow_plain_http {
                    return Err(Error::config(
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
    ) -> Result<Option<Arc<dyn pqc_agility_core::credentials::DatabaseCredentials>>> {
        Ok(match &self.database_credentials {
            Some((prefix, mount, role)) => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("database.credentials ({prefix}): {e}"))
                };
                let mut server =
                    pqc_agility_secrets_vault::VaultConfig::from_env(prefix).map_err(vault)?;
                self.production_tls13(&mut server.tls13_only);
                if !self.development && server.allow_plain_http {
                    return Err(Error::config(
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
    fn pg_config(&self) -> Result<pqc_agility_store_postgres::PgConfig> {
        // The credentials source first, so configuration errors surface before environment ones.
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_postgres::PgConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        self.production_tls13(&mut cfg.tls13_only);
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// In the production profile, a database, Vault, or AWS connection without `TLS_MIN_VERSION` uses
    /// TLS 1.3 only: TLS 1.2 has no post-quantum key exchange, so traffic recorded today could be
    /// decrypted later. `TLS_MIN_VERSION=1.2` is the explicit opt-out for a server without TLS 1.3.
    fn production_tls13(&self, tls13_only: &mut Option<bool>) {
        if !self.development && tls13_only.is_none() {
            *tls13_only = Some(true);
        }
    }

    /// The production profile always connects to the database over verified TLS.
    fn check_database_tls(&self, require_tls: bool) -> Result<()> {
        if !self.development && !require_tls {
            return Err(Error::config(format!(
                "database ({}): REQUIRE_TLS=false is refused in the production profile",
                self.database_prefix
            )));
        }
        Ok(())
    }

    /// MySQL / MariaDB settings, with dynamic credentials and the production TLS rule.
    fn mysql_config(&self) -> Result<pqc_agility_store_mysql::MySqlConfig> {
        let credentials = self.dynamic_credentials()?;
        let mut cfg = pqc_agility_store_mysql::MySqlConfig::from_env(&self.database_prefix)?;
        self.check_database_tls(cfg.require_tls)?;
        self.production_tls13(&mut cfg.tls13_only);
        cfg.credentials = credentials;
        Ok(cfg)
    }

    /// The external secrets store (Vault / OpenBao KV or AWS Secrets Manager), when configured.
    fn external_store(&self, chain: &Arc<ProviderChain>) -> Result<Option<ExternalStore>> {
        match &self.secrets {
            Secrets::DevDatabase(_) => Ok(None),
            Secrets::VaultKv {
                env_prefix,
                mount,
                path_prefix,
            } => {
                let vault = |e: pqc_agility_secrets_vault::VaultError| {
                    Error::config(format!("secrets ({env_prefix}): {e}"))
                };
                let mut c = pqc_agility_secrets_vault::VaultKvConfig::from_env(env_prefix)
                    .map_err(vault)?;
                if let Some(m) = mount {
                    c.mount.clone_from(m);
                }
                if let Some(p) = path_prefix {
                    c.path_prefix.clone_from(p);
                }
                self.production_tls13(&mut c.server.tls13_only);
                if !self.development && c.server.allow_plain_http {
                    return Err(Error::config(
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
                    Error::config(format!("secrets ({env_prefix}): {e}"))
                };
                let mut c =
                    pqc_agility_secrets_aws::AwsConfig::from_env(env_prefix).map_err(aws)?;
                self.production_tls13(&mut c.tls13_only);
                if !self.development && c.allow_plain_http {
                    return Err(Error::config(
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
    fn chain(&self) -> Result<Arc<ProviderChain>> {
        self.crypto.chain()
    }
}

/// Schema names: `[a-z0-9_]{1,63}`.
fn ident_check(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 63
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::config("secrets.schema is invalid"));
    }
    Ok(())
}

// ----------------------------------------------------------------------------- engine

/// Builds a value from a deployment configuration document (JSON text).
pub trait FromConfig: Sized {
    /// Builds from the configuration; `service_name` is required for the engine.
    fn from_config(config_json: &str) -> Result<Self>;
}

impl FromConfig for Engine {
    /// Opens the engine from a deployment configuration
    /// (`spec/interfaces/schemas/deployment-config-v1.schema.json`; `service_name` required).
    fn from_config(config_json: &str) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let service = d
            .service_name
            .clone()
            .ok_or_else(|| Error::config("service_name is required to open an engine"))?;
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
        let ports = |store: Arc<dyn StorePorts>, secrets: &Arc<dyn SecretKeyStore>| -> Result<_> {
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
                (None, _) => return Err(Error::config("secrets")),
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
                (None, _) => return Err(Error::config("secrets")),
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
        Ok(Engine::new(
            &service,
            chain_for_engine,
            metadata,
            secrets,
            policies,
            Arc::new(SystemClock),
            ttl,
        )
        .with_data_subjects(subject)
        .with_uncommitted_subject_values(d.accept_v1_subject_values)
        .with_wire(wire))
    }
}

// ----------------------------------------------------------------------------- provisioning

/// The provisioning service over the configured database (provisioning or policy
/// administration credential).
pub enum Provisioning {
    /// PostgreSQL.
    Postgres(pqc_agility_store_postgres::provisioning::PgProvisioning),
    /// MySQL or MariaDB.
    MySql(pqc_agility_store_mysql::provisioning::MySqlProvisioning),
}

impl std::fmt::Debug for Provisioning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Postgres(_) => "Provisioning(PostgreSQL)",
            Self::MySql(_) => "Provisioning(MySQL)",
        })
    }
}

impl Provisioning {
    /// Opens the provisioning service from a deployment configuration. The production setting
    /// follows `profile`; `provisioning` sets policy enforcement, key destruction, and the
    /// inventory window.
    pub fn from_config(config_json: &str) -> Result<Self> {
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
                (None, _) => return Err(Error::config("secrets")),
            };
            Self::Postgres(pg::provisioning::PgProvisioning::new(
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
                (None, _) => return Err(Error::config("secrets")),
            };
            Self::MySql(my::provisioning::MySqlProvisioning::new(
                pool,
                &cfg.keys_schema,
                chain,
                writer,
                settings,
            )?)
        };
        Ok(inner)
    }

    /// Adds a key version in lock-step for a label; see the store adapters.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Version 1, or the next version (the previous one moves to verify-and-decrypt only).
    /// let binding = provisioning.add_key_version(
    ///     &KeyVersionRequest {
    ///         org_id: Some(org_id.into()),
    ///         key_label: "customer-pii".into(),
    ///         encryption_algorithm: "AES-256-CTR".into(),
    ///         kem_algorithm: None, // Some("X25519MLKEM768") for the public-key envelope
    ///         ds_algorithm: "HMAC-SHA512".into(),
    ///         blind_index_algorithm: Some("HMAC-SHA512".into()),
    ///         subject_kek: false, // true for per-data-subject keys
    ///     },
    ///     actor,
    /// )?;
    /// println!("{} version {}", binding.key_label, binding.key_version);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn add_key_version(
        &self,
        req: &KeyVersionRequest,
        actor: &ActorContext,
    ) -> ProvisioningResult<Binding> {
        match self {
            Self::Postgres(p) => p.add_key_version(req, actor),
            Self::MySql(p) => p.add_key_version(req, actor),
        }
    }

    /// Moves a key version to another status.
    pub fn change_key_status(
        &self,
        binding: &Binding,
        new_status: KeyStatus,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.change_key_status(binding, new_status, reason, actor),
            Self::MySql(p) => p.change_key_status(binding, new_status, reason, actor),
        }
    }

    /// Registers a partner organization; returns its identifier.
    pub fn register_counterparty(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
        display_name: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => {
                p.register_counterparty(org_id, partner_org_id, display_name, actor)
            }
            Self::MySql(p) => p.register_counterparty(org_id, partner_org_id, display_name, actor),
        }
    }

    /// Changes a counterparty's status.
    pub fn set_counterparty_status(
        &self,
        counterparty_id: &str,
        status: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.set_counterparty_status(counterparty_id, status, reason, actor),
            Self::MySql(p) => p.set_counterparty_status(counterparty_id, status, reason, actor),
        }
    }

    /// Imports a counterparty's public keys.
    pub fn import_counterparty_keys(
        &self,
        req: &CounterpartyKeyImport,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.import_counterparty_keys(req, actor),
            Self::MySql(p) => p.import_counterparty_keys(req, actor),
        }
    }

    /// Inserts or updates a message channel policy.
    pub fn upsert_wire_channel_policy(
        &self,
        policy: &WirePolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.upsert_wire_channel_policy(policy, actor),
            Self::MySql(p) => p.upsert_wire_channel_policy(policy, actor),
        }
    }

    /// Inserts or updates how a column is protected.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// provisioning.upsert_field_policy(
    ///     &FieldPolicySpec {
    ///         service_name: "customer-service".into(),
    ///         table_name: "customers".into(),
    ///         column_name: "email".into(),
    ///         classification: "sensitive_searchable".into(),
    ///         key_label: "customer-pii".into(),
    ///         data_subject_scope: false,
    ///         blind_index_mode: "standalone".into(),
    ///         normalization_rule: Some("nfc_trim_lower".into()),
    ///         compound_columns: vec![],
    ///         active: true,
    ///     },
    ///     actor,
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn upsert_field_policy(
        &self,
        policy: &FieldPolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.upsert_field_policy(policy, actor),
            Self::MySql(p) => p.upsert_field_policy(policy, actor),
        }
    }

    /// Assigns a policy profile; returns the assignment identifier.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Policy administration: which algorithms the tenant may use, from a date.
    /// provisioning.assign_profile(&AssignmentSubject::Tenant(org_id.into()), "NIST_FIPS", "2026-01-01", actor)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn assign_profile(
        &self,
        subject: &AssignmentSubject,
        profile_name: &str,
        effective_from: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.assign_profile(subject, profile_name, effective_from, actor),
            Self::MySql(p) => p.assign_profile(subject, profile_name, effective_from, actor),
        }
    }

    /// Evaluates the assigned policies and records findings and transition actions.
    pub fn evaluate_policy(
        &self,
        as_of: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<EvaluationReport> {
        match self {
            Self::Postgres(p) => p.evaluate_policy(as_of, actor),
            Self::MySql(p) => p.evaluate_policy(as_of, actor),
        }
    }

    /// The live CBOM (CycloneDX 1.6 JSON).
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // CycloneDX 1.6 JSON from the key metadata; tenant identifiers left out by default.
    /// let cbom = provisioning.export_cbom(CbomOptions::default())?;
    /// std::fs::write("live-cbom.json", cbom)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Live CBOM](https://pqcagility.dev/docs/guides/cbom/).
    pub fn export_cbom(&self, options: CbomOptions) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.export_cbom(options),
            Self::MySql(p) => p.export_cbom(options),
        }
    }

    /// Plans a rotation job from one key version to the next; returns the job identifier. A second person approves it.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, approver: &ActorContext, org_id: &str, report: ValidationReport, count: u64) -> Result<(), Box<dyn std::error::Error>> {
    /// // Version 2 exists (`add_key_version`). The planner and the approver are different people.
    /// let job = provisioning.plan_rotation(
    ///     Some(org_id), "customer-pii", 1, 2,
    ///     "postgresql://replica", "postgresql://target", actor,
    /// )?;
    /// provisioning.approve_rotation(&job, approver)?;
    /// provisioning.start_rotation(&job, actor)?;
    /// // ... Engine::rotate_batch, then Engine::validate_batch into `report` ...
    /// provisioning.record_checks(&job, "customers", &report.checks(count, count), actor)?;
    /// if provisioning.complete_validation(&job, actor)? {
    ///     provisioning.cut_over(&job, "validated rotation", actor)?; // version 1 is disabled
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Key rotation](https://pqcagility.dev/docs/guides/rotation/).
    #[allow(clippy::too_many_arguments)] // the same signature as the store crates
    pub fn plan_rotation(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        from_version: u32,
        to_version: u32,
        source_replica_ref: &str,
        target_database_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        match self {
            Self::Postgres(p) => p.plan_rotation(
                org_id,
                key_label,
                from_version,
                to_version,
                source_replica_ref,
                target_database_ref,
                actor,
            ),
            Self::MySql(p) => p.plan_rotation(
                org_id,
                key_label,
                from_version,
                to_version,
                source_replica_ref,
                target_database_ref,
                actor,
            ),
        }
    }

    /// Approves a rotation job; the approver must not be the person who planned it.
    pub fn approve_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.approve_rotation(job_id, actor),
            Self::MySql(p) => p.approve_rotation(job_id, actor),
        }
    }

    /// Starts an approved rotation job.
    pub fn start_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.start_rotation(job_id, actor),
            Self::MySql(p) => p.start_rotation(job_id, actor),
        }
    }

    /// Cancels a rotation job before cutover.
    pub fn cancel_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.cancel_rotation(job_id, actor),
            Self::MySql(p) => p.cancel_rotation(job_id, actor),
        }
    }

    /// Records the validation checks of one table (see [`ValidationReport::checks`]).
    pub fn record_checks(
        &self,
        job_id: &str,
        table_name: &str,
        checks: &[ValidationCheck],
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.record_checks(job_id, table_name, checks, actor),
            Self::MySql(p) => p.record_checks(job_id, table_name, checks, actor),
        }
    }

    /// Completes validation; `true` when every recorded check passed.
    pub fn complete_validation(
        &self,
        job_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<bool> {
        match self {
            Self::Postgres(p) => p.complete_validation(job_id, actor),
            Self::MySql(p) => p.complete_validation(job_id, actor),
        }
    }

    /// Cuts over to the new key version; the old version is disabled.
    pub fn cut_over(
        &self,
        job_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        match self {
            Self::Postgres(p) => p.cut_over(job_id, reason, actor),
            Self::MySql(p) => p.cut_over(job_id, reason, actor),
        }
    }

    /// Verifies the hash chain of the key lifecycle audit log; returns the number of events.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, FieldPolicySpec, KeyVersionRequest, Provisioning, ValidationReport};
    /// # fn example(provisioning: &Provisioning, actor: &ActorContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Recomputes the hash chain of the key lifecycle audit log; fails if an event was altered or removed.
    /// let events = provisioning.verify_audit_chain()?;
    /// println!("{events} audit events, chain intact");
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify_audit_chain(&self) -> ProvisioningResult<u64> {
        match self {
            Self::Postgres(p) => p.verify_audit_chain(),
            Self::MySql(p) => p.verify_audit_chain(),
        }
    }

    /// Writes a signed checkpoint of the audit chain (policy administration credential;
    /// contracts Section 4.5). Copy the result ([`AuditCheckpoint::to_json`]) outside the
    /// database: a write-once bucket, a ticket, or a log service.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use pqc_agility::{AuditCheckpoints, Provisioning};
    /// # fn example(provisioning: &Provisioning, config_json: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let settings = AuditCheckpoints::from_config(config_json)?;
    /// let checkpoint = provisioning.write_checkpoint(settings.signer()?.as_ref())?;
    /// println!("{}", checkpoint.to_json()); // keep this copy outside the database
    /// // Later: the chain must match every checkpoint, external copies included.
    /// let events = provisioning.verify_audit_chain_with(&[checkpoint], settings.trusted_keys())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn write_checkpoint(
        &self,
        signer: &dyn CheckpointSigner,
    ) -> ProvisioningResult<AuditCheckpoint> {
        match self {
            Self::Postgres(p) => p.write_checkpoint(signer),
            Self::MySql(p) => p.write_checkpoint(signer),
        }
    }

    /// The checkpoints stored in `audit_checkpoints`, oldest first.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        match self {
            Self::Postgres(p) => p.checkpoints(),
            Self::MySql(p) => p.checkpoints(),
        }
    }

    /// [`Provisioning::verify_audit_chain`], and checks the chain against signed checkpoints
    /// under `trusted_keys` (from configuration, never from the database): a rebuilt chain, or
    /// removed events, fail.
    pub fn verify_audit_chain_with(
        &self,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &std::collections::HashMap<String, Vec<u8>>,
    ) -> ProvisioningResult<u64> {
        match self {
            Self::Postgres(p) => p.verify_audit_chain_with(checkpoints, trusted_keys),
            Self::MySql(p) => p.verify_audit_chain_with(checkpoints, trusted_keys),
        }
    }
}

impl FromConfig for Provisioning {
    fn from_config(config_json: &str) -> Result<Self> {
        Provisioning::from_config(config_json)
    }
}

#[cfg(test)]
mod tls_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn deployment(profile: &str, prefix: &str) -> Deployment {
        Deployment::parse(&format!(
            r#"{{"config_version": 1, "profile": "{profile}", "service_name": "t",
                "database": {{"kind": "postgresql", "env_prefix": "{prefix}"}},
                "secrets": {{"kind": "vault_kv", "env_prefix": "{prefix}_V"}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn production_uses_tls13_unless_tls12_is_named() {
        for (profile, setting, expected) in [
            ("production", None, Some(true)),
            ("production", Some(false), Some(false)),
            ("production", Some(true), Some(true)),
            ("development", None, None),
            ("development", Some(false), Some(false)),
        ] {
            let mut tls13_only = setting;
            deployment(profile, "PQCA_T3").production_tls13(&mut tls13_only);
            assert_eq!(tls13_only, expected, "{profile} {setting:?}");
        }
    }
}
