//! Signed audit checkpoints from the deployment configuration (`audit_checkpoints`; interface
//! contracts Section 4.5).
//!
//! ```json
//! "audit_checkpoints": {
//!   "signer": { "kind": "aws_kms", "env_prefix": "PQCA_AWS_KMS", "key": "alias/pqca-checkpoints" },
//!   "trusted_keys": { "arn:aws:kms:eu-west-2:111122223333:key/...": "<base64 ML-DSA-65 public key>" }
//! }
//! ```
//!
//! Signer kinds: `key_file` (`path` to a key file from [`generate_checkpoint_key`]), `aws_kms`
//! (`env_prefix`, `key`), and `vault_transit` (`env_prefix`, `key` as `{mount}/{key}`; OpenBao
//! 2.7.0 or later, since HashiCorp Vault offers ML-DSA only in Vault Enterprise). The signer is
//! connected only when a checkpoint is written. `trusted_keys` are the public keys the verifier
//! accepts, by `signer_key_id`; they come from configuration, never from the database.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{CheckpointSigner, KeyFileSigner};
use serde_json::{Value, json};

use crate::{Error, Result, cfg, env_prefix, only_keys, str_field};

/// Public keys by `signer_key_id`.
type TrustedKeys = HashMap<String, Vec<u8>>;

/// Which signer writes checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerSpec {
    KeyFile(String),
    AwsKms { prefix: String, key: String },
    VaultTransit { prefix: String, key: String },
}

/// The `audit_checkpoints` settings of a deployment.
#[derive(Clone)]
pub struct AuditCheckpoints {
    signer: Option<SignerSpec>,
    trusted_keys: HashMap<String, Vec<u8>>,
    development: bool,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for AuditCheckpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditCheckpoints")
            .field("signer", &self.signer)
            .field(
                "trusted_keys",
                &self.trusted_keys.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl AuditCheckpoints {
    /// Reads the `audit_checkpoints` section of a deployment configuration.
    pub fn from_config(config_json: &str) -> Result<Self> {
        let d = crate::Deployment::parse(config_json)?;
        let chain = d.chain()?;
        Self::parse(&d.audit_checkpoints, d.development, chain)
    }

    /// Reads the `audit_checkpoints` section (absent: no signer, no trusted keys).
    pub(crate) fn parse(
        section: &Value,
        development: bool,
        chain: Arc<ProviderChain>,
    ) -> Result<Self> {
        let (signer, trusted_keys) = Self::read_section(section)?;
        Ok(Self {
            signer,
            trusted_keys,
            development,
            chain,
        })
    }

    /// Checks the section, so every handle refuses an invalid one at startup.
    pub(crate) fn check(section: &Value) -> Result<()> {
        Self::read_section(section).map(|_| ())
    }

    fn read_section(section: &Value) -> Result<(Option<SignerSpec>, TrustedKeys)> {
        only_keys(section, "audit_checkpoints", &["signer", "trusted_keys"])?;
        let signer = match section.get("signer") {
            None | Some(Value::Null) => None,
            Some(s) => {
                let kind = cfg(str_field(s, "kind"))?;
                Some(match kind {
                    "key_file" => {
                        only_keys(s, "audit_checkpoints.signer", &["kind", "path"])?;
                        SignerSpec::KeyFile(cfg(str_field(s, "path"))?.to_owned())
                    }
                    "aws_kms" | "vault_transit" => {
                        only_keys(
                            s,
                            "audit_checkpoints.signer",
                            &["kind", "env_prefix", "key"],
                        )?;
                        let prefix = env_prefix(s, "audit_checkpoints.signer")?;
                        let key = cfg(str_field(s, "key"))?.to_owned();
                        if kind == "aws_kms" {
                            SignerSpec::AwsKms { prefix, key }
                        } else {
                            SignerSpec::VaultTransit { prefix, key }
                        }
                    }
                    other => {
                        return Err(Error::config(format!(
                            "audit_checkpoints.signer.kind {other} (key_file, aws_kms, or vault_transit)"
                        )));
                    }
                })
            }
        };
        let mut trusted_keys = HashMap::new();
        match section.get("trusted_keys") {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                for (id, v) in m {
                    let key = v
                        .as_str()
                        .and_then(|s| STANDARD.decode(s).ok())
                        .filter(|k| k.len() == 1952)
                        .ok_or_else(|| {
                            Error::config(format!(
                                "audit_checkpoints.trusted_keys.{id}: a base64 ML-DSA-65 public key"
                            ))
                        })?;
                    trusted_keys.insert(id.clone(), key);
                }
            }
            Some(_) => {
                return Err(Error::config(
                    "audit_checkpoints.trusted_keys must be an object",
                ));
            }
        }
        Ok((signer, trusted_keys))
    }

    /// Generates a checkpoint key file; see [`generate_checkpoint_key`].
    pub fn generate_key(&self) -> Result<Value> {
        generate_checkpoint_key(self.chain.clone())
    }

    /// The public keys the verifier accepts, by `signer_key_id`.
    pub fn trusted_keys(&self) -> &HashMap<String, Vec<u8>> {
        &self.trusted_keys
    }

    /// Connects the configured signer (reads the key file, or fetches the KMS or Transit public
    /// key and checks the key type).
    pub fn signer(&self) -> Result<Arc<dyn CheckpointSigner>> {
        let spec = self
            .signer
            .as_ref()
            .ok_or_else(|| Error::config("audit_checkpoints.signer is not configured"))?;
        let plain_http = |allowed: bool| {
            if allowed && !self.development {
                Err(Error::config(
                    "audit_checkpoints.signer: plain HTTP is refused in the production profile",
                ))
            } else {
                Ok(())
            }
        };
        Ok(match spec {
            SignerSpec::KeyFile(path) => {
                let text =
                    zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|_| {
                        Error::config(format!("audit_checkpoints.signer: cannot read {path}"))
                    })?);
                Arc::new(
                    KeyFileSigner::from_key_file(self.chain.clone(), &text).map_err(|e| {
                        Error::config(format!("audit_checkpoints.signer: {}", e.message()))
                    })?,
                )
            }
            SignerSpec::AwsKms { prefix, key } => {
                let err =
                    |e: String| Error::config(format!("audit_checkpoints.signer ({prefix}): {e}"));
                let mut c = pqc_agility_keywrap_awskms::AwsKmsConfig::from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                if !self.development && c.tls13_only.is_none() {
                    c.tls13_only = Some(true);
                }
                plain_http(c.allow_plain_http)?;
                Arc::new(
                    pqc_agility_keywrap_awskms::AwsKmsCheckpointSigner::new(
                        &c,
                        Arc::new(pqc_agility_keywrap_awskms::EnvCredentials),
                        key,
                    )
                    .map_err(|e| err(e.to_string()))?,
                )
            }
            SignerSpec::VaultTransit { prefix, key } => {
                let err =
                    |e: String| Error::config(format!("audit_checkpoints.signer ({prefix}): {e}"));
                let mut server = pqc_agility_secrets_vault::VaultConfig::from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                if !self.development && server.tls13_only.is_none() {
                    server.tls13_only = Some(true);
                }
                plain_http(server.allow_plain_http)?;
                let token = pqc_agility_secrets_vault::token_from_env(prefix)
                    .map_err(|e| err(e.to_string()))?;
                Arc::new(
                    pqc_agility_keywrap_transit::TransitCheckpointSigner::new(&server, token, key)
                        .map_err(|e| err(e.to_string()))?,
                )
            }
        })
    }
}

/// Generates an ML-DSA-65 checkpoint key file. Returns the key file (JSON with the private key:
/// keep it in a secrets store, readable only by the process that writes checkpoints), its
/// `signer_key_id`, and the base64 public key for `audit_checkpoints.trusted_keys`. Prefer a KMS
/// key (`aws_kms`, `vault_transit`) in production.
pub fn generate_checkpoint_key(chain: Arc<ProviderChain>) -> Result<Value> {
    let (signer, file) = KeyFileSigner::generate(chain)
        .map_err(|e| Error::new(e.kind().reason().as_str(), e.message()))?;
    let public_key = signer
        .public_key()
        .map_err(|e| Error::new(e.kind().reason().as_str(), e.message()))?;
    Ok(json!({
        "key_file": file.as_str(),
        "signer_key_id": signer.key_id(),
        "public_key_b64": STANDARD.encode(public_key),
    }))
}
