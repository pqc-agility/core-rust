//! The runtime engine (`ICryptoAgilityEngine`) and key resolution (`IKeyResolver`) over the
//! sans-I/O core (interface contracts, Section 1 and Execution Model).
//!
//! The engine looks up the field policy, resolves the keys of the current version (to write) or of
//! the version a stored value names (to read), applies the field's normalization rule for blind
//! indexes, and calls [`CryptoCore`]. All I/O goes through the ports below; their adapters decide
//! where data lives (for example, [`crate::memory::MemoryStore`] or a database adapter).
//!
//! The ports are synchronous; asynchronous variants for Rust hosts follow the same contract.
//! Covered in this release: database fields (Modes A and B; `purpose` key scope), standalone blind
//! indexes, and log fields. Wire channel policies, data-subject keys (Mode C), and compound blind
//! indexes are added next.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CoreResult, CryptoCore, CryptoError, EncryptionKey,
    EncryptionMode, FieldContext, KeyStatus, LogContext, ProtectedValue, Reason, ResolvedFieldKeys,
    fail,
};
use crate::hybrid;
use crate::provider::KeyHandle;

// ----------------------------------------------------------------------------- ports

/// Failure of an adapter (database, secrets store). Mapped to the uniform error by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

/// Result type of the ports.
pub type StoreResult<T> = Result<T, StoreError>;

/// Encryption key metadata (`message_encryption_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionKeyRecord {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// `encryption_algorithm`.
    pub cipher: String,
    /// `kem_algorithm` (Mode B); `None` for Mode A.
    pub kem_algorithm: Option<String>,
    /// `secret_key_ref`: the symmetric key (Mode A) or the decapsulation key (Mode B). Absent
    /// where this deployment may only write (Mode B writers).
    pub secret_key_ref: Option<String>,
    /// Recipient public key (Mode B).
    pub public_key: Option<Vec<u8>>,
}

/// Signature or MAC key metadata (`message_digital_signature_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureKeyRecord {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// `ds_algorithm`.
    pub algorithm: String,
    /// `signing_key_ref`: the MAC key or the signing key; absent where this deployment only verifies.
    pub signing_key_ref: Option<String>,
    /// Verification public key (signatures).
    pub public_key: Option<Vec<u8>>,
}

/// Blind-index key metadata (`message_blind_index_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindIndexKeyRecord {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// `blind_index_algorithm`.
    pub algorithm: String,
    /// `bi_key_ref`.
    pub key_ref: String,
}

/// `IKeyMetadataRepository` (read side).
pub trait KeyMetadataRepository: Send + Sync {
    /// The `active` key version of a label, if any.
    fn current_version(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Option<u32>>;
    /// Versions in state `active` or `verify_decrypt_only` (for blind-index queries across rotation).
    fn usable_versions(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Vec<u32>>;
    /// Encryption key metadata.
    fn encryption_key(&self, binding: &Binding) -> StoreResult<Option<EncryptionKeyRecord>>;
    /// Signature or MAC key metadata.
    fn signature_key(&self, binding: &Binding) -> StoreResult<Option<SignatureKeyRecord>>;
    /// Blind-index key metadata (labels that protect searchable fields only).
    fn blind_index_key(&self, binding: &Binding) -> StoreResult<Option<BlindIndexKeyRecord>>;
}

/// `ISecretKeyStore`: returns key material by reference; the resolver imports it into a provider.
pub trait SecretKeyStore: Send + Sync {
    /// Loads the material behind a reference.
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>>;
}

/// `field_crypto_policies` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPolicy {
    /// `key_label`.
    pub key_label: String,
    /// `key_scope`: `purpose` (Modes A, B) or `data_subject` (Mode C).
    pub data_subject_scope: bool,
    /// `blind_index_mode`.
    pub blind_index: BlindIndexMode,
    /// `normalization_rule` (required for blind indexes).
    pub normalization_rule: Option<String>,
    /// `status = active`.
    pub active: bool,
}

/// `blind_index_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlindIndexMode {
    /// Not searchable.
    None,
    /// One blind index for the column.
    Standalone,
    /// One blind index over several columns.
    Compound,
}

/// `IFieldPolicyRepository`.
pub trait FieldPolicyRepository: Send + Sync {
    /// The policy of a field, if any.
    fn find(&self, service: &str, table: &str, column: &str) -> StoreResult<Option<FieldPolicy>>;
}

/// `IClock`.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_epoch_ms(&self) -> u64;
}

/// The system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_epoch_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

fn store(_: StoreError) -> CryptoError {
    CryptoError::new(Reason::StoreUnavailable)
}

// ----------------------------------------------------------------------------- normalization

/// Applies a blind-index normalization rule (Blueprint Section 8.4). Every implementation applies
/// these rules identically, so equal values produce equal blind indexes in every language:
/// * `exact`: no change;
/// * `nfc`: Unicode Normalization Form C;
/// * `nfc_trim`: NFC, then leading and trailing Unicode whitespace removed;
/// * `nfc_trim_lower`: NFC, trim, then Unicode default lowercase (full case mapping,
///   locale-independent).
pub fn normalize(rule: &str, value: &str) -> CoreResult<String> {
    let nfc = || value.nfc().collect::<String>();
    Ok(match rule {
        "exact" => value.to_owned(),
        "nfc" => nfc(),
        "nfc_trim" => nfc().trim().to_owned(),
        "nfc_trim_lower" => nfc().trim().to_lowercase(),
        _ => return fail(Reason::PolicyNotSupported),
    })
}

// ----------------------------------------------------------------------------- resolver

struct CacheEntry {
    expires_at_ms: u64,
    keys: Arc<ResolvedFieldKeys>,
}

/// `IKeyResolver`: loads metadata and key material, imports keys into the providers the chain
/// selects, checks each private key against its registered public key, and caches the result.
pub struct KeyResolver {
    chain: Arc<ProviderChain>,
    metadata: Arc<dyn KeyMetadataRepository>,
    secrets: Arc<dyn SecretKeyStore>,
    clock: Arc<dyn Clock>,
    ttl_ms: u64,
    cache: Mutex<HashMap<Binding, CacheEntry>>,
}

impl KeyResolver {
    /// Creates a resolver; `key_cache_ttl_seconds` bounds how long resolved keys stay in memory.
    pub fn new(
        chain: Arc<ProviderChain>,
        metadata: Arc<dyn KeyMetadataRepository>,
        secrets: Arc<dyn SecretKeyStore>,
        clock: Arc<dyn Clock>,
        key_cache_ttl_seconds: u64,
    ) -> Self {
        Self {
            chain,
            metadata,
            secrets,
            clock,
            ttl_ms: key_cache_ttl_seconds.saturating_mul(1000),
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<Binding, CacheEntry>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops one binding from the cache (on rotation, status change, or revocation).
    pub fn invalidate(&self, binding: &Binding) {
        self.cache().remove(binding);
    }

    /// Drops every cached key.
    pub fn clear(&self) {
        self.cache().clear();
    }

    /// Resolves the keys of one binding.
    pub fn resolve(&self, binding: &Binding) -> CoreResult<Arc<ResolvedFieldKeys>> {
        let now = self.clock.now_epoch_ms();
        if let Some(e) = self.cache().get(binding)
            && now < e.expires_at_ms
        {
            return Ok(e.keys.clone());
        }
        let keys = Arc::new(self.load(binding)?);
        self.cache().insert(
            binding.clone(),
            CacheEntry {
                expires_at_ms: now.saturating_add(self.ttl_ms),
                keys: keys.clone(),
            },
        );
        Ok(keys)
    }

    fn load(&self, binding: &Binding) -> CoreResult<ResolvedFieldKeys> {
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let enc = self
            .metadata
            .encryption_key(binding)
            .map_err(store)?
            .ok_or_else(not_found)?;
        let sig = self
            .metadata
            .signature_key(binding)
            .map_err(store)?
            .ok_or_else(not_found)?;
        let bi = self.metadata.blind_index_key(binding).map_err(store)?;

        let mode = match &enc.kem_algorithm {
            None => {
                let r = enc.secret_key_ref.as_deref().ok_or_else(not_found)?;
                EncryptionMode::Symmetric(self.import(&enc.cipher, r, None)?)
            }
            Some(kem) => {
                let public_key = enc.public_key.clone().ok_or_else(not_found)?;
                let private_key = match enc.secret_key_ref.as_deref() {
                    Some(r) => Some(self.import(kem, r, Some(&public_key))?),
                    None => None,
                };
                EncryptionMode::Kem {
                    algorithm: kem.clone(),
                    public_key,
                    private_key,
                }
            }
        };
        let secret = match sig.signing_key_ref.as_deref() {
            Some(r) => Some(self.import(&sig.algorithm, r, sig.public_key.as_deref())?),
            None => None,
        };
        let blind_index = match bi {
            Some(b) => vec![BlindIndexKey {
                key: self.import(&b.algorithm, &b.key_ref, None)?,
                binding: b.binding,
                status: b.status,
                algorithm: b.algorithm,
            }],
            None => Vec::new(),
        };
        Ok(ResolvedFieldKeys {
            encryption: EncryptionKey {
                binding: enc.binding,
                status: enc.status,
                cipher: enc.cipher,
                mode,
            },
            authentication: AuthenticationKey {
                binding: sig.binding,
                status: sig.status,
                algorithm: sig.algorithm,
                secret,
                public_key: sig.public_key,
            },
            blind_index,
        })
    }

    /// Imports key material into the provider the chain selects for `algorithm`; for a private
    /// key with a registered public key, checks that they belong together.
    fn import(
        &self,
        algorithm: &str,
        reference: &str,
        public_key: Option<&[u8]>,
    ) -> CoreResult<KeyHandle> {
        let material = self.secrets.load(reference).map_err(store)?;
        let provider_at = |i: usize| {
            self.chain
                .provider(i)
                .ok_or(CryptoError::new(Reason::ProviderUnavailable))
        };
        let handle = match self.chain.resolve(algorithm)? {
            Resolution::Direct(i) => provider_at(i)?.import_key(algorithm, &material)?,
            Resolution::Composed { pq, classical } => {
                let (pq, classical) = (provider_at(pq)?, provider_at(classical)?);
                if algorithm == hybrid::X25519_MLKEM768 {
                    hybrid::import(pq, classical, &material)?
                } else {
                    composite::import(algorithm, pq, classical, &material)?
                }
            }
        };
        // Fingerprint check for single-algorithm private keys (hybrid and composite handles hold
        // their components' fingerprints internally).
        if let (Some(pk), Some(fp)) = (public_key, handle.fingerprint()) {
            let p = self
                .chain
                .by_name(handle.provider())
                .ok_or(CryptoError::new(Reason::ProviderUnavailable))?;
            let expected: String = p
                .digest("SHA-256", pk)?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if expected != fp {
                return fail(Reason::FingerprintMismatch);
            }
        }
        Ok(handle)
    }
}

// ----------------------------------------------------------------------------- engine

/// `ICryptoAgilityEngine` for one service.
pub struct Engine {
    service_name: String,
    core: CryptoCore,
    resolver: KeyResolver,
    metadata: Arc<dyn KeyMetadataRepository>,
    policies: Arc<dyn FieldPolicyRepository>,
}

impl Engine {
    /// Creates the engine. `chain` must have passed the startup capability check.
    pub fn new(
        service_name: &str,
        chain: Arc<ProviderChain>,
        metadata: Arc<dyn KeyMetadataRepository>,
        secrets: Arc<dyn SecretKeyStore>,
        policies: Arc<dyn FieldPolicyRepository>,
        clock: Arc<dyn Clock>,
        key_cache_ttl_seconds: u64,
    ) -> Self {
        Self {
            service_name: service_name.to_owned(),
            core: CryptoCore::new(chain.clone()),
            resolver: KeyResolver::new(
                chain,
                metadata.clone(),
                secrets,
                clock,
                key_cache_ttl_seconds,
            ),
            metadata,
            policies,
        }
    }

    /// The key resolver (for cache invalidation after rotation or status changes).
    pub fn resolver(&self) -> &KeyResolver {
        &self.resolver
    }

    fn policy(&self, table: &str, column: &str) -> CoreResult<FieldPolicy> {
        let p = self
            .policies
            .find(&self.service_name, table, column)
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::PolicyNotFound))?;
        if !p.active {
            return fail(Reason::PolicyNotFound);
        }
        if p.data_subject_scope || p.blind_index == BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        Ok(p)
    }

    fn current(&self, org_id: Option<&str>, key_label: &str) -> CoreResult<Binding> {
        let version = self
            .metadata
            .current_version(org_id, key_label)
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        Ok(Binding {
            org_id: org_id.map(str::to_owned),
            key_label: key_label.to_owned(),
            key_version: version,
        })
    }

    fn normalized(policy: &FieldPolicy, plaintext: &[u8]) -> CoreResult<Option<String>> {
        if policy.blind_index == BlindIndexMode::None {
            return Ok(None);
        }
        let rule = policy
            .normalization_rule
            .as_deref()
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))?;
        let text =
            std::str::from_utf8(plaintext).map_err(|_| CryptoError::new(Reason::InvalidInput))?;
        normalize(rule, text).map(Some)
    }

    /// Protects a field with the current key version of its policy's label.
    pub fn protect_field(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let policy = self.policy(&ctx.table, &ctx.column)?;
        let keys = self
            .resolver
            .resolve(&self.current(org_id, &policy.key_label)?)?;
        let normalized = Self::normalized(&policy, plaintext)?;
        self.core
            .protect_field(&keys, ctx, plaintext, normalized.as_deref())
    }

    /// Opens a field with the key version its stored value names; the value must belong to the
    /// field's key label.
    pub fn open_field(
        &self,
        ctx: &FieldContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let policy = self.policy(&ctx.table, &ctx.column)?;
        if value.binding.key_label != policy.key_label {
            return fail(Reason::BindingMismatch);
        }
        let keys = self.resolver.resolve(&value.binding)?;
        self.core.open_field(&keys, ctx, value)
    }

    /// Blind indexes of a query value for every usable key version, for `_bi IN (...)`.
    pub fn blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        let policy = self.policy(table, column)?;
        let normalized = Self::normalized(&policy, value.as_bytes())?
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))?;
        let versions = self
            .metadata
            .usable_versions(org_id, &policy.key_label)
            .map_err(store)?;
        let mut out = Vec::new();
        for version in versions {
            let binding = Binding {
                org_id: org_id.map(str::to_owned),
                key_label: policy.key_label.clone(),
                key_version: version,
            };
            let keys = self.resolver.resolve(&binding)?;
            out.extend(
                self.core
                    .blind_indexes(&keys.blind_index, table, column, &normalized)?,
            );
        }
        Ok(out)
    }

    /// Protects a log field with the current version of a logging-purpose key label.
    pub fn protect_log_field(
        &self,
        ctx: &LogContext,
        plaintext: &[u8],
        key_label: &str,
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let keys = self.resolver.resolve(&self.current(org_id, key_label)?)?;
        self.core.protect_log_field(&keys, ctx, plaintext)
    }

    /// Opens a log field with the key version its stored value names.
    pub fn open_log_field(
        &self,
        ctx: &LogContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let keys = self.resolver.resolve(&value.binding)?;
        self.core.open_log_field(&keys, ctx, value)
    }
}
