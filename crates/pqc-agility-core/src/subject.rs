//! Mode C ports (Section 9.2): per-data-subject keys, wrapped under the key-encryption key (KEK)
//! of a purpose key version, and the key wrapper that applies the KEK.
//!
//! The KEK is a separate random key per purpose key version (`subject_kek_ref`), never the data
//! key. [`LocalKeyWrapper`] loads it through the [`SecretKeyStore`] port and wraps with
//! `AES-256-KW` in the provider chain; adapters for a KMS-held KEK (HashiCorp Vault or OpenBao
//! Transit, AWS KMS, and others) implement [`KeyWrapper`] so the KEK never leaves the KMS.

use std::sync::Arc;

use crate::chain::{ProviderChain, Resolution};
use crate::crypto_core::{Binding, CoreResult, CryptoError, Reason};
use crate::engine::{SecretKeyStore, StoreError, StoreResult};
use crate::provider::KeyHandle;

/// `data_subject_keys` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedSubjectKey {
    /// `subject_key_id` (UUIDv7), bound into every value the key encrypts.
    pub subject_key_id: String,
    /// Tenant; `None` for application scope.
    pub org_id: Option<String>,
    /// Surrogate identifier (UUID), never a natural identifier.
    pub data_subject_id: String,
    /// Purpose key label.
    pub key_label: String,
    /// The purpose key version whose KEK wraps this key.
    pub wrapping_key_version: u32,
    /// `wrap_algorithm_name`: `AES-256-KW` for the local wrapper, or the KMS adapter's method.
    pub wrap_algorithm: String,
    /// The wrapped key.
    pub wrapped_key: Vec<u8>,
    /// `legal_hold`.
    pub legal_hold: bool,
    /// `legal_hold_reason` (never personal data).
    pub legal_hold_reason: Option<String>,
    /// `status = erasure_deferred`.
    pub erasure_deferred: bool,
}

/// `IDataSubjectKeyRepository`.
pub trait DataSubjectKeyRepository: Send + Sync {
    /// The subject's key for a purpose label.
    fn find(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<WrappedSubjectKey>>;
    /// All of a subject's keys.
    fn find_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<Vec<WrappedSubjectKey>>;
    /// Inserts a key; `false` if one already exists (a concurrent first write).
    fn insert(&self, key: &WrappedSubjectKey) -> StoreResult<bool>;
    /// Replaces the wrapped key if `wrapping_key_version` still equals `expected_version`.
    fn rewrap(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &[u8],
    ) -> StoreResult<bool>;
    /// Keys of a label wrapped under a version other than `current_version`.
    fn find_stale(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        current_version: u32,
        limit: u32,
    ) -> StoreResult<Vec<WrappedSubjectKey>>;
    /// Sets (`Some(reason)`) or releases (`None`) a legal hold on all of a subject's keys.
    fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<u64>;
    /// Marks a subject's keys `erasure_deferred`.
    fn mark_erasure_deferred(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<u64>;
    /// Deletes a subject's keys (one label, or all).
    fn delete(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
    ) -> StoreResult<u64>;
    /// Whether the identifier was erased for a label and not reinstated.
    fn is_tombstoned(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<bool>;
    /// Records an erasure tombstone (keeps the surrogate identifier, refuses new subject keys).
    fn tombstone(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        tombstone_id: &str,
    ) -> StoreResult<()>;
    /// Lifts the tombstone of a label (the application explicitly reinstates the identifier).
    fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<u64>;
}

/// The KEK of a purpose key version.
#[derive(Debug, Clone, Copy)]
pub struct KekBinding<'a> {
    /// Purpose key version.
    pub binding: &'a Binding,
    /// `subject_kek_ref`.
    pub kek_ref: &'a str,
}

/// `IKeyWrapper`.
pub trait KeyWrapper: Send + Sync {
    /// The method recorded in `wrap_algorithm_name`.
    fn algorithm(&self) -> &str;
    /// Wraps a subject key.
    fn wrap(&self, kek: &KekBinding<'_>, subject_key: &KeyHandle) -> CoreResult<Vec<u8>>;
    /// Unwraps a subject key and binds it to `key_algorithm`.
    fn unwrap(
        &self,
        kek: &KekBinding<'_>,
        wrapped_key: &[u8],
        key_algorithm: &str,
    ) -> CoreResult<KeyHandle>;
}

/// Wrapping algorithm of [`LocalKeyWrapper`].
pub const AES_256_KW: &str = "AES-256-KW";

/// Default wrapper: the KEK comes from the secret store (any adapter: AWS Secrets Manager,
/// HashiCorp Vault or OpenBao KV, ...) and `AES-256-KW` runs in the provider chain.
pub struct LocalKeyWrapper {
    chain: Arc<ProviderChain>,
    secrets: Arc<dyn SecretKeyStore>,
}

impl std::fmt::Debug for LocalKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalKeyWrapper")
    }
}

impl LocalKeyWrapper {
    /// Creates the wrapper.
    pub fn new(chain: Arc<ProviderChain>, secrets: Arc<dyn SecretKeyStore>) -> Self {
        Self { chain, secrets }
    }

    fn kek_provider(&self) -> CoreResult<&dyn crate::provider::CryptoProvider> {
        match self.chain.resolve(AES_256_KW)? {
            Resolution::Direct(i) => self
                .chain
                .provider(i)
                .ok_or(CryptoError::new(Reason::ProviderUnavailable)),
            Resolution::Composed { .. } => Err(CryptoError::new(Reason::AlgorithmMismatch)),
        }
    }

    fn kek(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        kek: &KekBinding<'_>,
    ) -> CoreResult<KeyHandle> {
        let material = self.secrets.load(kek.kek_ref).map_err(store)?;
        Ok(provider.import_key(AES_256_KW, &material)?)
    }
}

impl KeyWrapper for LocalKeyWrapper {
    fn algorithm(&self) -> &str {
        AES_256_KW
    }

    fn wrap(&self, kek: &KekBinding<'_>, subject_key: &KeyHandle) -> CoreResult<Vec<u8>> {
        // Wrapping runs in the provider that holds the subject key.
        let provider = self
            .chain
            .by_name(subject_key.provider())
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))?;
        if !provider.supports(AES_256_KW) {
            return Err(CryptoError::new(Reason::ProviderUnavailable));
        }
        let kek = self.kek(provider, kek)?;
        Ok(provider.wrap_key(AES_256_KW, &kek, subject_key)?)
    }

    fn unwrap(
        &self,
        kek: &KekBinding<'_>,
        wrapped_key: &[u8],
        key_algorithm: &str,
    ) -> CoreResult<KeyHandle> {
        let provider = self.kek_provider()?;
        let kek = self.kek(provider, kek)?;
        provider
            .unwrap_key(AES_256_KW, &kek, wrapped_key, key_algorithm)
            .map_err(|_| CryptoError::new(Reason::DecryptionFailed))
    }
}

fn store(_: StoreError) -> CryptoError {
    CryptoError::new(Reason::StoreUnavailable)
}

/// Result of an erasure request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasureOutcome {
    /// The subject's keys were deleted; the caller clears the subject's blind indexes in its
    /// stores and appends the erasure event to the audit log.
    Executed {
        /// Number of deleted subject keys.
        deleted: u64,
    },
    /// A legal hold applies: the request is recorded (`erasure_deferred`) and runs once released.
    DeferredLegalHold,
}
