//! In-memory reference adapter for the engine's ports: key metadata, secrets store, and field
//! policies. For development and tests only—nothing is persisted, and secret material lives in
//! process memory (zeroized when removed or dropped).
//!
//! [`MemoryStore::provision`] generates a lock-step key version set (encryption, signature or MAC,
//! and optionally blind index) through the provider chain, as the provisioning service would.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::crypto_core::{Binding, CoreResult, CryptoError, KeyStatus, Reason};
use crate::engine::{
    BlindIndexKeyRecord, EncryptionKeyRecord, FieldPolicy, FieldPolicyRepository,
    KeyMetadataRepository, SecretKeyStore, SignatureKeyRecord, StoreError, StoreResult,
};
use crate::hybrid;
use crate::provider::{CryptoProvider, GeneratedKey};

#[derive(Default)]
struct Inner {
    encryption: HashMap<Binding, EncryptionKeyRecord>,
    signature: HashMap<Binding, SignatureKeyRecord>,
    blind_index: HashMap<Binding, BlindIndexKeyRecord>,
    secrets: HashMap<String, Zeroizing<Vec<u8>>>,
    policies: HashMap<(String, String, String), FieldPolicy>,
}

/// In-memory store implementing [`KeyMetadataRepository`], [`SecretKeyStore`], and [`FieldPolicyRepository`].
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

/// Algorithms of a key version set to provision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySetSpec {
    /// Cipher (`AES-256-CTR`).
    pub cipher: String,
    /// KEM algorithm for Mode B; `None` for Mode A.
    pub kem: Option<String>,
    /// Signature or MAC algorithm.
    pub ds_algorithm: String,
    /// Blind-index algorithm, for labels that protect searchable fields.
    pub blind_index: Option<String>,
}

impl MemoryStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds or replaces a field policy.
    pub fn put_policy(&self, service: &str, table: &str, column: &str, policy: FieldPolicy) {
        self.inner()
            .policies
            .insert((service.into(), table.into(), column.into()), policy);
    }

    /// Stores secret material under a reference.
    pub fn put_secret(&self, reference: &str, material: &[u8]) {
        self.inner()
            .secrets
            .insert(reference.into(), Zeroizing::new(material.to_vec()));
    }

    /// Removes secret material (for example, to model a write-only deployment).
    pub fn remove_secret(&self, reference: &str) {
        self.inner().secrets.remove(reference);
    }

    /// Sets the status of every key of a binding (rotation, revocation).
    pub fn set_status(&self, binding: &Binding, status: KeyStatus) {
        let mut i = self.inner();
        if let Some(r) = i.encryption.get_mut(binding) {
            r.status = status;
        }
        if let Some(r) = i.signature.get_mut(binding) {
            r.status = status;
        }
        if let Some(r) = i.blind_index.get_mut(binding) {
            r.status = status;
        }
    }

    /// Adds metadata records directly.
    pub fn put_records(
        &self,
        encryption: EncryptionKeyRecord,
        signature: SignatureKeyRecord,
        blind_index: Option<BlindIndexKeyRecord>,
    ) {
        let mut i = self.inner();
        i.encryption.insert(encryption.binding.clone(), encryption);
        i.signature.insert(signature.binding.clone(), signature);
        if let Some(b) = blind_index {
            i.blind_index.insert(b.binding.clone(), b);
        }
    }

    /// Generates and stores a lock-step key version set through the provider chain (development only).
    /// Secret references are `"{org}/{label}/v{version}/{purpose}"`.
    pub fn provision(
        &self,
        chain: &ProviderChain,
        binding: &Binding,
        spec: &KeySetSpec,
    ) -> CoreResult<()> {
        let base = format!(
            "{}/{}/v{}",
            binding.org_id.as_deref().unwrap_or("app"),
            binding.key_label,
            binding.key_version
        );
        let (enc_ref, ds_ref, bi_ref) = (
            format!("{base}/enc"),
            format!("{base}/ds"),
            format!("{base}/bi"),
        );

        let (enc_material, public_key) = match &spec.kem {
            None => (generate(chain, &spec.cipher)?.0, None),
            Some(kem) => {
                let (material, public) = generate(chain, kem)?;
                (material, Some(public))
            }
        };
        self.put_secret(&enc_ref, &enc_material);
        let (ds_material, ds_public) = generate(chain, &spec.ds_algorithm)?;
        self.put_secret(&ds_ref, &ds_material);
        let bi = match &spec.blind_index {
            Some(alg) => {
                self.put_secret(&bi_ref, &generate(chain, alg)?.0);
                Some(BlindIndexKeyRecord {
                    binding: binding.clone(),
                    status: KeyStatus::Active,
                    algorithm: alg.clone(),
                    key_ref: bi_ref,
                })
            }
            None => None,
        };
        self.put_records(
            EncryptionKeyRecord {
                binding: binding.clone(),
                status: KeyStatus::Active,
                cipher: spec.cipher.clone(),
                kem_algorithm: spec.kem.clone(),
                secret_key_ref: Some(enc_ref),
                public_key,
            },
            SignatureKeyRecord {
                binding: binding.clone(),
                status: KeyStatus::Active,
                algorithm: spec.ds_algorithm.clone(),
                signing_key_ref: Some(ds_ref),
                public_key: if ds_public.is_empty() {
                    None
                } else {
                    Some(ds_public)
                },
            },
            bi,
        );
        Ok(())
    }
}

/// Generates a key with the provider(s) the chain selects; returns (stored form, public key).
fn generate(chain: &ProviderChain, algorithm: &str) -> CoreResult<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let at = |i: usize| {
        chain
            .provider(i)
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    };
    match chain.resolve(algorithm)? {
        Resolution::Direct(i) => {
            let p: &dyn CryptoProvider = at(i)?;
            let g = p.generate_key(algorithm)?;
            Ok((p.export_key(&g.handle)?, g.public))
        }
        Resolution::Composed { pq, classical } => {
            let (pq, classical) = (at(pq)?, at(classical)?);
            let (g, stored): (GeneratedKey, _) = if algorithm == hybrid::X25519_MLKEM768 {
                let g = hybrid::generate(pq, classical)?;
                let s = hybrid::export(pq, classical, &g.handle)?;
                (g, s)
            } else {
                let g = composite::generate(algorithm, pq, classical)?;
                let s = composite::export(algorithm, pq, classical, &g.handle)?;
                (g, s)
            };
            Ok((stored, g.public))
        }
    }
}

impl KeyMetadataRepository for MemoryStore {
    fn current_version(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Option<u32>> {
        Ok(self
            .inner()
            .encryption
            .values()
            .filter(|r| {
                r.binding.org_id.as_deref() == org_id
                    && r.binding.key_label == key_label
                    && r.status == KeyStatus::Active
            })
            .map(|r| r.binding.key_version)
            .max())
    }

    fn usable_versions(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Vec<u32>> {
        let mut v: Vec<u32> = self
            .inner()
            .blind_index
            .values()
            .filter(|r| {
                r.binding.org_id.as_deref() == org_id
                    && r.binding.key_label == key_label
                    && matches!(r.status, KeyStatus::Active | KeyStatus::VerifyDecryptOnly)
            })
            .map(|r| r.binding.key_version)
            .collect();
        v.sort_unstable();
        Ok(v)
    }

    fn encryption_key(&self, binding: &Binding) -> StoreResult<Option<EncryptionKeyRecord>> {
        Ok(self.inner().encryption.get(binding).cloned())
    }

    fn signature_key(&self, binding: &Binding) -> StoreResult<Option<SignatureKeyRecord>> {
        Ok(self.inner().signature.get(binding).cloned())
    }

    fn blind_index_key(&self, binding: &Binding) -> StoreResult<Option<BlindIndexKeyRecord>> {
        Ok(self.inner().blind_index.get(binding).cloned())
    }
}

impl SecretKeyStore for MemoryStore {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        self.inner()
            .secrets
            .get(reference)
            .cloned()
            .ok_or_else(|| StoreError(format!("no secret at {reference}")))
    }
}

impl FieldPolicyRepository for MemoryStore {
    fn find(&self, service: &str, table: &str, column: &str) -> StoreResult<Option<FieldPolicy>> {
        Ok(self
            .inner()
            .policies
            .get(&(service.into(), table.into(), column.into()))
            .cloned())
    }
}
