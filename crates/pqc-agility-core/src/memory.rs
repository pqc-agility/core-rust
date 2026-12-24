//! In-memory reference adapter for the engine's ports: key metadata, secrets store, and field
//! policies. For development and tests only—nothing is persisted, and secret material lives in
//! process memory (zeroized when removed or dropped).
//!
//! [`MemoryStore::provision`] generates a lock-step key version set (encryption, signature or MAC,
//! and optionally blind index) through the provider chain, as the provisioning service would.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::storage::TextEncoding;

use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::crypto_core::{Binding, CoreResult, CryptoError, KeyStatus, Reason};
use crate::engine::{
    BlindIndexKeyRecord, Counterparty, CounterpartyRepository, EncryptionKeyRecord, FieldPolicy,
    FieldPolicyRepository, KeyMetadataRepository, ReplayGuardStore, SecretKeyStore,
    SignatureKeyRecord, StoreError, StoreResult, WireChannelPolicy, WireChannelPolicyRepository,
};
use crate::hybrid;
use crate::provider::{CryptoProvider, GeneratedKey};
use crate::subject::{DataSubjectKeyRepository, WrappedSubjectKey};
use crate::wire::Channel;

#[derive(Default)]
struct Inner {
    encryption: HashMap<Binding, EncryptionKeyRecord>,
    signature: HashMap<Binding, SignatureKeyRecord>,
    blind_index: HashMap<Binding, BlindIndexKeyRecord>,
    secrets: HashMap<String, Zeroizing<Vec<u8>>>,
    policies: HashMap<(String, String, String), FieldPolicy>,
    counterparties: HashMap<String, Counterparty>,
    cp_encryption: HashMap<(String, String, u32), EncryptionKeyRecord>,
    cp_signature: HashMap<(String, String, u32), SignatureKeyRecord>,
    wire_policies: HashMap<(Option<String>, Option<String>, &'static str), WireChannelPolicy>,
    replay_ids: HashMap<(String, &'static str, String), u64>,
    sequences: HashMap<(String, &'static str, String, u64), u64>,
    subject_keys: HashMap<(Option<String>, String, String), WrappedSubjectKey>,
    tombstones: std::collections::HashSet<(Option<String>, String, String)>,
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
    /// Also generate a Mode C key-encryption key (`AES-256-KW`; Mode A labels only).
    pub subject_kek: bool,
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

    /// Registers a counterparty.
    pub fn put_counterparty(&self, counterparty: Counterparty) {
        self.inner()
            .counterparties
            .insert(counterparty.counterparty_id.clone(), counterparty);
    }

    /// Registers a partner's encryption key (KEM public key, or a shared symmetric key reference).
    pub fn put_counterparty_encryption_key(
        &self,
        counterparty_id: &str,
        record: EncryptionKeyRecord,
    ) {
        let k = (
            counterparty_id.to_owned(),
            record.binding.key_label.clone(),
            record.binding.key_version,
        );
        self.inner().cp_encryption.insert(k, record);
    }

    /// Registers a partner's signature public key (or a shared MAC key reference).
    pub fn put_counterparty_signature_key(
        &self,
        counterparty_id: &str,
        record: SignatureKeyRecord,
    ) {
        let k = (
            counterparty_id.to_owned(),
            record.binding.key_label.clone(),
            record.binding.key_version,
        );
        self.inner().cp_signature.insert(k, record);
    }

    /// Adds or replaces a wire channel policy.
    pub fn put_wire_policy(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: Channel,
        policy: WireChannelPolicy,
    ) {
        self.inner().wire_policies.insert(
            (
                org_id.map(Into::into),
                counterparty_id.map(Into::into),
                channel.as_str(),
            ),
            policy,
        );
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
            None => (generate_key_material(chain, &spec.cipher)?.0, None),
            Some(kem) => {
                let (material, public) = generate_key_material(chain, kem)?;
                (material, Some(public))
            }
        };
        self.put_secret(&enc_ref, &enc_material);
        let subject_kek_ref = if spec.subject_kek {
            if spec.kem.is_some() {
                return Err(CryptoError::new(Reason::PolicyNotSupported));
            }
            let kek_ref = format!("{base}/kek");
            self.put_secret(
                &kek_ref,
                &generate_key_material(chain, crate::subject::AES_256_KW)?.0,
            );
            Some(kek_ref)
        } else {
            None
        };
        let (ds_material, ds_public) = generate_key_material(chain, &spec.ds_algorithm)?;
        self.put_secret(&ds_ref, &ds_material);
        let bi = match &spec.blind_index {
            Some(alg) => {
                self.put_secret(&bi_ref, &generate_key_material(chain, alg)?.0);
                Some(BlindIndexKeyRecord {
                    binding: binding.clone(),
                    status: KeyStatus::Active,
                    algorithm: alg.clone(),
                    key_ref: bi_ref,
                    output_encoding: TextEncoding::default(),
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
                subject_kek_ref,
                output_encoding: TextEncoding::default(),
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
                output_encoding: TextEncoding::default(),
            },
            bi,
        );
        Ok(())
    }
}

/// Generates a key with the provider(s) the chain selects; returns (stored form, public key).
/// Generates key material in the stored format of Section 9.2 and the public key (empty for
/// symmetric keys) through the provider chain. Development and test provisioning only.
pub fn generate_key_material(
    chain: &ProviderChain,
    algorithm: &str,
) -> CoreResult<(Zeroizing<Vec<u8>>, Vec<u8>)> {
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
            .ok_or_else(|| StoreError::data(format!("no secret at {reference}")))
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

impl CounterpartyRepository for MemoryStore {
    fn find_by_partner_org(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
    ) -> StoreResult<Option<Counterparty>> {
        Ok(self
            .inner()
            .counterparties
            .values()
            .find(|c| c.org_id.as_deref() == org_id && c.partner_org_id == partner_org_id)
            .cloned())
    }

    fn find(&self, counterparty_id: &str) -> StoreResult<Option<Counterparty>> {
        Ok(self.inner().counterparties.get(counterparty_id).cloned())
    }

    fn current_encryption_version(
        &self,
        counterparty_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<u32>> {
        Ok(self
            .inner()
            .cp_encryption
            .iter()
            .filter(|((cp, label, _), r)| {
                cp == counterparty_id && label == key_label && r.status == KeyStatus::Active
            })
            .map(|((_, _, v), _)| *v)
            .max())
    }

    fn encryption_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<EncryptionKeyRecord>> {
        Ok(self
            .inner()
            .cp_encryption
            .get(&(
                counterparty_id.to_owned(),
                key_label.to_owned(),
                key_version,
            ))
            .cloned())
    }

    fn signature_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<SignatureKeyRecord>> {
        Ok(self
            .inner()
            .cp_signature
            .get(&(
                counterparty_id.to_owned(),
                key_label.to_owned(),
                key_version,
            ))
            .cloned())
    }
}

impl WireChannelPolicyRepository for MemoryStore {
    fn find(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: Channel,
    ) -> StoreResult<Option<WireChannelPolicy>> {
        Ok(self
            .inner()
            .wire_policies
            .get(&(
                org_id.map(Into::into),
                counterparty_id.map(Into::into),
                channel.as_str(),
            ))
            .cloned())
    }
}

impl ReplayGuardStore for MemoryStore {
    fn seen(&self, sender_org_id: &str, channel: Channel, message_id: &str) -> StoreResult<bool> {
        Ok(self.inner().replay_ids.contains_key(&(
            sender_org_id.to_owned(),
            channel.as_str(),
            message_id.to_owned(),
        )))
    }

    fn record(
        &self,
        sender_org_id: &str,
        channel: Channel,
        message_id: &str,
        expires_at_ms: u64,
    ) -> StoreResult<bool> {
        let previous = self.inner().replay_ids.insert(
            (
                sender_org_id.to_owned(),
                channel.as_str(),
                message_id.to_owned(),
            ),
            expires_at_ms,
        );
        Ok(previous.is_none())
    }

    fn last_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
    ) -> StoreResult<Option<u64>> {
        Ok(self
            .inner()
            .sequences
            .get(&(
                sender_org_id.to_owned(),
                channel.as_str(),
                session_id.to_owned(),
                stream_id,
            ))
            .copied())
    }

    fn advance_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
        sequence: u64,
    ) -> StoreResult<bool> {
        let key = (
            sender_org_id.to_owned(),
            channel.as_str(),
            session_id.to_owned(),
            stream_id,
        );
        let mut i = self.inner();
        // Compare-and-set under the lock: only a strictly greater sequence advances.
        if i.sequences.get(&key).is_some_and(|last| sequence <= *last) {
            return Ok(false);
        }
        i.sequences.insert(key, sequence);
        Ok(true)
    }
}

fn subject_matches(k: &WrappedSubjectKey, org_id: Option<&str>, data_subject_id: &str) -> bool {
    k.org_id.as_deref() == org_id && k.data_subject_id == data_subject_id
}

impl DataSubjectKeyRepository for MemoryStore {
    fn find(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<WrappedSubjectKey>> {
        Ok(self
            .inner()
            .subject_keys
            .get(&(
                org_id.map(Into::into),
                data_subject_id.to_owned(),
                key_label.to_owned(),
            ))
            .cloned())
    }

    fn find_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        Ok(self
            .inner()
            .subject_keys
            .values()
            .filter(|k| subject_matches(k, org_id, data_subject_id))
            .cloned()
            .collect())
    }

    fn insert(&self, key: &WrappedSubjectKey) -> StoreResult<bool> {
        // The same limit as the `key_label` column of the schema.
        if key.key_label.len() > crate::limits::MAX_KEY_LABEL {
            return Err(StoreError::invalid_input("key_label too long"));
        }
        let k = (
            key.org_id.clone(),
            key.data_subject_id.clone(),
            key.key_label.clone(),
        );
        let mut i = self.inner();
        if i.subject_keys.contains_key(&k) {
            return Ok(false);
        }
        i.subject_keys.insert(k, key.clone());
        Ok(true)
    }

    fn rewrap(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &[u8],
    ) -> StoreResult<bool> {
        let mut i = self.inner();
        match i.subject_keys.get_mut(&(
            org_id.map(Into::into),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        )) {
            Some(k) if k.wrapping_key_version == expected_version => {
                k.wrapping_key_version = new_version;
                k.wrapped_key = wrapped_key.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn find_stale(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        current_version: u32,
        limit: u32,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        Ok(self
            .inner()
            .subject_keys
            .values()
            .filter(|k| {
                k.org_id.as_deref() == org_id
                    && k.key_label == key_label
                    && k.wrapping_key_version != current_version
            })
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .cloned()
            .collect())
    }

    fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<u64> {
        let mut n: u64 = 0;
        for k in self
            .inner()
            .subject_keys
            .values_mut()
            .filter(|k| subject_matches(k, org_id, data_subject_id))
        {
            k.legal_hold = reason.is_some();
            k.legal_hold_reason = reason.map(Into::into);
            n = n.saturating_add(1);
        }
        Ok(n)
    }

    fn mark_erasure_deferred(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<u64> {
        let mut n: u64 = 0;
        for k in self
            .inner()
            .subject_keys
            .values_mut()
            .filter(|k| subject_matches(k, org_id, data_subject_id))
        {
            k.erasure_deferred = true;
            n = n.saturating_add(1);
        }
        Ok(n)
    }

    fn delete(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
    ) -> StoreResult<u64> {
        let mut i = self.inner();
        let before = i.subject_keys.len();
        i.subject_keys.retain(|_, k| {
            !(subject_matches(k, org_id, data_subject_id)
                && key_label.is_none_or(|l| k.key_label == l))
        });
        Ok(u64::try_from(before.saturating_sub(i.subject_keys.len())).unwrap_or(u64::MAX))
    }
    fn is_tombstoned(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<bool> {
        Ok(self.inner().tombstones.contains(&(
            org_id.map(Into::into),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        )))
    }

    fn tombstone(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        _tombstone_id: &str,
    ) -> StoreResult<()> {
        self.inner().tombstones.insert((
            org_id.map(Into::into),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        ));
        Ok(())
    }

    fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<u64> {
        let removed = self.inner().tombstones.remove(&(
            org_id.map(Into::into),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        ));
        Ok(u64::from(removed))
    }
}
