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
//! indexes, log fields, and wire envelopes with channel policies, counterparty keys, and a replay
//! store. Data-subject keys (Mode C), compound blind indexes, and engine-level files are added next.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CoreResult, CryptoCore, CryptoError, EncryptionKey,
    EncryptionMode, FieldContext, KeyStatus, LogContext, ProtectedValue, Reason, ResolvedFieldKeys,
    ResolvedWireKeys, WireOpenContext, WireOpened, fail,
};
use crate::hybrid;
use crate::provider::KeyHandle;
use crate::wire::{Channel, WireEnvelope, WireHeader};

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
    /// `compound_bi_columns_json`: ordered columns of a compound blind index (including this
    /// column); empty otherwise.
    pub compound_columns: Vec<String>,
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

/// A registered partner (`counterparties`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterparty {
    /// `counterparty_id`.
    pub counterparty_id: String,
    /// Holding tenant (`org_id`); `None` for application scope.
    pub org_id: Option<String>,
    /// The organization identifier the partner uses in `WIRE:v1` envelopes.
    pub partner_org_id: String,
    /// `status = active`.
    pub active: bool,
}

/// Counterparty lookup and the partner's registered keys. Key records carry the binding
/// (`partner_org_id`, `key_label`, `key_version`) that appears in envelopes.
pub trait CounterpartyRepository: Send + Sync {
    /// The counterparty a holding tenant registered for a partner organization identifier.
    fn find_by_partner_org(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
    ) -> StoreResult<Option<Counterparty>>;
    /// A counterparty by identifier.
    fn find(&self, counterparty_id: &str) -> StoreResult<Option<Counterparty>>;
    /// The partner's `active` encryption key version for a label (outbound payload protection).
    fn current_encryption_version(
        &self,
        counterparty_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<u32>>;
    /// The partner's encryption key (KEM public key, or a shared symmetric key reference).
    fn encryption_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<EncryptionKeyRecord>>;
    /// The partner's signature public key (or a shared MAC key reference).
    fn signature_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<SignatureKeyRecord>>;
}

/// `direction` of a wire channel policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    /// Receiving only.
    Inbound,
    /// Sending only.
    Outbound,
    /// Both.
    Both,
}

/// `wire_channel_policies` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireChannelPolicy {
    /// Direction.
    pub direction: WireDirection,
    /// Outbound: the own signing (or shared MAC) key label.
    pub signer_key_label: String,
    /// Outbound: the key protecting the payload (partner KEM key or shared key). Inbound: the own
    /// key the envelope must name.
    pub recipient_key_label: String,
    /// Replay window.
    pub replay_window_seconds: u32,
    /// `enabled`.
    pub enabled: bool,
}

/// `IWireChannelPolicyRepository`.
pub trait WireChannelPolicyRepository: Send + Sync {
    /// The policy for a tenant, counterparty (`None` = internal traffic), and channel.
    fn find(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: Channel,
    ) -> StoreResult<Option<WireChannelPolicy>>;
}

/// `IReplayGuardStore`.
pub trait ReplayGuardStore: Send + Sync {
    /// Whether a `message_id` from a sender on a channel was already accepted.
    fn seen(&self, sender_org_id: &str, channel: Channel, message_id: &str) -> StoreResult<bool>;
    /// Records an accepted `message_id` until it leaves the replay window.
    fn record(
        &self,
        sender_org_id: &str,
        channel: Channel,
        message_id: &str,
        expires_at_ms: u64,
    ) -> StoreResult<()>;
    /// The last accepted sequence of a session and stream (stream 0 on WebSockets).
    fn last_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
    ) -> StoreResult<Option<u64>>;
    /// Atomically advances the sequence; returns `false` if `sequence` is not greater than the
    /// stored value (a concurrent receiver accepted it or a later one first).
    fn advance_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
        sequence: u64,
    ) -> StoreResult<bool>;
}

/// An outbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSendRequest {
    /// Channel.
    pub channel: Channel,
    /// The sending organization (this tenant).
    pub org_id: String,
    /// The partner; `None` for internal server-to-server traffic.
    pub counterparty_id: Option<String>,
    /// Internal traffic only: the receiving organization (defaults to `org_id`).
    pub internal_receiver_org_id: Option<String>,
    /// Idempotency key or webhook identifier (`b2b`, `webhook`).
    pub message_id: Option<String>,
    /// `METHOD /path?query` (`b2b`, `webhook`).
    pub endpoint: Option<String>,
    /// Session (`ws`, `wt`).
    pub session_id: Option<String>,
    /// Stream (`wt`).
    pub stream_id: Option<u64>,
    /// Sequence (`ws`, `wt`).
    pub sequence: Option<u64>,
}

/// How an inbound message arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireReceiveContext {
    /// The channel it arrived on.
    pub channel: Channel,
    /// The receiving organization (this tenant).
    pub org_id: String,
    /// The endpoint it arrived on (`b2b`, `webhook`), as `METHOD /path?query`.
    pub endpoint: Option<String>,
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
        let bi = self.metadata.blind_index_key(binding).map_err(store)?;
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
            encryption: self.own_encryption(binding)?,
            authentication: self.own_authentication(binding)?,
            blind_index,
        })
    }

    /// This deployment's encryption key for a binding (uncached).
    pub fn own_encryption(&self, binding: &Binding) -> CoreResult<EncryptionKey> {
        let rec = self
            .metadata
            .encryption_key(binding)
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        self.encryption_from(rec)
    }

    /// This deployment's signature or MAC key for a binding (uncached).
    pub fn own_authentication(&self, binding: &Binding) -> CoreResult<AuthenticationKey> {
        let rec = self
            .metadata
            .signature_key(binding)
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        self.authentication_from(rec)
    }

    /// Builds an encryption key from its metadata record (own or counterparty).
    pub fn encryption_from(&self, rec: EncryptionKeyRecord) -> CoreResult<EncryptionKey> {
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let mode = match &rec.kem_algorithm {
            None => {
                let r = rec.secret_key_ref.as_deref().ok_or_else(not_found)?;
                EncryptionMode::Symmetric(self.import(&rec.cipher, r, None)?)
            }
            Some(kem) => {
                let public_key = rec.public_key.clone().ok_or_else(not_found)?;
                let private_key = match rec.secret_key_ref.as_deref() {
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
        Ok(EncryptionKey {
            binding: rec.binding,
            status: rec.status,
            cipher: rec.cipher,
            mode,
        })
    }

    /// Builds a signature or MAC key from its metadata record (own or counterparty).
    pub fn authentication_from(&self, rec: SignatureKeyRecord) -> CoreResult<AuthenticationKey> {
        let secret = match rec.signing_key_ref.as_deref() {
            Some(r) => Some(self.import(&rec.algorithm, r, rec.public_key.as_deref())?),
            None => None,
        };
        Ok(AuthenticationKey {
            binding: rec.binding,
            status: rec.status,
            algorithm: rec.algorithm,
            secret,
            public_key: rec.public_key,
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
    clock: Arc<dyn Clock>,
    wire: Option<WirePorts>,
}

/// Ports needed for wire envelopes.
#[derive(Clone)]
pub struct WirePorts {
    /// Counterparties and their keys.
    pub counterparties: Arc<dyn CounterpartyRepository>,
    /// Wire channel policies.
    pub policies: Arc<dyn WireChannelPolicyRepository>,
    /// Replay store.
    pub replay: Arc<dyn ReplayGuardStore>,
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
                clock.clone(),
                key_cache_ttl_seconds,
            ),
            metadata,
            policies,
            clock,
            wire: None,
        }
    }

    /// Enables wire envelopes.
    pub fn with_wire(mut self, ports: WirePorts) -> Self {
        self.wire = Some(ports);
        self
    }

    fn wire_ports(&self) -> CoreResult<&WirePorts> {
        self.wire
            .as_ref()
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))
    }

    fn wire_policy(
        &self,
        org_id: &str,
        counterparty_id: Option<&str>,
        channel: Channel,
        outbound: bool,
    ) -> CoreResult<WireChannelPolicy> {
        let p = self
            .wire_ports()?
            .policies
            .find(Some(org_id), counterparty_id, channel)
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::PolicyNotFound))?;
        let direction_ok = match p.direction {
            WireDirection::Both => true,
            WireDirection::Outbound => outbound,
            WireDirection::Inbound => !outbound,
        };
        if !p.enabled || !direction_ok {
            return fail(Reason::PolicyNotFound);
        }
        Ok(p)
    }

    /// Seals an outbound message (Section 9.5) and returns the envelope JSON.
    pub fn seal_wire(&self, req: &WireSendRequest, payload: &[u8]) -> CoreResult<String> {
        let ports = self.wire_ports()?;
        let policy = self.wire_policy(
            &req.org_id,
            req.counterparty_id.as_deref(),
            req.channel,
            true,
        )?;
        let signer = self
            .resolver
            .own_authentication(&self.current(Some(&req.org_id), &policy.signer_key_label)?)?;
        let (receiver_org_id, recipient) = match &req.counterparty_id {
            Some(cp_id) => {
                let cp = ports
                    .counterparties
                    .find(cp_id)
                    .map_err(store)?
                    .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                if !cp.active || cp.org_id.as_deref() != Some(req.org_id.as_str()) {
                    return fail(Reason::KeyStatusNotUsable);
                }
                let version = ports
                    .counterparties
                    .current_encryption_version(cp_id, &policy.recipient_key_label)
                    .map_err(store)?
                    .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                let rec = ports
                    .counterparties
                    .encryption_key(cp_id, &policy.recipient_key_label, version)
                    .map_err(store)?
                    .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                (cp.partner_org_id, self.resolver.encryption_from(rec)?)
            }
            None => {
                let receiver = req
                    .internal_receiver_org_id
                    .clone()
                    .unwrap_or_else(|| req.org_id.clone());
                let key = self
                    .resolver
                    .own_encryption(&self.current(Some(&receiver), &policy.recipient_key_label)?)?;
                (receiver, key)
            }
        };
        let header = WireHeader {
            channel: req.channel,
            sender_org_id: req.org_id.clone(),
            receiver_org_id,
            signer_key_label: signer.binding.key_label.clone(),
            signer_key_version: signer.binding.key_version,
            recipient_key_label: recipient.binding.key_label.clone(),
            recipient_key_version: recipient.binding.key_version,
            message_id: req.message_id.clone(),
            endpoint: req.endpoint.clone(),
            session_id: req.session_id.clone(),
            stream_id: req.stream_id,
            sequence: req.sequence,
            timestamp_epoch_ms: self.clock.now_epoch_ms(),
        };
        let keys = ResolvedWireKeys { signer, recipient };
        Ok(self.core.seal_wire(&keys, &header, payload)?.to_json())
    }

    /// Opens an inbound envelope in the receiver order of Section 9.5. `message_id` and the new
    /// `sequence` are recorded in the replay store only after verification and decryption succeed.
    pub fn open_wire(&self, json: &str, rx: &WireReceiveContext) -> CoreResult<WireOpened> {
        let ports = self.wire_ports()?;
        // Step 1: parse.
        let env =
            WireEnvelope::parse(json).map_err(|_| CryptoError::new(Reason::EnvelopeMalformed))?;
        let h = &env.header;
        if h.receiver_org_id != rx.org_id || h.channel != rx.channel {
            return fail(Reason::ContextMismatch);
        }
        // Step 3: the sender is a registered counterparty (or this organization, for internal traffic).
        let counterparty = if h.sender_org_id == rx.org_id {
            None
        } else {
            let cp = ports
                .counterparties
                .find_by_partner_org(Some(&rx.org_id), &h.sender_org_id)
                .map_err(store)?
                .ok_or(CryptoError::new(Reason::KeyNotFound))?;
            if !cp.active {
                return fail(Reason::KeyStatusNotUsable);
            }
            Some(cp)
        };
        let cp_id = counterparty.as_ref().map(|c| c.counterparty_id.as_str());
        let policy = self.wire_policy(&rx.org_id, cp_id, rx.channel, false)?;
        if h.recipient_key_label != policy.recipient_key_label {
            return fail(Reason::BindingMismatch);
        }
        let signer = match cp_id {
            Some(id) => {
                let rec = ports
                    .counterparties
                    .signature_key(id, &h.signer_key_label, h.signer_key_version)
                    .map_err(store)?
                    .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                self.resolver.authentication_from(rec)?
            }
            None => self.resolver.own_authentication(&Binding {
                org_id: Some(h.sender_org_id.clone()),
                key_label: h.signer_key_label.clone(),
                key_version: h.signer_key_version,
            })?,
        };
        let recipient = self.resolver.own_encryption(&Binding {
            org_id: Some(h.receiver_org_id.clone()),
            key_label: h.recipient_key_label.clone(),
            key_version: h.recipient_key_version,
        })?;
        // Step 4: replay state.
        let message_id_seen = match &h.message_id {
            Some(id) => ports
                .replay
                .seen(&h.sender_org_id, h.channel, id)
                .map_err(store)?,
            None => false,
        };
        let stream = h.stream_id.unwrap_or(0);
        let last_sequence = match &h.session_id {
            Some(session) => ports
                .replay
                .last_sequence(&h.sender_org_id, h.channel, session, stream)
                .map_err(store)?,
            None => None,
        };
        let now = self.clock.now_epoch_ms();
        let window_ms = u64::from(policy.replay_window_seconds).saturating_mul(1000);
        let ctx = WireOpenContext {
            receiver_org_id: rx.org_id.clone(),
            channel: rx.channel,
            now_epoch_ms: now,
            window_ms,
            last_sequence,
            message_id_seen,
            endpoint: rx.endpoint.clone(),
        };
        // Steps 2 and 5-6 (receiver, channel, bindings, freshness, signature, decryption).
        let opened = self
            .core
            .open_wire(&ResolvedWireKeys { signer, recipient }, &env, &ctx)?;
        // Step 7: record only after success.
        if let Some(id) = &h.message_id {
            ports
                .replay
                .record(
                    &h.sender_org_id,
                    h.channel,
                    id,
                    now.saturating_add(window_ms),
                )
                .map_err(store)?;
        }
        if let (Some(session), Some(seq)) = (&h.session_id, h.sequence)
            && !ports
                .replay
                .advance_sequence(&h.sender_org_id, h.channel, session, stream, seq)
                .map_err(store)?
        {
            return fail(Reason::SequenceNotIncreasing);
        }
        Ok(opened)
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
        if p.data_subject_scope {
            return fail(Reason::PolicyNotSupported);
        }
        if p.blind_index == BlindIndexMode::Compound {
            let cols = &p.compound_columns;
            let unique = cols
                .iter()
                .enumerate()
                .all(|(i, c)| !cols.iter().skip(i.saturating_add(1)).any(|d| d == c));
            if cols.len() < 2 || !unique || !cols.iter().any(|c| c == column) {
                return fail(Reason::PolicyNotSupported);
            }
        }
        Ok(p)
    }

    /// Orders and normalizes the values of a compound blind index: every declared column exactly
    /// once, no others.
    fn compound_parts(
        policy: &FieldPolicy,
        values: &[(&str, &str)],
    ) -> CoreResult<Vec<(String, String)>> {
        let rule = policy
            .normalization_rule
            .as_deref()
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))?;
        if values.len() != policy.compound_columns.len() {
            return fail(Reason::InvalidInput);
        }
        policy
            .compound_columns
            .iter()
            .map(|col| {
                let mut found = values.iter().filter(|(c, _)| c == col);
                match (found.next(), found.next()) {
                    (Some((_, v)), None) => Ok((col.clone(), normalize(rule, v)?)),
                    _ => fail(Reason::InvalidInput),
                }
            })
            .collect()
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
        if policy.blind_index == BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        let keys = self
            .resolver
            .resolve(&self.current(org_id, &policy.key_label)?)?;
        let normalized = Self::normalized(&policy, plaintext)?;
        self.core
            .protect_field(&keys, ctx, plaintext, normalized.as_deref())
    }

    /// Protects a field with a compound blind index. `others` holds the values of the other
    /// columns listed in the policy; the field's own value is `plaintext`.
    pub fn protect_field_compound(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        others: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let policy = self.policy(&ctx.table, &ctx.column)?;
        if policy.blind_index != BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        let own =
            std::str::from_utf8(plaintext).map_err(|_| CryptoError::new(Reason::InvalidInput))?;
        let mut values: Vec<(&str, &str)> = vec![(ctx.column.as_str(), own)];
        values.extend_from_slice(others);
        let parts = Self::compound_parts(&policy, &values)?;
        let keys = self
            .resolver
            .resolve(&self.current(org_id, &policy.key_label)?)?;
        let key = keys
            .blind_index
            .first()
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        let borrowed: Vec<(&str, &str)> = parts
            .iter()
            .map(|(c, v)| (c.as_str(), v.as_str()))
            .collect();
        let index = self.core.compound_blind_index(key, &ctx.table, &borrowed)?;
        let mut value = self.core.protect_field(&keys, ctx, plaintext, None)?;
        value.blind_index = Some(index);
        Ok(value)
    }

    /// Compound blind indexes of query values (one per listed column) for every usable key
    /// version, for `_bi IN (...)`.
    pub fn compound_blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        let policy = self.policy(table, column)?;
        if policy.blind_index != BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        let parts = Self::compound_parts(&policy, values)?;
        let borrowed: Vec<(&str, &str)> = parts
            .iter()
            .map(|(c, v)| (c.as_str(), v.as_str()))
            .collect();
        let mut out = Vec::new();
        for version in self
            .metadata
            .usable_versions(org_id, &policy.key_label)
            .map_err(store)?
        {
            let keys = self.resolver.resolve(&Binding {
                org_id: org_id.map(str::to_owned),
                key_label: policy.key_label.clone(),
                key_version: version,
            })?;
            out.extend(
                self.core
                    .compound_blind_indexes(&keys.blind_index, table, &borrowed)?,
            );
        }
        Ok(out)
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
        if policy.blind_index == BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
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
