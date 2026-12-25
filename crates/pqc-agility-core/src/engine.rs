//! The runtime engine (`ICryptoAgilityEngine`) and key resolution (`IKeyResolver`) over the
//! sans-I/O core (interface contracts, Section 1 and Execution Model).
//!
//! The engine looks up the field policy, resolves the keys of the current version (to write) or of
//! the version a stored value names (to read), applies the field's normalization rule for blind
//! indexes, and calls [`CryptoCore`]. All I/O goes through the ports below; their adapters decide
//! where data lives (for example, [`crate::memory::MemoryStore`] or a database adapter).
//!
//! The engine logic is written once, in [`AsyncEngine`], over the asynchronous ports of
//! [`crate::async_ports`]. [`Engine`] is the blocking form: it wraps blocking ports with
//! [`Inline`] (every call completes immediately) and drives the same logic without a runtime, so
//! both forms take identical decision steps and produce identical bytes. Asynchronous hosts use
//! [`AsyncEngine`] with native asynchronous adapters, or with blocking adapters through
//! [`crate::async_ports::Offload`] and their own blocking pool.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::async_ports::{
    AsyncCounterpartyRepository, AsyncDataSubjectKeyRepository, AsyncFieldPolicyRepository,
    AsyncKeyMetadataRepository, AsyncKeyWrapper, AsyncReplayGuardStore, AsyncSecretKeyStore,
    AsyncWireChannelPolicyRepository, Inline, block_on,
};
use crate::async_ports::{AsyncRotationSource, AsyncStorageBinding};
use crate::cache::TtlCache;
use crate::chain::{ProviderChain, Resolution};
use crate::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CoreResult, CryptoCore, CryptoError, EncryptionKey,
    EncryptionMode, FieldContext, KeyStatus, LogContext, ProtectedValue, Reason, ResolvedFieldKeys,
    ResolvedWireKeys, SubjectKeyRef, WireOpenContext, WireOpened, fail,
};
use crate::logging::{AUDITED_OPERATIONS, EventSink, NoopSink, Outcome, SecurityEvent};
use crate::provider::KeyHandle;
use crate::storage::{
    MAX_ROTATION_BATCH, RecordPk, RotationRow, RotationSource, StorageBinding, StoredValue,
    TextEncoding, ValueEncodings,
};
use crate::subject::{
    DataSubjectKeyRepository, ErasureOutcome, KekBinding, KeyWrapper, WrappedSubjectKey,
};
use crate::wire::{Channel, WireEnvelope, WireHeader};
use sha2::{Digest, Sha256};

mod files;
pub use files::{
    DEFAULT_CHUNK_SIZE, FileOpened, FileProtection, FileVerification, MAX_FOOTER_BYTES,
    RangeReader, SeekableReader,
};

/// Encodes tagged blind indexes, sorted and without duplicates.
fn encoded(found: Vec<(Vec<u8>, TextEncoding)>) -> Vec<String> {
    let mut v: Vec<String> = found.into_iter().map(|(b, e)| e.encode(&b)).collect();
    v.sort();
    v.dedup();
    v
}

/// One batch of a rotation worker (Section 11 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationBatch {
    /// Table of the protected field.
    pub table: String,
    /// Column of the protected field.
    pub column: String,
    /// Organization (`org_id`) of the key label.
    pub org_id: Option<String>,
    /// The version values are moved to; must be the label's `active` version.
    pub target_version: u32,
    /// Record key to continue after (the previous batch's `next_after`).
    pub after: Option<RecordPk>,
    /// Batch size (1 to [`MAX_ROTATION_BATCH`]).
    pub limit: u32,
}

/// Outcome of one batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationProgress {
    /// Values re-protected under the target version and written to the target.
    pub rotated: u64,
    /// Values that could not be rotated, with the internal reason (e.g., `KeyNotFound` for an
    /// erased data subject, `MacInvalid` for an altered value); left unchanged.
    pub failed: Vec<(RecordPk, Reason)>,
    /// Continue after this record key; `None` when the batch was empty.
    pub next_after: Option<RecordPk>,
    /// The source returned fewer values than requested: this pass is complete.
    pub done: bool,
}

/// Validation of one field before cutover (Section 11 step 4), for one batch or merged across
/// batches. Never contains plaintext: plaintexts are compared as SHA-256 digests in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    /// Values read from the source.
    pub source_values: u64,
    /// Source values that could be opened and were compared.
    pub compared: u64,
    /// Target values that verify under the target version.
    pub verified: u64,
    /// Values missing from the target or not under the target version.
    pub not_rotated: Vec<RecordPk>,
    /// Target values that fail verification (or cannot be decoded).
    pub signature_failures: Vec<RecordPk>,
    /// Target plaintext differs from the source plaintext.
    pub plaintext_mismatches: Vec<RecordPk>,
    /// A blind-index lookup for the plaintext would not find the row on both sides, or a cleared
    /// index was restored.
    pub blind_index_mismatches: Vec<RecordPk>,
    /// Source values that cannot be opened (e.g., an erased data subject, an altered value);
    /// reported, not compared.
    pub unreadable_at_source: Vec<(RecordPk, Reason)>,
    /// Whether the field has a standalone blind index (checked); compound indexes are not.
    pub blind_index_checked: bool,
    /// Continue after this record key.
    pub next_after: Option<RecordPk>,
    /// The source returned fewer values than requested.
    pub done: bool,
}

/// The values of a Mode C field by stored format (from
/// [`AsyncEngine::count_subject_values`]), one page at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectValueCount {
    /// Values with the subject key commitment (`DB_FIELD_SUBJECT:v2`).
    pub committed: u64,
    /// Values written before the commitment (`DB_FIELD_SUBJECT:v1`). They open only while
    /// `subject_values.accept_v1` is true; a rotation job over the column rewrites them.
    pub uncommitted: u64,
    /// Values that could not be checked (an altered value, an erased data subject), with the
    /// reason; counted in neither total.
    pub unverifiable: Vec<(RecordPk, Reason)>,
    /// Continue after this record key.
    pub next_after: Option<RecordPk>,
    /// The source returned fewer values than requested: this was the last page.
    pub done: bool,
}

impl SubjectValueCount {
    /// Adds a later page's counts.
    pub fn merge(&mut self, other: Self) {
        self.committed = self.committed.saturating_add(other.committed);
        self.uncommitted = self.uncommitted.saturating_add(other.uncommitted);
        self.unverifiable.extend(other.unverifiable);
        self.next_after = other.next_after;
        self.done = other.done;
    }
}

/// One row for `rotation_validation_results`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationCheck {
    /// `check_type`.
    pub check_type: &'static str,
    /// `expected_value`.
    pub expected: String,
    /// `actual_value`.
    pub actual: String,
    /// `passed`.
    pub passed: bool,
}

impl ValidationReport {
    /// Adds a later batch's results.
    pub fn merge(&mut self, other: Self) {
        self.source_values = self.source_values.saturating_add(other.source_values);
        self.compared = self.compared.saturating_add(other.compared);
        self.verified = self.verified.saturating_add(other.verified);
        self.not_rotated.extend(other.not_rotated);
        self.signature_failures.extend(other.signature_failures);
        self.plaintext_mismatches.extend(other.plaintext_mismatches);
        self.blind_index_mismatches
            .extend(other.blind_index_mismatches);
        self.unreadable_at_source.extend(other.unreadable_at_source);
        self.blind_index_checked = other.blind_index_checked;
        self.next_after = other.next_after.or(self.next_after.take());
        self.done = other.done;
    }

    /// The checks to record, with the row counts of both sides ([`AsyncEngine::count_values`]).
    pub fn checks(&self, source_count: u64, target_count: u64) -> Vec<ValidationCheck> {
        let n = |v: &[RecordPk]| u64::try_from(v.len()).unwrap_or(u64::MAX);
        let mut out = vec![
            ValidationCheck {
                check_type: "row_count",
                expected: source_count.to_string(),
                actual: target_count.to_string(),
                passed: source_count == target_count,
            },
            ValidationCheck {
                check_type: "signature_verification",
                expected: self.compared.to_string(),
                actual: self.verified.to_string(),
                passed: self.not_rotated.is_empty()
                    && self.signature_failures.is_empty()
                    && self.verified == self.compared,
            },
            ValidationCheck {
                check_type: "plaintext_hash_comparison",
                expected: self.compared.to_string(),
                actual: self
                    .compared
                    .saturating_sub(n(&self.plaintext_mismatches))
                    .saturating_sub(n(&self.not_rotated))
                    .saturating_sub(n(&self.signature_failures))
                    .to_string(),
                passed: self.plaintext_mismatches.is_empty()
                    && self.not_rotated.is_empty()
                    && self.signature_failures.is_empty(),
            },
        ];
        if self.blind_index_checked {
            out.push(ValidationCheck {
                check_type: "blind_index_result_set",
                expected: self.compared.to_string(),
                actual: self
                    .compared
                    .saturating_sub(n(&self.blind_index_mismatches))
                    .to_string(),
                passed: self.blind_index_mismatches.is_empty(),
            });
        }
        out
    }
}

// ----------------------------------------------------------------------------- ports

/// What the caller of a failed store operation should do (interface contracts, "Store error
/// kinds"). Every adapter (SQL or NoSQL database, secrets store, KMS) maps its own errors to one
/// of these; an error it does not recognise is [`StoreErrorKind::Unavailable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StoreErrorKind {
    /// The request cannot succeed as sent (a value the store rejects, an unknown table or
    /// column, a bad setting): fix it; never retry. Reason `invalid_input`.
    InvalidInput,
    /// Another writer got there first (unique violation, serialization failure, deadlock,
    /// optimistic-lock miss): retry the operation now. Reason `store_conflict`.
    Conflict,
    /// The store is overloaded or rate-limiting (throttling, lock wait timeout, pool exhausted):
    /// retry with backoff. Reason `store_busy`.
    Busy,
    /// The store cannot be reached or failed (connection lost, server down, timeout): retry
    /// later and alert. Reason `store_unavailable`.
    Unavailable,
    /// The credentials lack a permission or grant: a configuration fault; alert, do not retry.
    /// Reason `store_refused`.
    Refused,
    /// Stored data the library cannot read (a malformed row, missing key material): an
    /// integrity alert. Reason `store_data_invalid`.
    Data,
}

impl StoreErrorKind {
    /// The reason code recorded for this kind.
    pub fn reason(self) -> Reason {
        match self {
            Self::InvalidInput => Reason::InvalidInput,
            Self::Conflict => Reason::StoreConflict,
            Self::Busy => Reason::StoreBusy,
            Self::Unavailable => Reason::StoreUnavailable,
            Self::Refused => Reason::StoreRefused,
            Self::Data => Reason::StoreDataInvalid,
        }
    }

    /// The kind for a standard SQLSTATE (ISO/IEC 9075), by class and a few exact codes; `None`
    /// for codes that do not say (for example MySQL's generic `HY000`), where the adapter decides
    /// by its vendor error number.
    pub fn from_sqlstate(state: &str) -> Option<Self> {
        let class = state.get(..2)?;
        Some(match state {
            "23505" | "40001" | "40P01" => Self::Conflict,
            "23502" | "23514" => Self::InvalidInput,
            "42501" | "28000" | "28P01" => Self::Refused,
            "55P03" | "57014" => Self::Busy,
            // Statement completion unknown: it may have committed, so an immediate retry could
            // apply it twice.
            "40003" => Self::Unavailable,
            _ => match class {
                "22" | "23" | "42" => Self::InvalidInput,
                "28" => Self::Refused,
                "40" => Self::Conflict,
                "08" | "57" | "58" => Self::Unavailable,
                "53" => Self::Busy,
                _ => return None,
            },
        })
    }

    /// The kind for an HTTP status from a store's API (secrets stores, KMS, cloud databases):
    /// 400 and 422 the request, 401 and 403 the credentials, 404 a key, mount, or path from the
    /// configuration that does not exist (a configuration error, not an outage), 409 and 412 a
    /// concurrent change, 429 rate limiting, anything else the store.
    pub fn from_http_status(status: u16) -> Self {
        match status {
            400 | 413 | 414 | 422 => Self::InvalidInput,
            401 | 403 | 404 => Self::Refused,
            409 | 412 => Self::Conflict,
            429 => Self::Busy,
            _ => Self::Unavailable,
        }
    }

    /// The kind for an AWS error type (`__type`, e.g. `AccessDeniedException`), or an HTTP status
    /// an AWS client reported instead (contracts Section 6.1).
    pub fn from_aws_error_type(t: &str) -> Self {
        if let Ok(status) = t.parse::<u16>() {
            return Self::from_http_status(status);
        }
        if t.starts_with("AccessDenied")
            || matches!(
                t,
                "UnrecognizedClientException"
                    | "InvalidSignatureException"
                    | "ExpiredTokenException"
            )
        {
            Self::Refused
        } else if t.starts_with("Throttling")
            || t.contains("LimitExceeded")
            || t == "TooManyRequestsException"
        {
            Self::Busy
        } else if matches!(t, "ResourceExistsException" | "PreconditionNotMetException") {
            Self::Conflict
        } else if t.starts_with("InvalidParameter")
            || matches!(
                t,
                "ValidationException"
                    | "InvalidRequestException"
                    | "MalformedPolicyDocumentException"
            )
        {
            Self::InvalidInput
        } else {
            Self::Unavailable
        }
    }
}

/// Failure of an adapter (database, secrets store). Mapped to the uniform error by the engine.
/// The message names what failed, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    kind: StoreErrorKind,
    message: String,
}

impl StoreError {
    /// An error of `kind`.
    pub fn new(kind: StoreErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// [`StoreErrorKind::InvalidInput`].
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::InvalidInput, message)
    }

    /// [`StoreErrorKind::Conflict`].
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::Conflict, message)
    }

    /// [`StoreErrorKind::Busy`].
    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::Busy, message)
    }

    /// [`StoreErrorKind::Unavailable`].
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::Unavailable, message)
    }

    /// [`StoreErrorKind::Refused`].
    pub fn refused(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::Refused, message)
    }

    /// [`StoreErrorKind::Data`].
    pub fn data(message: impl Into<String>) -> Self {
        Self::new(StoreErrorKind::Data, message)
    }

    /// What the caller should do.
    pub fn kind(&self) -> StoreErrorKind {
        self.kind
    }

    /// What failed (never a value).
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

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
    /// `subject_kek_ref`: key-encryption key for Mode C subject keys (Mode A labels only).
    pub subject_kek_ref: Option<String>,
    /// `output_encoding` of stored ciphertext.
    pub output_encoding: TextEncoding,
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
    /// `ds_output_encoding` of stored signatures and MACs.
    pub output_encoding: TextEncoding,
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
    /// `bi_output_encoding` of stored blind indexes.
    pub output_encoding: TextEncoding,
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

/// Provisioning side of `ISecretKeyStore` (separate credential): stores and destroys material.
pub trait SecretKeyWriter: Send + Sync {
    /// The adapter id recorded in `secret_store_provider` (e.g., `hashicorp_vault`).
    fn provider_id(&self) -> &str;
    /// Stores material (`kind`: `symmetric_key`, `private_key`, `public_key`) and returns its reference.
    fn store(&self, kind: &str, algorithm: &str, material: &[u8]) -> StoreResult<String>;
    /// Destroys the material behind a reference (key destruction); succeeds if already absent.
    fn destroy(&self, reference: &str) -> StoreResult<()>;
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
    /// Records an accepted `message_id` until it leaves the replay window; `false` if it was
    /// already recorded (a concurrent receiver accepted it first).
    fn record(
        &self,
        sender_org_id: &str,
        channel: Channel,
        message_id: &str,
        expires_at_ms: u64,
    ) -> StoreResult<bool>;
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

/// Checks of caller input that a store would otherwise reject as a database error (reported as
/// `store_unavailable`): table and column names a database can hold, canonical organization ids,
/// and cursor values without NUL characters.
fn name_input_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= crate::limits::MAX_NAME && !name.contains('\0')
}

fn batch_input_ok(batch: &RotationBatch) -> bool {
    batch.limit != 0
        && batch.limit <= MAX_ROTATION_BATCH
        && batch
            .org_id
            .as_deref()
            .is_none_or(crate::ids::is_canonical_uuid)
        && batch.after.as_ref().is_none_or(|pk| {
            pk.len() <= crate::limits::MAX_RECORD_PK_PARTS
                && pk
                    .iter()
                    .all(|v| v.len() <= crate::limits::MAX_RECORD_PK_PART)
                && pk.iter().all(|v| !v.contains('\0'))
        })
}

fn store(e: StoreError) -> CryptoError {
    CryptoError::new(e.kind().reason())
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
    /// Holds the decapsulation key, or needs none (Mode A).
    can_open: bool,
}

/// `IKeyResolver`: loads metadata and key material, imports keys into the providers the chain
/// selects, checks each private key against its registered public key, and caches the result.
pub struct KeyResolver {
    chain: Arc<ProviderChain>,
    metadata: Arc<dyn AsyncKeyMetadataRepository>,
    secrets: Arc<dyn AsyncSecretKeyStore>,
    clock: Arc<dyn Clock>,
    ttl_ms: u64,
    cache: Mutex<HashMap<Binding, CacheEntry>>,
    own_authentication: TtlCache<Binding, Arc<AuthenticationKey>>,
    own_encryption: TtlCache<Binding, Arc<EncryptionKey>>,
    blind_index_only: TtlCache<Binding, BlindIndexKeys>,
    /// Encodings are public metadata fixed when a key version is created, so they are kept
    /// whatever the key cache's lifetime: converting a value to or from its stored text form
    /// then reads no key material.
    encodings: Mutex<HashMap<Binding, ValueEncodings>>,
}

/// The blind-index keys of one key version, from its fully resolved keys or loaded alone.
#[derive(Clone)]
pub enum BlindIndexKeys {
    /// Taken from the cached keys of the version.
    Resolved(Arc<ResolvedFieldKeys>),
    /// Loaded alone, with the version's blind-index encoding.
    Only(Arc<Vec<BlindIndexKey>>, TextEncoding),
}

impl BlindIndexKeys {
    /// The keys.
    pub fn keys(&self) -> &[BlindIndexKey] {
        match self {
            Self::Resolved(k) => &k.blind_index,
            Self::Only(k, _) => k,
        }
    }

    /// The version's blind-index encoding.
    pub fn encoding(&self) -> TextEncoding {
        match self {
            Self::Resolved(k) => k.encodings.blind_index,
            Self::Only(_, e) => *e,
        }
    }
}

/// Most key versions whose encodings are kept; the map starts again past it.
const MAX_ENCODINGS: usize = 4096;

impl KeyResolver {
    /// Creates a resolver; `key_cache_ttl_seconds` bounds how long resolved keys stay in memory.
    pub fn new(
        chain: Arc<ProviderChain>,
        metadata: Arc<dyn AsyncKeyMetadataRepository>,
        secrets: Arc<dyn AsyncSecretKeyStore>,
        clock: Arc<dyn Clock>,
        key_cache_ttl_seconds: u64,
    ) -> Self {
        let ttl_ms = key_cache_ttl_seconds.saturating_mul(1000);
        Self {
            chain,
            metadata,
            secrets,
            clock,
            ttl_ms,
            cache: Mutex::new(HashMap::new()),
            own_authentication: TtlCache::new(ttl_ms),
            own_encryption: TtlCache::new(ttl_ms),
            blind_index_only: TtlCache::new(ttl_ms),
            encodings: Mutex::new(HashMap::new()),
        }
    }

    fn encodings_map(&self) -> std::sync::MutexGuard<'_, HashMap<Binding, ValueEncodings>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.encodings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn keep_encodings(&self, binding: &Binding, encodings: ValueEncodings) {
        let mut map = self.encodings_map();
        if map.len() >= MAX_ENCODINGS {
            map.clear();
        }
        map.insert(binding.clone(), encodings);
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<Binding, CacheEntry>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops one binding from the cache (on rotation, status change, or revocation), including
    /// its cached wire keys.
    pub fn invalidate(&self, binding: &Binding) {
        self.cache().remove(binding);
        self.own_authentication.remove(binding);
        self.own_encryption.remove(binding);
        self.blind_index_only.remove(binding);
        self.encodings_map().remove(binding);
    }

    /// Drops every cached key.
    pub fn clear(&self) {
        self.cache().clear();
        self.own_authentication.clear();
        self.own_encryption.clear();
        self.blind_index_only.clear();
        self.encodings_map().clear();
    }

    /// This deployment's signature or MAC key for a binding, cached (wire envelopes).
    pub async fn cached_authentication(
        &self,
        binding: &Binding,
    ) -> CoreResult<Arc<AuthenticationKey>> {
        let now = self.clock.now_epoch_ms();
        if let Some(k) = self.own_authentication.get(binding, now) {
            return Ok(k);
        }
        let k = Arc::new(self.own_authentication(binding).await?);
        self.own_authentication
            .insert(binding.clone(), k.clone(), now);
        Ok(k)
    }

    /// This deployment's encryption key for a binding, cached (wire envelopes).
    pub async fn cached_encryption(&self, binding: &Binding) -> CoreResult<Arc<EncryptionKey>> {
        let now = self.clock.now_epoch_ms();
        if let Some(k) = self.own_encryption.get(binding, now) {
            return Ok(k);
        }
        let k = Arc::new(self.own_encryption(binding).await?);
        self.own_encryption.insert(binding.clone(), k.clone(), now);
        Ok(k)
    }

    fn cached(&self, binding: &Binding, now: u64, to_open: bool) -> Option<Arc<ResolvedFieldKeys>> {
        self.cache()
            .get(binding)
            .filter(|e| now < e.expires_at_ms && (e.can_open || !to_open))
            .map(|e| e.keys.clone())
    }

    /// Resolves the keys of one binding for protecting values: a Mode B decapsulation key is not
    /// loaded, so a writer that the secrets store refuses it can still protect (the writer cannot
    /// read, Blueprint Section 9.2).
    pub async fn resolve(&self, binding: &Binding) -> CoreResult<Arc<ResolvedFieldKeys>> {
        self.resolve_with(binding, false).await
    }

    /// Resolves the keys of one binding for opening values, including a Mode B decapsulation key.
    pub async fn resolve_for_open(&self, binding: &Binding) -> CoreResult<Arc<ResolvedFieldKeys>> {
        self.resolve_with(binding, true).await
    }

    /// The stored-text encodings of one key version, from its metadata only: no key material
    /// is read.
    pub async fn encodings(&self, binding: &Binding) -> CoreResult<ValueEncodings> {
        let now = self.clock.now_epoch_ms();
        if let Some(keys) = self.cached(binding, now, false) {
            return Ok(keys.encodings);
        }
        if let Some(e) = self.encodings_map().get(binding) {
            return Ok(*e);
        }
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let mut encodings = ValueEncodings::default();
        if let Some(b) = self
            .metadata
            .blind_index_key(binding)
            .await
            .map_err(store)?
        {
            encodings.blind_index = b.output_encoding;
        }
        encodings.value = self
            .metadata
            .encryption_key(binding)
            .await
            .map_err(store)?
            .ok_or_else(not_found)?
            .output_encoding;
        encodings.signature = self
            .metadata
            .signature_key(binding)
            .await
            .map_err(store)?
            .ok_or_else(not_found)?
            .output_encoding;
        self.keep_encodings(binding, encodings);
        Ok(encodings)
    }

    /// The blind-index keys of one key version, for searching: its encryption and signature
    /// keys are not loaded.
    pub async fn resolve_blind_index(&self, binding: &Binding) -> CoreResult<BlindIndexKeys> {
        let now = self.clock.now_epoch_ms();
        if let Some(keys) = self.cached(binding, now, false) {
            return Ok(BlindIndexKeys::Resolved(keys));
        }
        if let Some(found) = self.blind_index_only.get(binding, now) {
            return Ok(found);
        }
        let (keys, encoding) = self.load_blind_index(binding).await?;
        let found = BlindIndexKeys::Only(Arc::new(keys), encoding);
        self.blind_index_only
            .insert(binding.clone(), found.clone(), now);
        Ok(found)
    }

    async fn load_blind_index(
        &self,
        binding: &Binding,
    ) -> CoreResult<(Vec<BlindIndexKey>, TextEncoding)> {
        let bi = self
            .metadata
            .blind_index_key(binding)
            .await
            .map_err(store)?;
        Ok(match bi {
            Some(b) => (
                vec![BlindIndexKey {
                    key: self.import(&b.algorithm, &b.key_ref, None).await?,
                    binding: b.binding,
                    status: b.status,
                    algorithm: b.algorithm,
                }],
                b.output_encoding,
            ),
            None => (Vec::new(), TextEncoding::default()),
        })
    }

    async fn resolve_with(
        &self,
        binding: &Binding,
        to_open: bool,
    ) -> CoreResult<Arc<ResolvedFieldKeys>> {
        let now = self.clock.now_epoch_ms();
        if let Some(keys) = self.cached(binding, now, to_open) {
            return Ok(keys);
        }
        let keys = Arc::new(self.load(binding, to_open).await?);
        let can_open = to_open || matches!(keys.encryption.mode, EncryptionMode::Symmetric(_));
        self.cache().insert(
            binding.clone(),
            CacheEntry {
                expires_at_ms: now.saturating_add(self.ttl_ms),
                keys: keys.clone(),
                can_open,
            },
        );
        Ok(keys)
    }

    async fn load(&self, binding: &Binding, to_open: bool) -> CoreResult<ResolvedFieldKeys> {
        let (blind_index, bi_encoding) = self.load_blind_index(binding).await?;
        let mut encodings = ValueEncodings {
            blind_index: bi_encoding,
            ..ValueEncodings::default()
        };
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let enc = self
            .metadata
            .encryption_key(binding)
            .await
            .map_err(store)?
            .ok_or_else(not_found)?;
        let sig = self
            .metadata
            .signature_key(binding)
            .await
            .map_err(store)?
            .ok_or_else(not_found)?;
        encodings.value = enc.output_encoding;
        encodings.signature = sig.output_encoding;
        self.keep_encodings(binding, encodings);
        Ok(ResolvedFieldKeys {
            encryption: self.encryption_with(enc, to_open).await?,
            authentication: self.authentication_from(sig).await?,
            blind_index,
            encodings,
        })
    }

    /// This deployment's encryption key for a binding (uncached).
    pub async fn own_encryption(&self, binding: &Binding) -> CoreResult<EncryptionKey> {
        let rec = self
            .metadata
            .encryption_key(binding)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        self.encryption_from(rec).await
    }

    /// This deployment's signature or MAC key for a binding (uncached).
    pub async fn own_authentication(&self, binding: &Binding) -> CoreResult<AuthenticationKey> {
        let rec = self
            .metadata
            .signature_key(binding)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        self.authentication_from(rec).await
    }

    /// Builds an encryption key from its metadata record (own or counterparty).
    pub async fn encryption_from(&self, rec: EncryptionKeyRecord) -> CoreResult<EncryptionKey> {
        self.encryption_with(rec, true).await
    }

    /// Builds an encryption key; a Mode B decapsulation key only when `to_open`.
    async fn encryption_with(
        &self,
        rec: EncryptionKeyRecord,
        to_open: bool,
    ) -> CoreResult<EncryptionKey> {
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let mode = match &rec.kem_algorithm {
            None => {
                let r = rec.secret_key_ref.as_deref().ok_or_else(not_found)?;
                EncryptionMode::Symmetric(self.import(&rec.cipher, r, None).await?)
            }
            Some(kem) => {
                let public_key = rec.public_key.clone().ok_or_else(not_found)?;
                let private_key = match rec.secret_key_ref.as_deref() {
                    Some(r) if to_open => Some(self.import(kem, r, Some(&public_key)).await?),
                    _ => None,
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
    pub async fn authentication_from(
        &self,
        rec: SignatureKeyRecord,
    ) -> CoreResult<AuthenticationKey> {
        let secret = match rec.signing_key_ref.as_deref() {
            Some(r) => Some(
                self.import(&rec.algorithm, r, rec.public_key.as_deref())
                    .await?,
            ),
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
    async fn import(
        &self,
        algorithm: &str,
        reference: &str,
        public_key: Option<&[u8]>,
    ) -> CoreResult<KeyHandle> {
        let material = self.secrets.load(reference).await.map_err(store)?;
        self.import_material(algorithm, &material, public_key)
    }

    fn import_material(
        &self,
        algorithm: &str,
        material: &[u8],
        public_key: Option<&[u8]>,
    ) -> CoreResult<KeyHandle> {
        crate::key_import::import_key_material(&self.chain, algorithm, material, public_key)
    }
}

// ----------------------------------------------------------------------------- engine

/// The public keys of one key version, for a counterparty to import (wire envelopes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeys {
    /// Key binding.
    pub binding: Binding,
    /// The key pair's public key (Mode B); `None` for a shared key.
    pub encryption: Option<EncryptionPublicKey>,
    /// The signature public key; `None` for a MAC.
    pub signature: Option<SignaturePublicKey>,
}

/// The public key of a key pair, with the cipher used under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionPublicKey {
    /// `encryption_algorithm` (e.g., `AES-256-CTR`).
    pub cipher: String,
    /// `kem_algorithm` (e.g., `X25519MLKEM768`).
    pub kem_algorithm: String,
    /// The public key.
    pub public_key: Vec<u8>,
}

/// A signature public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePublicKey {
    /// `ds_algorithm` (e.g., `ML-DSA-65`).
    pub algorithm: String,
    /// The public key.
    pub public_key: Vec<u8>,
}

/// `ICryptoAgilityEngine`, asynchronous form: the engine logic, over asynchronous ports. Runs
/// on any executor; its futures are `Send`. Cryptographic operations run inline (most complete
/// in well under a millisecond; hosts may move SLH-DSA signing or very large values to a
/// blocking pool).
///
/// # Example
///
/// ```
/// # use pqc_agility_core::engine::AsyncEngine;
/// # use pqc_agility_core::crypto_core::FieldContext;
/// # async fn example(engine: &AsyncEngine, email: FieldContext, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
/// let protected = engine.protect_field(&email, b"alice@example.com", Some(org_id)).await?;
/// let stored = engine.to_stored(&protected).await?;
/// # Ok(())
/// # }
/// ```
///
/// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
pub struct AsyncEngine {
    service_name: String,
    core: CryptoCore,
    resolver: KeyResolver,
    metadata: Arc<dyn AsyncKeyMetadataRepository>,
    policies: Arc<dyn AsyncFieldPolicyRepository>,
    clock: Arc<dyn Clock>,
    wire: Option<AsyncWirePorts>,
    subjects: Option<AsyncSubjectPorts>,
    subject_cache: Mutex<HashMap<SubjectCacheKey, SubjectCacheEntry>>,
    cache_ttl_ms: u64,
    wire_cache: WireCache,
    events: Arc<dyn EventSink>,
    accept_uncommitted_subject_values: bool,
}

/// `ICryptoAgilityEngine`, blocking form: the same engine driven over blocking ports (each port
/// call completes immediately, so no runtime is involved).
pub struct Engine {
    inner: AsyncEngine,
}

/// Cached counterparty data and wire policies (never the replay store).
struct WireCache {
    /// (holding `org_id`, `partner_org_id`).
    by_partner_org: TtlCache<(String, String), Counterparty>,
    by_id: TtlCache<String, Counterparty>,
    /// (`org_id`, `counterparty_id`, channel).
    policies: TtlCache<(String, Option<String>, &'static str), WireChannelPolicy>,
    /// (`counterparty_id`, `key_label`).
    current_encryption: TtlCache<(String, String), u32>,
    /// (`counterparty_id`, `key_label`, `key_version`).
    encryption: TtlCache<(String, String, u32), Arc<EncryptionKey>>,
    signature: TtlCache<(String, String, u32), Arc<AuthenticationKey>>,
}

impl WireCache {
    fn new(ttl_ms: u64) -> Self {
        Self {
            by_partner_org: TtlCache::new(ttl_ms),
            by_id: TtlCache::new(ttl_ms),
            policies: TtlCache::new(ttl_ms),
            current_encryption: TtlCache::new(ttl_ms),
            encryption: TtlCache::new(ttl_ms),
            signature: TtlCache::new(ttl_ms),
        }
    }
}

/// Ports needed for Mode C (per-data-subject keys), blocking form.
#[derive(Clone)]
pub struct SubjectPorts {
    /// Wrapped subject keys.
    pub keys: Arc<dyn DataSubjectKeyRepository>,
    /// Applies the KEK ([`LocalKeyWrapper`](crate::subject::LocalKeyWrapper) or a KMS adapter).
    pub wrapper: Arc<dyn KeyWrapper>,
}

/// Ports needed for Mode C, asynchronous form.
#[derive(Clone)]
pub struct AsyncSubjectPorts {
    /// Wrapped subject keys.
    pub keys: Arc<dyn AsyncDataSubjectKeyRepository>,
    /// Applies the KEK.
    pub wrapper: Arc<dyn AsyncKeyWrapper>,
}

/// (`org_id`, `data_subject_id`, `key_label`).
type SubjectCacheKey = (Option<String>, String, String);

/// An unwrapped subject key and its identifier.
#[derive(Clone)]
struct SubjectKey {
    id: String,
    key: Arc<KeyHandle>,
}

struct SubjectCacheEntry {
    key: SubjectKey,
    expires_at_ms: u64,
}

/// Ports needed for wire envelopes, blocking form.
#[derive(Clone)]
pub struct WirePorts {
    /// Counterparties and their keys.
    pub counterparties: Arc<dyn CounterpartyRepository>,
    /// Wire channel policies.
    pub policies: Arc<dyn WireChannelPolicyRepository>,
    /// Replay store.
    pub replay: Arc<dyn ReplayGuardStore>,
}

/// Ports needed for wire envelopes, asynchronous form.
#[derive(Clone)]
pub struct AsyncWirePorts {
    /// Counterparties and their keys.
    pub counterparties: Arc<dyn AsyncCounterpartyRepository>,
    /// Wire channel policies.
    pub policies: Arc<dyn AsyncWireChannelPolicyRepository>,
    /// Replay store.
    pub replay: Arc<dyn AsyncReplayGuardStore>,
}

impl AsyncEngine {
    /// Creates the engine. `chain` must have passed the startup capability check.
    pub fn new(
        service_name: &str,
        chain: Arc<ProviderChain>,
        metadata: Arc<dyn AsyncKeyMetadataRepository>,
        secrets: Arc<dyn AsyncSecretKeyStore>,
        policies: Arc<dyn AsyncFieldPolicyRepository>,
        clock: Arc<dyn Clock>,
        key_cache_ttl_seconds: u64,
    ) -> Self {
        let ttl_ms = key_cache_ttl_seconds.saturating_mul(1000);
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
            subjects: None,
            subject_cache: Mutex::new(HashMap::new()),
            cache_ttl_ms: ttl_ms,
            wire_cache: WireCache::new(ttl_ms),
            events: Arc::new(NoopSink),
            accept_uncommitted_subject_values: true,
        }
    }

    /// Whether Mode C values written before the subject key commitment (`DB_FIELD_SUBJECT:v1`)
    /// are still opened (default `true`; the default becomes `false` at 1.0). Turn it off once a
    /// rotation has rewritten every Mode C value (rotation writes `DB_FIELD_SUBJECT:v2`); a `v1`
    /// value then fails with `subject_value_uncommitted`.
    pub fn with_uncommitted_subject_values(mut self, accept: bool) -> Self {
        self.accept_uncommitted_subject_values = accept;
        self
    }

    /// Records security events (failures, and changes of protection state) in `sink`
    /// (Section 9.6). Without a sink, events are discarded.
    pub fn with_events(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.events = sink;
        self
    }

    /// Records the outcome of a public operation: every failure (assigning the correlation
    /// identifier the caller receives) and the success of an audited operation.
    pub(crate) fn note<T>(&self, operation: &'static str, result: CoreResult<T>) -> CoreResult<T> {
        let (outcome, error) = match &result {
            Ok(_) if AUDITED_OPERATIONS.contains(&operation) => (Outcome::Success, None),
            Ok(_) => return result,
            Err(e) => (Outcome::Failure, Some(*e)),
        };
        let now = self.clock.now_epoch_ms();
        let error = error.map(|e| match e.correlation_id() {
            Some(_) => e,
            None => match self.resolver.chain.new_uuid_v7(now) {
                Some(id) => e.with_correlation(&id),
                None => e,
            },
        });
        self.events.record(&SecurityEvent {
            time_ms: now,
            service: self.service_name.clone(),
            operation,
            outcome,
            reason: error.map(|e| e.reason()),
            correlation_id: error.and_then(|e| e.correlation_id()),
        });
        match error {
            Some(e) => Err(e),
            None => result,
        }
    }

    /// Enables Mode C fields and erasure.
    pub fn with_data_subjects(mut self, ports: AsyncSubjectPorts) -> Self {
        self.subjects = Some(ports);
        self
    }

    /// Enables wire envelopes.
    pub fn with_wire(mut self, ports: AsyncWirePorts) -> Self {
        self.wire = Some(ports);
        self
    }

    /// The key resolver (for cache invalidation after rotation or status changes).
    pub fn resolver(&self) -> &KeyResolver {
        &self.resolver
    }

    /// The sans-I/O core (for hosts that drive file sealing and opening with their own I/O).
    pub fn core(&self) -> &CryptoCore {
        &self.core
    }

    fn wire_ports(&self) -> CoreResult<&AsyncWirePorts> {
        self.wire
            .as_ref()
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))
    }

    async fn wire_policy(
        &self,
        org_id: &str,
        counterparty_id: Option<&str>,
        channel: Channel,
        outbound: bool,
    ) -> CoreResult<WireChannelPolicy> {
        let ports = self.wire_ports()?;
        let key = (
            org_id.to_owned(),
            counterparty_id.map(str::to_owned),
            channel.as_str(),
        );
        let now = self.clock.now_epoch_ms();
        let p = match self.wire_cache.policies.get(&key, now) {
            Some(p) => p,
            None => {
                let p = ports
                    .policies
                    .find(Some(org_id), counterparty_id, channel)
                    .await
                    .map_err(store)?
                    .ok_or(CryptoError::new(Reason::PolicyNotFound))?;
                self.wire_cache.policies.insert(key, p.clone(), now);
                p
            }
        };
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

    async fn partner_encryption_key(
        &self,
        cp_id: &str,
        label: &str,
    ) -> CoreResult<Arc<EncryptionKey>> {
        let ports = self.wire_ports()?;
        let now = self.clock.now_epoch_ms();
        let not_found = || CryptoError::new(Reason::KeyNotFound);
        let vkey = (cp_id.to_owned(), label.to_owned());
        let version = match self.wire_cache.current_encryption.get(&vkey, now) {
            Some(v) => v,
            None => {
                let v = ports
                    .counterparties
                    .current_encryption_version(cp_id, label)
                    .await
                    .map_err(store)?
                    .ok_or_else(not_found)?;
                self.wire_cache.current_encryption.insert(vkey, v, now);
                v
            }
        };
        let kkey = (cp_id.to_owned(), label.to_owned(), version);
        if let Some(k) = self.wire_cache.encryption.get(&kkey, now) {
            return Ok(k);
        }
        let rec = ports
            .counterparties
            .encryption_key(cp_id, label, version)
            .await
            .map_err(store)?
            .ok_or_else(not_found)?;
        let k = Arc::new(self.resolver.encryption_from(rec).await?);
        self.wire_cache.encryption.insert(kkey, k.clone(), now);
        Ok(k)
    }

    async fn counterparty_by_id(&self, cp_id: &str) -> CoreResult<Counterparty> {
        let ports = self.wire_ports()?;
        let now = self.clock.now_epoch_ms();
        if let Some(cp) = self.wire_cache.by_id.get(&cp_id.to_owned(), now) {
            return Ok(cp);
        }
        let cp = ports
            .counterparties
            .find(cp_id)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        self.wire_cache
            .by_id
            .insert(cp_id.to_owned(), cp.clone(), now);
        Ok(cp)
    }

    /// Seals an outbound message (Section 9.5) and returns the envelope JSON.
    pub async fn seal_wire(&self, req: &WireSendRequest, payload: &[u8]) -> CoreResult<String> {
        let result = async {
            let policy = self
                .wire_policy(
                    &req.org_id,
                    req.counterparty_id.as_deref(),
                    req.channel,
                    true,
                )
                .await?;
            let signer_binding = self
                .current(Some(&req.org_id), &policy.signer_key_label)
                .await?;
            let signer = self.resolver.cached_authentication(&signer_binding).await?;
            let (receiver_org_id, recipient) = match &req.counterparty_id {
                Some(cp_id) => {
                    let cp = self.counterparty_by_id(cp_id).await?;
                    if !cp.active || cp.org_id.as_deref() != Some(req.org_id.as_str()) {
                        return fail(Reason::KeyStatusNotUsable);
                    }
                    let key = self
                        .partner_encryption_key(cp_id, &policy.recipient_key_label)
                        .await?;
                    (cp.partner_org_id, key)
                }
                None => {
                    let receiver = req
                        .internal_receiver_org_id
                        .clone()
                        .unwrap_or_else(|| req.org_id.clone());
                    let binding = self
                        .current(Some(&receiver), &policy.recipient_key_label)
                        .await?;
                    let key = self.resolver.cached_encryption(&binding).await?;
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
        .await;
        self.note("seal_wire", result)
    }

    /// Opens an inbound envelope in the receiver order of Section 9.5. `message_id` and the new
    /// `sequence` are recorded in the replay store only after verification and decryption succeed.
    pub async fn open_wire(&self, json: &str, rx: &WireReceiveContext) -> CoreResult<WireOpened> {
        let result = async {
            let ports = self.wire_ports()?;
            // Step 1: parse.
            let env = WireEnvelope::parse(json)
                .map_err(|_| CryptoError::new(Reason::EnvelopeMalformed))?;
            let h = &env.header;
            if h.receiver_org_id != rx.org_id || h.channel != rx.channel {
                return fail(Reason::ContextMismatch);
            }
            // Step 3: the sender is a registered counterparty (or this organization, for internal traffic).
            let counterparty = if h.sender_org_id == rx.org_id {
                None
            } else {
                let key = (rx.org_id.clone(), h.sender_org_id.clone());
                let now = self.clock.now_epoch_ms();
                let cp = match self.wire_cache.by_partner_org.get(&key, now) {
                    Some(cp) => cp,
                    None => {
                        let cp = ports
                            .counterparties
                            .find_by_partner_org(Some(&rx.org_id), &h.sender_org_id)
                            .await
                            .map_err(store)?
                            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                        self.wire_cache.by_partner_org.insert(key, cp.clone(), now);
                        cp
                    }
                };
                if !cp.active {
                    return fail(Reason::KeyStatusNotUsable);
                }
                Some(cp)
            };
            let cp_id = counterparty.as_ref().map(|c| c.counterparty_id.as_str());
            let policy = self
                .wire_policy(&rx.org_id, cp_id, rx.channel, false)
                .await?;
            if h.recipient_key_label != policy.recipient_key_label {
                return fail(Reason::BindingMismatch);
            }
            let signer = match cp_id {
                Some(id) => {
                    let key = (
                        id.to_owned(),
                        h.signer_key_label.clone(),
                        h.signer_key_version,
                    );
                    let now = self.clock.now_epoch_ms();
                    match self.wire_cache.signature.get(&key, now) {
                        Some(k) => k,
                        None => {
                            let rec = ports
                                .counterparties
                                .signature_key(id, &h.signer_key_label, h.signer_key_version)
                                .await
                                .map_err(store)?
                                .ok_or(CryptoError::new(Reason::KeyNotFound))?;
                            let k = Arc::new(self.resolver.authentication_from(rec).await?);
                            self.wire_cache.signature.insert(key, k.clone(), now);
                            k
                        }
                    }
                }
                None => {
                    let b = Binding {
                        org_id: Some(h.sender_org_id.clone()),
                        key_label: h.signer_key_label.clone(),
                        key_version: h.signer_key_version,
                    };
                    self.resolver.cached_authentication(&b).await?
                }
            };
            let recipient_binding = Binding {
                org_id: Some(h.receiver_org_id.clone()),
                key_label: h.recipient_key_label.clone(),
                key_version: h.recipient_key_version,
            };
            let recipient = self.resolver.cached_encryption(&recipient_binding).await?;
            // Step 4: replay state.
            let message_id_seen = match &h.message_id {
                Some(id) => ports
                    .replay
                    .seen(&h.sender_org_id, h.channel, id)
                    .await
                    .map_err(store)?,
                None => false,
            };
            let stream = h.stream_id.unwrap_or(0);
            let last_sequence = match &h.session_id {
                Some(session) => ports
                    .replay
                    .last_sequence(&h.sender_org_id, h.channel, session, stream)
                    .await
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
            let opened =
                self.core
                    .open_wire(&ResolvedWireKeys { signer, recipient }, &env, &ctx)?;
            // Step 7: record only after success; a concurrent receiver that accepted the same message
            // first wins.
            if let Some(id) = &h.message_id
                && !ports
                    .replay
                    .record(
                        &h.sender_org_id,
                        h.channel,
                        id,
                        now.saturating_add(window_ms),
                    )
                    .await
                    .map_err(store)?
            {
                return fail(Reason::ReplayDetected);
            }
            if let (Some(session), Some(seq)) = (&h.session_id, h.sequence)
                && !ports
                    .replay
                    .advance_sequence(&h.sender_org_id, h.channel, session, stream, seq)
                    .await
                    .map_err(store)?
            {
                return fail(Reason::SequenceNotIncreasing);
            }
            Ok(opened)
        }
        .await;
        self.note("open_wire", result)
    }

    /// This deployment's public keys for one key version, read from the key metadata only: no
    /// secret is loaded, so a service without access to any private key can publish them.
    pub async fn public_keys(&self, binding: &Binding) -> CoreResult<PublicKeys> {
        let result = async {
            let not_found = || CryptoError::new(Reason::KeyNotFound);
            let metadata = &self.resolver.metadata;
            let enc = metadata
                .encryption_key(binding)
                .await
                .map_err(store)?
                .ok_or_else(not_found)?;
            let sig = metadata
                .signature_key(binding)
                .await
                .map_err(store)?
                .ok_or_else(not_found)?;
            let encryption = match enc.kem_algorithm {
                Some(kem_algorithm) => Some(EncryptionPublicKey {
                    cipher: enc.cipher,
                    kem_algorithm,
                    public_key: enc.public_key.ok_or_else(not_found)?,
                }),
                None => None,
            };
            Ok(PublicKeys {
                binding: binding.clone(),
                encryption,
                signature: sig.public_key.map(|public_key| SignaturePublicKey {
                    algorithm: sig.algorithm,
                    public_key,
                }),
            })
        }
        .await;
        self.note("public_keys", result)
    }

    /// Drops a counterparty's cached record, keys, and policies (after suspension, key
    /// registration or revocation, or a policy change). Without it, changes take effect within the
    /// key-cache lifetime.
    pub fn invalidate_counterparty(&self, counterparty_id: &str) {
        let c = &self.wire_cache;
        c.by_partner_org
            .retain(|_, cp| cp.counterparty_id != counterparty_id);
        c.by_id.remove(&counterparty_id.to_owned());
        c.policies
            .retain(|(_, cp, _), _| cp.as_deref() != Some(counterparty_id));
        c.current_encryption
            .retain(|(cp, _), _| cp != counterparty_id);
        c.encryption.retain(|(cp, _, _), _| cp != counterparty_id);
        c.signature.retain(|(cp, _, _), _| cp != counterparty_id);
    }

    /// Drops every cached counterparty record, partner key, and wire policy.
    pub fn clear_wire_cache(&self) {
        let c = &self.wire_cache;
        c.by_partner_org.clear();
        c.by_id.clear();
        c.policies.clear();
        c.current_encryption.clear();
        c.encryption.clear();
        c.signature.clear();
    }

    async fn policy(&self, table: &str, column: &str) -> CoreResult<FieldPolicy> {
        // A name no database can hold is the caller's error, not an outage of the store.
        if !name_input_ok(table) || !name_input_ok(column) {
            return fail(Reason::InvalidInput);
        }
        let p = self
            .policies
            .find(&self.service_name, table, column)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::PolicyNotFound))?;
        if !p.active {
            return fail(Reason::PolicyNotFound);
        }
        if p.blind_index == BlindIndexMode::Compound {
            let cols = &p.compound_columns;
            let unique = cols
                .iter()
                .enumerate()
                .all(|(i, c)| !cols.iter().skip(i.saturating_add(1)).any(|d| d == c));
            if cols.len() < 2
                || cols.len() > crate::limits::MAX_COMPOUND_COLUMNS
                || !unique
                || !cols.iter().any(|c| c == column)
            {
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
        if values.len() != policy.compound_columns.len()
            || values
                .iter()
                .any(|(_, v)| crate::limits::check_plaintext(v.as_bytes()).is_err())
        {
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

    async fn current(&self, org_id: Option<&str>, key_label: &str) -> CoreResult<Binding> {
        let version = self
            .metadata
            .current_version(org_id, key_label)
            .await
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
    pub async fn protect_field(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let result = async {
            let policy = self.policy(&ctx.table, &ctx.column).await?;
            if policy.blind_index == BlindIndexMode::Compound || policy.data_subject_scope {
                return fail(Reason::PolicyNotSupported);
            }
            let binding = self.current(org_id, &policy.key_label).await?;
            let keys = self.resolver.resolve(&binding).await?;
            let normalized = Self::normalized(&policy, plaintext)?;
            self.core
                .protect_field(&keys, ctx, plaintext, normalized.as_deref())
        }
        .await;
        self.note("protect_field", result)
    }

    /// Protects a field with a compound blind index. `others` holds the values of the other
    /// columns listed in the policy; the field's own value is `plaintext`.
    pub async fn protect_field_compound(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        others: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let result = async {
            let policy = self.policy(&ctx.table, &ctx.column).await?;
            if policy.blind_index != BlindIndexMode::Compound {
                return fail(Reason::PolicyNotSupported);
            }
            let own = std::str::from_utf8(plaintext)
                .map_err(|_| CryptoError::new(Reason::InvalidInput))?;
            let mut values: Vec<(&str, &str)> = vec![(ctx.column.as_str(), own)];
            values.extend_from_slice(others);
            let parts = Self::compound_parts(&policy, &values)?;
            let binding = self.current(org_id, &policy.key_label).await?;
            let keys = self.resolver.resolve(&binding).await?;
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
        .await;
        self.note("protect_field_compound", result)
    }

    /// Compound blind indexes of query values (one per listed column) for every usable key
    /// version, for `_bi IN (...)`.
    pub async fn compound_blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        let result = async {
            let found = self
                .compound_query_indexes(table, column, values, org_id)
                .await?;
            Ok(found.into_iter().map(|(b, _)| b).collect())
        }
        .await;
        self.note("compound_blind_indexes_for_query", result)
    }

    /// [`Self::compound_blind_indexes_for_query`] in stored text form, for a storage binding
    /// lookup.
    pub async fn compound_blind_index_query_values(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        let result = async {
            let found = self
                .compound_query_indexes(table, column, values, org_id)
                .await?;
            Ok(encoded(found))
        }
        .await;
        self.note("compound_blind_index_query_values", result)
    }

    async fn compound_query_indexes(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<(Vec<u8>, TextEncoding)>> {
        let policy = self.policy(table, column).await?;
        if policy.blind_index != BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        let parts = Self::compound_parts(&policy, values)?;
        let borrowed: Vec<(&str, &str)> = parts
            .iter()
            .map(|(c, v)| (c.as_str(), v.as_str()))
            .collect();
        let core = &self.core;
        self.per_version(org_id, &policy.key_label, |keys| {
            core.compound_blind_indexes(keys, table, &borrowed)
        })
        .await
    }

    /// Runs `f` with the blind-index keys of every usable key version of a label and tags the
    /// results with that version's blind-index encoding.
    async fn per_version(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        f: impl Fn(&[BlindIndexKey]) -> CoreResult<Vec<Vec<u8>>> + Send,
    ) -> CoreResult<Vec<(Vec<u8>, TextEncoding)>> {
        let versions = self
            .metadata
            .usable_versions(org_id, key_label)
            .await
            .map_err(store)?;
        let mut out = Vec::new();
        for version in versions {
            let binding = Binding {
                org_id: org_id.map(str::to_owned),
                key_label: key_label.to_owned(),
                key_version: version,
            };
            let keys = self.resolver.resolve_blind_index(&binding).await?;
            let encoding = keys.encoding();
            out.extend(f(keys.keys())?.into_iter().map(|b| (b, encoding)));
        }
        Ok(out)
    }

    /// Opens a field with the key version its stored value names; the value must belong to the
    /// field's key label.
    pub async fn open_field(
        &self,
        ctx: &FieldContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let result = async {
            let policy = self.policy(&ctx.table, &ctx.column).await?;
            if policy.data_subject_scope {
                return fail(Reason::PolicyNotSupported);
            }
            if value.binding.key_label != policy.key_label {
                return fail(Reason::BindingMismatch);
            }
            let keys = self.resolver.resolve_for_open(&value.binding).await?;
            self.core.open_field(&keys, ctx, value)
        }
        .await;
        self.note("open_field", result)
    }

    /// Blind indexes of a query value for every usable key version, for `_bi IN (...)`.
    pub async fn blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        let result = async {
            let found = self.query_indexes(table, column, value, org_id).await?;
            Ok(found.into_iter().map(|(b, _)| b).collect())
        }
        .await;
        self.note("blind_indexes_for_query", result)
    }

    /// [`Self::blind_indexes_for_query`] in stored text form, for a storage binding lookup.
    pub async fn blind_index_query_values(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        let result = async {
            let found = self.query_indexes(table, column, value, org_id).await?;
            Ok(encoded(found))
        }
        .await;
        self.note("blind_index_query_values", result)
    }

    async fn query_indexes(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<(Vec<u8>, TextEncoding)>> {
        crate::limits::check_plaintext(value.as_bytes())?;
        let policy = self.policy(table, column).await?;
        if policy.blind_index == BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        let normalized = Self::normalized(&policy, value.as_bytes())?
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))?;
        let core = &self.core;
        self.per_version(org_id, &policy.key_label, |keys| {
            core.blind_indexes(keys, table, column, &normalized)
        })
        .await
    }

    /// Rotates one batch of a field (Section 11 step 3): reads values still under an older key
    /// version from `source` (normally a read replica), verifies and decrypts each, re-protects it
    /// under the target version (re-encrypt, re-sign, recompute the blind index), checks that the
    /// new value opens to the same plaintext, and writes it to `target` (normally the separate
    /// target database). Values that fail are reported and left unchanged. Compound blind-index
    /// fields are not supported here (their index needs the other columns' plaintexts).
    pub async fn rotate_batch(
        &self,
        source: &dyn AsyncRotationSource,
        target: &dyn AsyncStorageBinding,
        batch: &RotationBatch,
    ) -> CoreResult<RotationProgress> {
        let result = async {
            if !batch_input_ok(batch) {
                return fail(Reason::InvalidInput);
            }
            let policy = self.policy(&batch.table, &batch.column).await?;
            if policy.blind_index == BlindIndexMode::Compound {
                return fail(Reason::PolicyNotSupported);
            }
            let org_id = batch.org_id.as_deref();
            let current = self.current(org_id, &policy.key_label).await?;
            if current.key_version != batch.target_version {
                return fail(Reason::BindingMismatch);
            }
            let rows = source
                .scan_for_rotation(
                    &batch.table,
                    &batch.column,
                    org_id,
                    &policy.key_label,
                    batch.target_version,
                    batch.after.as_deref(),
                    batch.limit,
                )
                .await
                .map_err(store)?;
            let mut progress = RotationProgress {
                rotated: 0,
                failed: Vec::new(),
                next_after: rows.last().map(|r| r.record_pk.clone()),
                done: rows.len() < usize::try_from(batch.limit).unwrap_or(usize::MAX),
            };
            for row in rows {
                let ctx = FieldContext {
                    table: batch.table.clone(),
                    column: batch.column.clone(),
                    record_pk: row.record_pk.clone(),
                    row_version: row.value.row_version,
                };
                match self.rotate_one(&ctx, &policy, &row, org_id).await {
                    Ok(value) => {
                        target
                            .write(&ctx, &value, row.data_subject_id.as_deref())
                            .await
                            .map_err(store)?;
                        progress.rotated = progress.rotated.saturating_add(1);
                    }
                    Err(e) => progress.failed.push((row.record_pk, e.reason())),
                }
            }
            Ok(progress)
        }
        .await;
        self.note("rotate_batch", result)
    }

    async fn rotate_one(
        &self,
        ctx: &FieldContext,
        policy: &FieldPolicy,
        row: &RotationRow,
        org_id: Option<&str>,
    ) -> CoreResult<StoredValue> {
        let old = self.from_stored(&row.value).await?;
        let mut new = if policy.data_subject_scope {
            let subject = row
                .data_subject_id
                .as_deref()
                .ok_or(CryptoError::new(Reason::InvalidInput))?;
            let plain = self.open_subject_field(ctx, &old, subject).await?;
            let new = self
                .protect_subject_field(ctx, &plain, subject, org_id)
                .await?;
            if *self.open_subject_field(ctx, &new, subject).await? != *plain {
                return fail(Reason::DecryptionFailed);
            }
            new
        } else {
            let plain = self.open_field(ctx, &old).await?;
            let new = self.protect_field(ctx, &plain, org_id).await?;
            if *self.open_field(ctx, &new).await? != *plain {
                return fail(Reason::DecryptionFailed);
            }
            new
        };
        // A blind index cleared on erasure (Section 9.8) stays cleared.
        if old.blind_index.is_none() {
            new.blind_index = None;
        }
        self.to_stored(&new).await
    }

    /// Validates one batch of a rotated field before cutover (Section 11 step 4). For each source
    /// value, the target's value must be under the target version, verify, open to the same
    /// plaintext (SHA-256 digests compared in memory), and, for standalone blind indexes, both
    /// sides' stored indexes must be among the indexes a lookup for that plaintext uses (a cleared
    /// index must stay cleared). Source values that cannot be opened are reported separately.
    pub async fn validate_batch(
        &self,
        source: &dyn AsyncRotationSource,
        target: &dyn AsyncStorageBinding,
        batch: &RotationBatch,
    ) -> CoreResult<ValidationReport> {
        let result = async {
            if !batch_input_ok(batch) {
                return fail(Reason::InvalidInput);
            }
            let policy = self.policy(&batch.table, &batch.column).await?;
            let org_id = batch.org_id.as_deref();
            let rows = source
                .scan_for_rotation(
                    &batch.table,
                    &batch.column,
                    org_id,
                    &policy.key_label,
                    u32::MAX,
                    batch.after.as_deref(),
                    batch.limit,
                )
                .await
                .map_err(store)?;
            let mut report = ValidationReport {
                blind_index_checked: policy.blind_index == BlindIndexMode::Standalone,
                next_after: rows.last().map(|r| r.record_pk.clone()),
                done: rows.len() < usize::try_from(batch.limit).unwrap_or(usize::MAX),
                ..ValidationReport::default()
            };
            for row in rows {
                report.source_values = report.source_values.saturating_add(1);
                let pk = row.record_pk.clone();
                let source_ctx = FieldContext {
                    table: batch.table.clone(),
                    column: batch.column.clone(),
                    record_pk: row.record_pk.clone(),
                    row_version: row.value.row_version,
                };
                let source_plain = match self
                    .open_any(
                        &source_ctx,
                        &policy,
                        &row.value,
                        row.data_subject_id.as_deref(),
                    )
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        report.unreadable_at_source.push((pk, e.reason()));
                        continue;
                    }
                };
                report.compared = report.compared.saturating_add(1);
                let found = target.read(&source_ctx).await.map_err(store)?;
                let Some(value) = found.filter(|v| v.binding.key_version == batch.target_version)
                else {
                    report.not_rotated.push(pk);
                    continue;
                };
                let target_ctx = FieldContext {
                    row_version: value.row_version,
                    ..source_ctx
                };
                let Ok(target_plain) = self
                    .open_any(&target_ctx, &policy, &value, row.data_subject_id.as_deref())
                    .await
                else {
                    report.signature_failures.push(pk);
                    continue;
                };
                report.verified = report.verified.saturating_add(1);
                if Sha256::digest(&*source_plain) != Sha256::digest(&*target_plain) {
                    report.plaintext_mismatches.push(pk);
                    continue;
                }
                if report.blind_index_checked {
                    let normalized = Self::normalized(&policy, &source_plain)?
                        .ok_or(CryptoError::new(Reason::PolicyNotSupported))?;
                    let core = &self.core;
                    let (table, column) = (&batch.table, &batch.column);
                    let lookup = encoded(
                        self.per_version(org_id, &policy.key_label, |keys| {
                            core.blind_indexes(keys, table, column, &normalized)
                        })
                        .await?,
                    );
                    let consistent = match (&row.value.blind_index, &value.blind_index) {
                        (None, None) => true,
                        (Some(s), Some(t)) => lookup.contains(s) && lookup.contains(t),
                        _ => false,
                    };
                    if !consistent {
                        report.blind_index_mismatches.push(pk);
                    }
                }
            }
            Ok(report)
        }
        .await;
        self.note("validate_batch", result)
    }

    /// Counts the values of a field on one side (all key versions), for the row-count check.
    pub async fn count_values(
        &self,
        side: &dyn AsyncRotationSource,
        table: &str,
        column: &str,
        org_id: Option<&str>,
    ) -> CoreResult<u64> {
        let result = async {
            let policy = self.policy(table, column).await?;
            let mut after: Option<RecordPk> = None;
            let mut count: u64 = 0;
            loop {
                let rows = side
                    .scan_for_rotation(
                        table,
                        column,
                        org_id,
                        &policy.key_label,
                        u32::MAX,
                        after.as_deref(),
                        MAX_ROTATION_BATCH,
                    )
                    .await
                    .map_err(store)?;
                count = count.saturating_add(u64::try_from(rows.len()).unwrap_or(u64::MAX));
                if rows.len() < usize::try_from(MAX_ROTATION_BATCH).unwrap_or(usize::MAX) {
                    return Ok(count);
                }
                after = rows.last().map(|r| r.record_pk.clone());
            }
        }
        .await;
        self.note("count_values", result)
    }

    /// Counts one page of a Mode C field's values by stored format: with the subject key
    /// commitment (`DB_FIELD_SUBJECT:v2`) or without it (`v1`, written by `0.1.0-beta.4` and
    /// earlier). Before setting `subject_values.accept_v1` to false, page through each Mode C
    /// column until `done`: `uncommitted` must add up to 0. Only signatures are checked: no
    /// subject key is unwrapped and nothing is decrypted. A field without data subject scope
    /// fails with `policy_not_supported`.
    #[allow(clippy::too_many_arguments)]
    pub async fn count_subject_values(
        &self,
        source: &dyn AsyncRotationSource,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        after: Option<&[String]>,
        limit: u32,
    ) -> CoreResult<SubjectValueCount> {
        let result = async {
            let input = RotationBatch {
                table: table.to_owned(),
                column: column.to_owned(),
                org_id: org_id.map(str::to_owned),
                target_version: 0,
                after: after.map(<[String]>::to_vec),
                limit,
            };
            if !batch_input_ok(&input) {
                return fail(Reason::InvalidInput);
            }
            let policy = self.policy(table, column).await?;
            if !policy.data_subject_scope || policy.blind_index == BlindIndexMode::Compound {
                return fail(Reason::PolicyNotSupported);
            }
            let rows = source
                .scan_for_rotation(
                    table,
                    column,
                    org_id,
                    &policy.key_label,
                    u32::MAX,
                    after,
                    limit,
                )
                .await
                .map_err(store)?;
            let mut count = SubjectValueCount {
                next_after: rows.last().map(|r| r.record_pk.clone()),
                done: rows.len() < usize::try_from(limit).unwrap_or(usize::MAX),
                ..SubjectValueCount::default()
            };
            for row in rows {
                let ctx = FieldContext {
                    table: table.to_owned(),
                    column: column.to_owned(),
                    record_pk: row.record_pk.clone(),
                    row_version: row.value.row_version,
                };
                let checked = async {
                    let subject = row
                        .data_subject_id
                        .as_deref()
                        .filter(|s| crate::ids::is_canonical_uuid(s))
                        .ok_or(CryptoError::new(Reason::InvalidInput))?;
                    let value = self.from_stored(&row.value).await?;
                    let (.., verified) = self
                        .verify_subject_value(&policy, &ctx, &value, subject)
                        .await?;
                    Ok::<bool, CryptoError>(verified.is_committed())
                }
                .await;
                match checked {
                    Ok(true) => count.committed = count.committed.saturating_add(1),
                    Ok(false) => count.uncommitted = count.uncommitted.saturating_add(1),
                    Err(e) => count.unverifiable.push((row.record_pk, e.reason())),
                }
            }
            Ok(count)
        }
        .await;
        self.note("count_subject_values", result)
    }

    async fn open_any(
        &self,
        ctx: &FieldContext,
        policy: &FieldPolicy,
        stored: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let value = self.from_stored(stored).await?;
        if policy.data_subject_scope {
            let subject = data_subject_id.ok_or(CryptoError::new(Reason::InvalidInput))?;
            self.open_subject_field(ctx, &value, subject).await
        } else {
            self.open_field(ctx, &value).await
        }
    }

    /// The stored text form of a protected value, in its key version's encodings (Section 10).
    pub async fn to_stored(&self, value: &ProtectedValue) -> CoreResult<StoredValue> {
        let result = async {
            let e = self.resolver.encodings(&value.binding).await?;
            Ok(StoredValue {
                binding: value.binding.clone(),
                ciphertext: e.value.encode(&value.stored_ciphertext),
                signature: e.signature.encode(&value.signature),
                blind_index: value
                    .blind_index
                    .as_deref()
                    .map(|b| e.blind_index.encode(b)),
                row_version: value.row_version,
            })
        }
        .await;
        self.note("to_stored", result)
    }

    /// Decodes a stored value; text that is not valid in its key version's encodings fails
    /// closed.
    pub async fn from_stored(&self, value: &StoredValue) -> CoreResult<ProtectedValue> {
        let result = async {
            use crate::limits::{MAX_BLIND_INDEX, MAX_SIGNATURE, MAX_STORED_VALUE, check_encoded};
            check_encoded(&value.ciphertext, MAX_STORED_VALUE)?;
            check_encoded(&value.signature, MAX_SIGNATURE)?;
            if let Some(b) = &value.blind_index {
                check_encoded(b, MAX_BLIND_INDEX)?;
            }
            let e = self.resolver.encodings(&value.binding).await?;
            let bad = || CryptoError::new(Reason::ValueMalformed);
            let blind_index = match &value.blind_index {
                Some(b) => Some(e.blind_index.decode(b).ok_or_else(bad)?),
                None => None,
            };
            Ok(ProtectedValue {
                binding: value.binding.clone(),
                stored_ciphertext: e.value.decode(&value.ciphertext).ok_or_else(bad)?,
                signature: e.signature.decode(&value.signature).ok_or_else(bad)?,
                blind_index,
                row_version: value.row_version,
            })
        }
        .await;
        self.note("from_stored", result)
    }

    /// Protects a log field with the current version of a logging-purpose key label.
    pub async fn protect_log_field(
        &self,
        ctx: &LogContext,
        plaintext: &[u8],
        key_label: &str,
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let result = async {
            let binding = self.current(org_id, key_label).await?;
            let keys = self.resolver.resolve(&binding).await?;
            self.core.protect_log_field(&keys, ctx, plaintext)
        }
        .await;
        self.note("protect_log_field", result)
    }

    /// Opens a log field with the key version its stored value names.
    pub async fn open_log_field(
        &self,
        ctx: &LogContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let result = async {
            let keys = self.resolver.resolve_for_open(&value.binding).await?;
            self.core.open_log_field(&keys, ctx, value)
        }
        .await;
        self.note("open_log_field", result)
    }

    /// Keys and a new UUIDv7 `file_id` for sealing a file under the current version of
    /// `key_label`; drive [`CryptoCore::seal_file`] with the host's own I/O.
    pub async fn file_keys_for_write(
        &self,
        key_label: &str,
        org_id: Option<&str>,
    ) -> CoreResult<(Arc<ResolvedFieldKeys>, String)> {
        let result = async {
            let binding = self.current(org_id, key_label).await?;
            let keys = self.resolver.resolve(&binding).await?;
            Ok((keys, self.new_uuid_v7()?))
        }
        .await;
        self.note("file_keys_for_write", result)
    }

    /// Keys for opening a file from its prefix (`"PQCF"`, length, header); the header's key label
    /// must equal `key_label`. Drive [`CryptoCore::open_file`] with the host's own I/O.
    pub async fn file_keys_for_read(
        &self,
        prefix: &[u8],
        key_label: &str,
    ) -> CoreResult<Arc<ResolvedFieldKeys>> {
        let result = async {
            let header = crate::files::parse_prefix(prefix)?;
            if header.binding.key_label != key_label {
                return fail(Reason::BindingMismatch);
            }
            self.resolver.resolve_for_open(&header.binding).await
        }
        .await;
        self.note("file_keys_for_read", result)
    }

    fn new_uuid_v7(&self) -> CoreResult<String> {
        self.resolver
            .chain
            .new_uuid_v7(self.clock.now_epoch_ms())
            .ok_or(CryptoError::new(Reason::ProviderFailure))
    }

    // ------------------------------------------------------------------------- Mode C

    fn subject_ports(&self) -> CoreResult<&AsyncSubjectPorts> {
        self.subjects
            .as_ref()
            .ok_or(CryptoError::new(Reason::PolicyNotSupported))
    }

    async fn subject_policy(
        &self,
        ctx: &FieldContext,
        data_subject_id: &str,
    ) -> CoreResult<FieldPolicy> {
        let policy = self.policy(&ctx.table, &ctx.column).await?;
        if !policy.data_subject_scope || policy.blind_index == BlindIndexMode::Compound {
            return fail(Reason::PolicyNotSupported);
        }
        if !crate::ids::is_canonical_uuid(data_subject_id) {
            return fail(Reason::InvalidInput);
        }
        Ok(policy)
    }

    fn subject_cache(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<SubjectCacheKey, SubjectCacheEntry>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.subject_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn cached_subject_key(&self, k: &SubjectCacheKey) -> Option<SubjectKey> {
        let now = self.clock.now_epoch_ms();
        self.subject_cache()
            .get(k)
            .filter(|e| now < e.expires_at_ms)
            .map(|e| e.key.clone())
    }

    fn cache_subject_key(&self, k: SubjectCacheKey, key: SubjectKey) {
        let expires_at_ms = self.clock.now_epoch_ms().saturating_add(self.cache_ttl_ms);
        self.subject_cache()
            .insert(k, SubjectCacheEntry { key, expires_at_ms });
    }

    /// The KEK reference of a purpose key version, if the version may be used for `write` or read.
    async fn kek_ref(&self, binding: &Binding, write: bool) -> CoreResult<String> {
        let rec = self
            .metadata
            .encryption_key(binding)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        if rec.kem_algorithm.is_some() {
            return fail(Reason::PolicyNotSupported);
        }
        let usable = if write {
            rec.status.can_write()
        } else {
            rec.status.can_read()
        };
        if !usable {
            return fail(Reason::KeyStatusNotUsable);
        }
        rec.subject_kek_ref
            .ok_or(CryptoError::new(Reason::KeyNotFound))
    }

    async fn unwrap_subject_key(
        &self,
        rec: &WrappedSubjectKey,
        cipher: &str,
    ) -> CoreResult<KeyHandle> {
        let ports = self.subject_ports()?;
        if rec.wrap_algorithm != ports.wrapper.algorithm() {
            return fail(Reason::AlgorithmMismatch);
        }
        let binding = Binding {
            org_id: rec.org_id.clone(),
            key_label: rec.key_label.clone(),
            key_version: rec.wrapping_key_version,
        };
        let kek_ref = self.kek_ref(&binding, false).await?;
        ports
            .wrapper
            .unwrap(
                KekBinding {
                    binding: &binding,
                    kek_ref: &kek_ref,
                },
                &rec.wrapped_key,
                cipher,
            )
            .await
    }

    /// The subject's key from the cache, or its record (unwrapped later, after verification). An
    /// erased subject has no record (`KeyNotFound`).
    async fn subject_key_source(
        &self,
        k: &SubjectCacheKey,
    ) -> CoreResult<Result<SubjectKey, WrappedSubjectKey>> {
        if let Some(key) = self.cached_subject_key(k) {
            return Ok(Ok(key));
        }
        let rec = self
            .subject_ports()?
            .keys
            .find(k.0.as_deref(), &k.1, &k.2)
            .await
            .map_err(store)?
            .ok_or(CryptoError::new(Reason::KeyNotFound))?;
        Ok(Err(rec))
    }

    async fn unwrap_and_cache(
        &self,
        k: &SubjectCacheKey,
        rec: &WrappedSubjectKey,
        cipher: &str,
    ) -> CoreResult<SubjectKey> {
        let key = SubjectKey {
            id: rec.subject_key_id.clone(),
            key: Arc::new(self.unwrap_subject_key(rec, cipher).await?),
        };
        self.cache_subject_key(k.clone(), key.clone());
        Ok(key)
    }

    /// The subject's key for writing; generated and wrapped under the current version's KEK on the
    /// subject's first write.
    async fn subject_key_for_write(
        &self,
        current: &Binding,
        data_subject_id: &str,
        cipher: &str,
    ) -> CoreResult<SubjectKey> {
        let k: SubjectCacheKey = (
            current.org_id.clone(),
            data_subject_id.to_owned(),
            current.key_label.clone(),
        );
        match self.subject_key_source(&k).await {
            Ok(Ok(key)) => return Ok(key),
            Ok(Err(rec)) => return self.unwrap_and_cache(&k, &rec, cipher).await,
            Err(e) if e.reason() == Reason::KeyNotFound => {}
            Err(e) => return Err(e),
        }
        let ports = self.subject_ports()?;
        // An erased identifier gets no new key until the application reinstates it.
        if ports
            .keys
            .is_tombstoned(
                current.org_id.as_deref(),
                data_subject_id,
                &current.key_label,
            )
            .await
            .map_err(store)?
        {
            return fail(Reason::SubjectErased);
        }
        let kek_ref = self.kek_ref(current, true).await?;
        let provider = match self.resolver.chain.resolve(cipher)? {
            Resolution::Direct(i) => self
                .resolver
                .chain
                .provider(i)
                .ok_or(CryptoError::new(Reason::ProviderUnavailable))?,
            Resolution::Composed { .. } => return fail(Reason::AlgorithmMismatch),
        };
        let generated = provider.generate_key(cipher)?;
        let subject_key_id = self.new_uuid_v7()?;
        let wrapped_key = ports
            .wrapper
            .wrap(
                KekBinding {
                    binding: current,
                    kek_ref: &kek_ref,
                },
                &generated.handle,
            )
            .await?;
        let record = WrappedSubjectKey {
            subject_key_id: subject_key_id.clone(),
            org_id: current.org_id.clone(),
            data_subject_id: data_subject_id.to_owned(),
            key_label: current.key_label.clone(),
            wrapping_key_version: current.key_version,
            wrap_algorithm: ports.wrapper.algorithm().to_owned(),
            wrapped_key,
            legal_hold: false,
            legal_hold_reason: None,
            erasure_deferred: false,
        };
        let inserted = ports.keys.insert(&record).await.map_err(store)?;
        if !inserted {
            // A concurrent writer created the subject's key first; use that one.
            return match self.subject_key_source(&k).await? {
                Ok(key) => Ok(key),
                Err(rec) => self.unwrap_and_cache(&k, &rec, cipher).await,
            };
        }
        let key = SubjectKey {
            id: subject_key_id,
            key: Arc::new(generated.handle),
        };
        self.cache_subject_key(k, key.clone());
        Ok(key)
    }

    /// Protects a Mode C field (`key_scope = 'data_subject'`) with the data subject's key.
    pub async fn protect_subject_field(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        data_subject_id: &str,
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        let result = async {
            let policy = self.subject_policy(ctx, data_subject_id).await?;
            let binding = self.current(org_id, &policy.key_label).await?;
            let keys = self.resolver.resolve(&binding).await?;
            let subject = self
                .subject_key_for_write(&binding, data_subject_id, &keys.encryption.cipher)
                .await?;
            let normalized = Self::normalized(&policy, plaintext)?;
            let r = SubjectKeyRef {
                data_subject_id,
                subject_key_id: &subject.id,
            };
            self.core.protect_subject_field(
                &keys,
                &subject.key,
                r,
                ctx,
                plaintext,
                normalized.as_deref(),
            )
        }
        .await;
        self.note("protect_subject_field", result)
    }

    /// Opens a Mode C field: verifies first (the input binds the subject and subject key
    /// identifiers), then unwraps the subject key and decrypts.
    pub async fn open_subject_field(
        &self,
        ctx: &FieldContext,
        value: &ProtectedValue,
        data_subject_id: &str,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let result = async {
            let policy = self.subject_policy(ctx, data_subject_id).await?;
            // Verify first; only then obtain (unwrap) the subject key.
            let (keys, k, source, verified) = self
                .verify_subject_value(&policy, ctx, value, data_subject_id)
                .await?;
            if !verified.is_committed() && !self.accept_uncommitted_subject_values {
                return fail(Reason::SubjectValueUncommitted);
            }
            let key = match source {
                Ok(key) => key.key,
                Err(rec) => {
                    self.unwrap_and_cache(&k, &rec, &keys.encryption.cipher)
                        .await?
                        .key
                }
            };
            self.core
                .decrypt_verified_subject_field(&keys, verified, &key)
        }
        .await;
        self.note("open_subject_field", result)
    }

    /// Verifies a Mode C value against its data subject's key record, without unwrapping the
    /// subject key: the input binds the subject and subject key identifiers.
    async fn verify_subject_value(
        &self,
        policy: &FieldPolicy,
        ctx: &FieldContext,
        value: &ProtectedValue,
        data_subject_id: &str,
    ) -> CoreResult<(
        Arc<ResolvedFieldKeys>,
        SubjectCacheKey,
        Result<SubjectKey, WrappedSubjectKey>,
        crate::crypto_core::VerifiedSubjectField,
    )> {
        if value.binding.key_label != policy.key_label {
            return fail(Reason::BindingMismatch);
        }
        let keys = self.resolver.resolve_for_open(&value.binding).await?;
        let k: SubjectCacheKey = (
            value.binding.org_id.clone(),
            data_subject_id.to_owned(),
            policy.key_label.clone(),
        );
        let source = self.subject_key_source(&k).await?;
        let subject_key_id = match &source {
            Ok(key) => key.id.clone(),
            Err(rec) => rec.subject_key_id.clone(),
        };
        let r = SubjectKeyRef {
            data_subject_id,
            subject_key_id: &subject_key_id,
        };
        let verified = self.core.verify_subject_field(&keys, r, ctx, value)?;
        Ok((keys, k, source, verified))
    }

    /// Places a legal hold on a data subject's keys (e.g., KYC or AML retention). The reason must
    /// not contain personal data.
    pub async fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
    ) -> CoreResult<u64> {
        let result = async {
            if reason.trim().is_empty() || !crate::ids::is_canonical_uuid(data_subject_id) {
                return fail(Reason::InvalidInput);
            }
            self.subject_ports()?
                .keys
                .set_legal_hold(org_id, data_subject_id, Some(reason))
                .await
                .map_err(store)
        }
        .await;
        self.note("set_legal_hold", result)
    }

    /// Releases a legal hold. A deferred erasure runs when
    /// [`erase_data_subject`](Self::erase_data_subject) is called again.
    pub async fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> CoreResult<u64> {
        let result = async {
            self.subject_ports()?
                .keys
                .set_legal_hold(org_id, data_subject_id, None)
                .await
                .map_err(store)
        }
        .await;
        self.note("release_legal_hold", result)
    }

    /// Erases a data subject (Section 9.8): deletes the wrapped subject keys, writes a tombstone per
    /// label, and evicts the keys from this engine's cache, or defers while a legal hold applies.
    /// Other processes drop cached keys within the key-cache lifetime. Retention constraints are
    /// not consulted here; deployments with retention use the erasure service, which applies them
    /// per label.
    pub async fn erase_data_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> CoreResult<ErasureOutcome> {
        let result = async {
            if !crate::ids::is_canonical_uuid(data_subject_id) {
                return fail(Reason::InvalidInput);
            }
            let ports = self.subject_ports()?;
            let keys = ports
                .keys
                .find_for_subject(org_id, data_subject_id)
                .await
                .map_err(store)?;
            if keys.iter().any(|k| k.legal_hold) {
                ports
                    .keys
                    .mark_erasure_deferred(org_id, data_subject_id)
                    .await
                    .map_err(store)?;
                return Ok(ErasureOutcome::DeferredLegalHold);
            }
            let deleted = ports
                .keys
                .delete(org_id, data_subject_id, None)
                .await
                .map_err(store)?;
            for label in keys.iter().map(|k| k.key_label.as_str()) {
                let id = self.new_uuid_v7()?;
                ports
                    .keys
                    .tombstone(org_id, data_subject_id, label, &id)
                    .await
                    .map_err(store)?;
            }
            self.subject_cache()
                .retain(|(o, s, _), _| !(o.as_deref() == org_id && s == data_subject_id));
            Ok(ErasureOutcome::Executed { deleted })
        }
        .await;
        self.note("erase_data_subject", result)
    }

    /// Lifts the erasure tombstone of a label so the identifier can receive a new subject key (an
    /// explicit application decision, e.g. a returning customer keeping the same identifier).
    pub async fn reinstate_data_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> CoreResult<u64> {
        let result = async {
            self.subject_ports()?
                .keys
                .reinstate(org_id, data_subject_id, key_label)
                .await
                .map_err(store)
        }
        .await;
        self.note("reinstate_data_subject", result)
    }

    /// Re-wraps up to `limit` subject keys of a label under the current version's KEK after
    /// rotation (the bulk data is not re-encrypted). Returns the number re-wrapped; call until 0.
    pub async fn rewrap_subject_keys(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        limit: u32,
    ) -> CoreResult<u64> {
        let result = async {
            let ports = self.subject_ports()?;
            let current = self.current(org_id, key_label).await?;
            let cipher = self
                .metadata
                .encryption_key(&current)
                .await
                .map_err(store)?
                .ok_or(CryptoError::new(Reason::KeyNotFound))?
                .cipher;
            let kek_ref = self.kek_ref(&current, true).await?;
            let mut done: u64 = 0;
            for rec in ports
                .keys
                .find_stale(org_id, key_label, current.key_version, limit)
                .await
                .map_err(store)?
            {
                let key = self.unwrap_subject_key(&rec, &cipher).await?;
                let wrapped = ports
                    .wrapper
                    .wrap(
                        KekBinding {
                            binding: &current,
                            kek_ref: &kek_ref,
                        },
                        &key,
                    )
                    .await?;
                let ok = ports
                    .keys
                    .rewrap(
                        org_id,
                        &rec.data_subject_id,
                        key_label,
                        rec.wrapping_key_version,
                        current.key_version,
                        &wrapped,
                    )
                    .await
                    .map_err(store)?;
                if ok {
                    done = done.saturating_add(1);
                }
            }
            Ok(done)
        }
        .await;
        self.note("rewrap_subject_keys", result)
    }
}

// ----------------------------------------------------------------------------- blocking form

impl Engine {
    /// Creates the engine over blocking ports. `chain` must have passed the startup capability
    /// check.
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
            inner: AsyncEngine::new(
                service_name,
                chain,
                Arc::new(Inline(metadata)),
                Arc::new(Inline(secrets)),
                Arc::new(Inline(policies)),
                clock,
                key_cache_ttl_seconds,
            ),
        }
    }

    /// See [`AsyncEngine::with_events`].
    pub fn with_events(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.inner = self.inner.with_events(sink);
        self
    }

    /// See [`AsyncEngine::with_uncommitted_subject_values`].
    pub fn with_uncommitted_subject_values(mut self, accept: bool) -> Self {
        self.inner = self.inner.with_uncommitted_subject_values(accept);
        self
    }

    /// Enables Mode C fields and erasure.
    pub fn with_data_subjects(mut self, ports: SubjectPorts) -> Self {
        self.inner = self.inner.with_data_subjects(AsyncSubjectPorts {
            keys: Arc::new(Inline(ports.keys)),
            wrapper: Arc::new(Inline(ports.wrapper)),
        });
        self
    }

    /// Enables wire envelopes.
    pub fn with_wire(mut self, ports: WirePorts) -> Self {
        self.inner = self.inner.with_wire(AsyncWirePorts {
            counterparties: Arc::new(Inline(ports.counterparties)),
            policies: Arc::new(Inline(ports.policies)),
            replay: Arc::new(Inline(ports.replay)),
        });
        self
    }

    /// The key resolver (for cache invalidation after rotation or status changes).
    pub fn resolver(&self) -> &KeyResolver {
        &self.inner.resolver
    }

    /// Resolves the keys of one binding (blocking form of [`KeyResolver::resolve`]).
    pub fn resolve_keys(&self, binding: &Binding) -> CoreResult<Arc<ResolvedFieldKeys>> {
        block_on(self.inner.resolver.resolve_for_open(binding))
    }

    /// Seals an outbound message (Section 9.5) and returns the envelope JSON.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::engine::WireSendRequest;
    /// # use pqc_agility_core::wire::Channel;
    /// # fn example(engine: &Engine, sender_org_id: &str, counterparty_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let envelope = engine.seal_wire(
    ///     &WireSendRequest {
    ///         channel: Channel::B2b,
    ///         org_id: sender_org_id.into(),
    ///         counterparty_id: Some(counterparty_id.into()), // the registered receiver
    ///         internal_receiver_org_id: None,
    ///         message_id: None, // generated
    ///         endpoint: Some("POST /v1/payments".into()),
    ///         session_id: None,
    ///         stream_id: None,
    ///         sequence: None,
    ///     },
    ///     br#"{"amount":"10.00","currency":"EUR"}"#,
    /// )?;
    /// // `envelope` is JSON: send it as the request body.
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Messages between organizations](https://pqcagility.dev/docs/guides/messages/).
    pub fn seal_wire(&self, req: &WireSendRequest, payload: &[u8]) -> CoreResult<String> {
        block_on(self.inner.seal_wire(req, payload))
    }

    /// Opens an inbound envelope (Section 9.5); see [`AsyncEngine::open_wire`].
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::engine::WireReceiveContext;
    /// # use pqc_agility_core::wire::Channel;
    /// # fn example(engine: &Engine, envelope: String, receiver_org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let opened = engine.open_wire(
    ///     &envelope,
    ///     &WireReceiveContext {
    ///         channel: Channel::B2b,
    ///         org_id: receiver_org_id.into(),
    ///         endpoint: Some("POST /v1/payments".into()), // where it arrived
    ///     },
    /// )?;
    /// // Signature, endpoint, and replay checked before decryption.
    /// println!("from {}: {} bytes", opened.sender_org_id, opened.payload.len());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Messages between organizations](https://pqcagility.dev/docs/guides/messages/).
    pub fn open_wire(&self, json: &str, rx: &WireReceiveContext) -> CoreResult<WireOpened> {
        block_on(self.inner.open_wire(json, rx))
    }

    /// See [`AsyncEngine::public_keys`].
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::crypto_core::Binding;
    /// # fn example(engine: &Engine, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Read from the key metadata only: a service without any private key can publish them.
    /// let keys = engine.public_keys(&Binding {
    ///     org_id: Some(org_id.into()),
    ///     key_label: "payments-in".into(),
    ///     key_version: 1,
    /// })?;
    /// if let Some(encryption) = keys.encryption {
    ///     println!("{}: {} bytes", encryption.kem_algorithm, encryption.public_key.len());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Messages between organizations](https://pqcagility.dev/docs/guides/messages/).
    pub fn public_keys(&self, binding: &Binding) -> CoreResult<PublicKeys> {
        block_on(self.inner.public_keys(binding))
    }

    /// See [`AsyncEngine::invalidate_counterparty`].
    pub fn invalidate_counterparty(&self, counterparty_id: &str) {
        self.inner.invalidate_counterparty(counterparty_id);
    }

    /// See [`AsyncEngine::clear_wire_cache`].
    pub fn clear_wire_cache(&self) {
        self.inner.clear_wire_cache();
    }

    /// Protects a field with the current key version of its policy's label.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::crypto_core::FieldContext;
    /// # fn example(engine: &Engine) -> Result<(), Box<dyn std::error::Error>> {
    /// let org_id = "0190f1a2-0000-7000-8000-00000000000a"; // the tenant
    /// let email = FieldContext {
    ///     table: "customers".into(),
    ///     column: "email".into(),
    ///     record_pk: vec!["0190f1a2-0000-7000-8000-0000000000c1".into()], // the row's primary key
    ///     row_version: None,
    /// };
    /// let protected = engine.protect_field(&email, b"alice@example.com", Some(org_id))?;
    /// // Text for the row's columns: ciphertext, signature or MAC, blind index, key label and version.
    /// let stored = engine.to_stored(&protected)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn protect_field(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        block_on(self.inner.protect_field(ctx, plaintext, org_id))
    }

    /// See [`AsyncEngine::protect_field_compound`].
    pub fn protect_field_compound(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        others: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        block_on(
            self.inner
                .protect_field_compound(ctx, plaintext, others, org_id),
        )
    }

    /// See [`AsyncEngine::compound_blind_indexes_for_query`].
    pub fn compound_blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        block_on(
            self.inner
                .compound_blind_indexes_for_query(table, column, values, org_id),
        )
    }

    /// See [`AsyncEngine::open_field`].
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::crypto_core::FieldContext;
    /// # use pqc_agility_core::storage::StoredValue;
    /// # fn example(engine: &Engine, email: FieldContext, stored: StoredValue) -> Result<(), Box<dyn std::error::Error>> {
    /// // `stored` is read back from the row; the context names the same table, column, and row.
    /// let plaintext = engine.open_field(&email, &engine.from_stored(&stored)?)?;
    /// assert_eq!(&*plaintext, b"alice@example.com");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn open_field(
        &self,
        ctx: &FieldContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        block_on(self.inner.open_field(ctx, value))
    }

    /// See [`AsyncEngine::blind_indexes_for_query`].
    pub fn blind_indexes_for_query(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<Vec<u8>>> {
        block_on(
            self.inner
                .blind_indexes_for_query(table, column, value, org_id),
        )
    }

    /// See [`AsyncEngine::protect_log_field`].
    pub fn protect_log_field(
        &self,
        ctx: &LogContext,
        plaintext: &[u8],
        key_label: &str,
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        block_on(
            self.inner
                .protect_log_field(ctx, plaintext, key_label, org_id),
        )
    }

    /// See [`AsyncEngine::open_log_field`].
    pub fn open_log_field(
        &self,
        ctx: &LogContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        block_on(self.inner.open_log_field(ctx, value))
    }

    /// See [`AsyncEngine::protect_subject_field`].
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::crypto_core::FieldContext;
    /// # fn example(engine: &Engine, tax_id: FieldContext, customer_id: &str, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Protected under the customer's own key: erasing the customer makes every copy unreadable.
    /// let protected = engine.protect_subject_field(&tax_id, b"ABCDE1234F", customer_id, Some(org_id))?;
    /// let plaintext = engine.open_subject_field(&tax_id, &protected, customer_id)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Erasure with retention](https://pqcagility.dev/docs/guides/erasure/).
    pub fn protect_subject_field(
        &self,
        ctx: &FieldContext,
        plaintext: &[u8],
        data_subject_id: &str,
        org_id: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        block_on(
            self.inner
                .protect_subject_field(ctx, plaintext, data_subject_id, org_id),
        )
    }

    /// See [`AsyncEngine::open_subject_field`].
    pub fn open_subject_field(
        &self,
        ctx: &FieldContext,
        value: &ProtectedValue,
        data_subject_id: &str,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        block_on(self.inner.open_subject_field(ctx, value, data_subject_id))
    }

    /// See [`AsyncEngine::set_legal_hold`].
    pub fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
    ) -> CoreResult<u64> {
        block_on(self.inner.set_legal_hold(org_id, data_subject_id, reason))
    }

    /// See [`AsyncEngine::release_legal_hold`].
    pub fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> CoreResult<u64> {
        block_on(self.inner.release_legal_hold(org_id, data_subject_id))
    }

    /// See [`AsyncEngine::erase_data_subject`].
    pub fn erase_data_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> CoreResult<ErasureOutcome> {
        block_on(self.inner.erase_data_subject(org_id, data_subject_id))
    }

    /// See [`AsyncEngine::reinstate_data_subject`].
    pub fn reinstate_data_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> CoreResult<u64> {
        block_on(
            self.inner
                .reinstate_data_subject(org_id, data_subject_id, key_label),
        )
    }

    /// See [`AsyncEngine::rotate_batch`]; blocking ports.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use std::sync::Arc;
    /// # use pqc_agility_core::engine::RotationBatch;
    /// # use pqc_agility_core::storage::{RotationSource, StorageBinding};
    /// # fn example(engine: &Engine, source: Arc<dyn RotationSource>, target: Arc<dyn StorageBinding>, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // After the new version is active and the rotation job is started.
    /// let mut after = None;
    /// loop {
    ///     let progress = engine.rotate_batch(
    ///         source.clone(),
    ///         target.clone(),
    ///         &RotationBatch {
    ///             table: "customers".into(),
    ///             column: "email".into(),
    ///             org_id: Some(org_id.into()),
    ///             target_version: 2,
    ///             after,
    ///             limit: 500,
    ///         },
    ///     )?;
    ///     if progress.done {
    ///         break;
    ///     }
    ///     after = progress.next_after;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Key rotation](https://pqcagility.dev/docs/guides/rotation/).
    pub fn rotate_batch(
        &self,
        source: Arc<dyn RotationSource>,
        target: Arc<dyn StorageBinding>,
        batch: &RotationBatch,
    ) -> CoreResult<RotationProgress> {
        let (source, target) = (Inline(source), Inline(target));
        block_on(self.inner.rotate_batch(&source, &target, batch))
    }

    /// See [`AsyncEngine::validate_batch`]; blocking ports.
    pub fn validate_batch(
        &self,
        source: Arc<dyn RotationSource>,
        target: Arc<dyn StorageBinding>,
        batch: &RotationBatch,
    ) -> CoreResult<ValidationReport> {
        let (source, target) = (Inline(source), Inline(target));
        block_on(self.inner.validate_batch(&source, &target, batch))
    }

    /// See [`AsyncEngine::count_values`]; blocking port.
    pub fn count_values(
        &self,
        side: Arc<dyn RotationSource>,
        table: &str,
        column: &str,
        org_id: Option<&str>,
    ) -> CoreResult<u64> {
        block_on(
            self.inner
                .count_values(&Inline(side), table, column, org_id),
        )
    }

    /// See [`AsyncEngine::count_subject_values`]; blocking port.
    #[allow(clippy::too_many_arguments)]
    pub fn count_subject_values(
        &self,
        source: Arc<dyn RotationSource>,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        after: Option<&[String]>,
        limit: u32,
    ) -> CoreResult<SubjectValueCount> {
        block_on(self.inner.count_subject_values(
            &Inline(source),
            table,
            column,
            org_id,
            after,
            limit,
        ))
    }

    /// See [`AsyncEngine::to_stored`].
    pub fn to_stored(&self, value: &ProtectedValue) -> CoreResult<StoredValue> {
        block_on(self.inner.to_stored(value))
    }

    /// See [`AsyncEngine::from_stored`].
    pub fn from_stored(&self, value: &StoredValue) -> CoreResult<ProtectedValue> {
        block_on(self.inner.from_stored(value))
    }

    /// See [`AsyncEngine::blind_index_query_values`].
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # fn example(engine: &Engine, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // One value per usable key version; the field policy's normalization applies
    /// // (with `nfc_trim_lower`, " Alice@Example.com" finds "alice@example.com").
    /// let search = engine.blind_index_query_values("customers", "email", " Alice@Example.com", Some(org_id))?;
    /// // SELECT ... FROM customers WHERE org_id = $1 AND email_bi = ANY($2)
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Fields and search](https://pqcagility.dev/docs/guides/fields/).
    pub fn blind_index_query_values(
        &self,
        table: &str,
        column: &str,
        value: &str,
        org_id: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        block_on(
            self.inner
                .blind_index_query_values(table, column, value, org_id),
        )
    }

    /// See [`AsyncEngine::compound_blind_index_query_values`].
    pub fn compound_blind_index_query_values(
        &self,
        table: &str,
        column: &str,
        values: &[(&str, &str)],
        org_id: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        block_on(
            self.inner
                .compound_blind_index_query_values(table, column, values, org_id),
        )
    }

    /// See [`AsyncEngine::rewrap_subject_keys`].
    pub fn rewrap_subject_keys(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        limit: u32,
    ) -> CoreResult<u64> {
        block_on(self.inner.rewrap_subject_keys(org_id, key_label, limit))
    }
}

#[cfg(test)]
mod input_checks {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn batch(org_id: Option<&str>, after: Option<Vec<&str>>) -> RotationBatch {
        RotationBatch {
            table: "patients".into(),
            column: "mrn".into(),
            org_id: org_id.map(str::to_owned),
            target_version: 2,
            after: after.map(|a| a.into_iter().map(str::to_owned).collect()),
            limit: 10,
        }
    }

    #[test]
    fn caller_input_a_store_would_reject_is_refused_first() {
        let org = "0190f1a2-0000-7000-8000-00000000000a";
        assert!(batch_input_ok(&batch(None, None)));
        assert!(batch_input_ok(&batch(
            Some(org),
            Some(vec!["0190f1a2-0000-7000-8000-000000000002", "o'k"])
        )));
        for bad in [
            "x'",
            "0190F1A2-0000-7000-8000-00000000000A",
            "0190f1a2-0000-7000-8000-00000000000a'",
            "",
        ] {
            assert!(!batch_input_ok(&batch(Some(bad), None)), "{bad}");
        }
        assert!(!batch_input_ok(&batch(None, Some(vec!["a\0b"]))));
        assert!(!batch_input_ok(&batch(None, Some(vec!["x"; 17]))));
        let long = "x".repeat(256);
        assert!(!batch_input_ok(&batch(None, Some(vec![long.as_str()]))));
        let mut zero = batch(None, None);
        zero.limit = 0;
        assert!(!batch_input_ok(&zero));
        assert!(name_input_ok("patients"));
        for bad in ["", "pa\0tients", &"t".repeat(129)] {
            assert!(!name_input_ok(bad));
        }
    }
}

#[cfg(test)]
mod store_error_kinds {
    use super::*;

    #[test]
    fn sqlstate_classes_and_codes() {
        let k = StoreErrorKind::from_sqlstate;
        assert_eq!(k("22P02"), Some(StoreErrorKind::InvalidInput)); // invalid text (a quote in a uuid)
        assert_eq!(k("22001"), Some(StoreErrorKind::InvalidInput)); // value too long
        assert_eq!(k("23503"), Some(StoreErrorKind::InvalidInput)); // foreign key
        assert_eq!(k("42P01"), Some(StoreErrorKind::InvalidInput)); // unknown table
        assert_eq!(k("23505"), Some(StoreErrorKind::Conflict));
        assert_eq!(k("40001"), Some(StoreErrorKind::Conflict));
        assert_eq!(k("40P01"), Some(StoreErrorKind::Conflict));
        assert_eq!(k("40002"), Some(StoreErrorKind::Conflict));
        assert_eq!(k("40003"), Some(StoreErrorKind::Unavailable));
        assert_eq!(k("42501"), Some(StoreErrorKind::Refused));
        assert_eq!(k("28P01"), Some(StoreErrorKind::Refused));
        assert_eq!(k("55P03"), Some(StoreErrorKind::Busy));
        assert_eq!(k("53300"), Some(StoreErrorKind::Busy));
        assert_eq!(k("08006"), Some(StoreErrorKind::Unavailable));
        assert_eq!(k("57P01"), Some(StoreErrorKind::Unavailable));
        assert_eq!(k("HY000"), None);
        assert_eq!(k("X"), None);
    }

    #[test]
    fn http_statuses() {
        let k = StoreErrorKind::from_http_status;
        assert_eq!(k(400), StoreErrorKind::InvalidInput);
        assert_eq!(k(403), StoreErrorKind::Refused);
        assert_eq!(k(404), StoreErrorKind::Refused);
        assert_eq!(k(409), StoreErrorKind::Conflict);
        assert_eq!(k(429), StoreErrorKind::Busy);
        assert_eq!(k(503), StoreErrorKind::Unavailable);
    }

    #[test]
    fn each_kind_has_its_reason() {
        let pairs = [
            (StoreError::invalid_input("x"), "invalid_input"),
            (StoreError::conflict("x"), "store_conflict"),
            (StoreError::busy("x"), "store_busy"),
            (StoreError::unavailable("x"), "store_unavailable"),
            (StoreError::refused("x"), "store_refused"),
            (StoreError::data("x"), "store_data_invalid"),
        ];
        for (e, code) in pairs {
            assert_eq!(store(e.clone()).reason().as_str(), code, "{e:?}");
            assert_eq!(e.to_string(), "x");
        }
    }
}
