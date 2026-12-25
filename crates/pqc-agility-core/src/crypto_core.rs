//! The sans-I/O cryptographic core (interface contracts, Execution Model; Blueprint Sections 9.2,
//! 9.3, and 9.7): database fields, blind indexes, and log fields.
//!
//! Every operation takes keys that the caller has already resolved from the metadata store and the
//! secrets store, and returns bytes. Nothing here performs I/O, reads a clock, or holds state
//! beyond the provider chain, so every call is synchronous and the same code serves synchronous
//! and asynchronous hosts and every language binding.
//!
//! Guarantees:
//! * **Encrypt, then sign or MAC** on write; **verify before decrypt** on read. No plaintext and
//!   no decapsulation are produced before the signature or MAC verifies.
//! * **Lock-step keys:** the encryption and authentication keys must carry the same binding
//!   (`org_id`, `key_label`, `key_version`), and a stored value opens only with keys of its own binding.
//! * **Key status:** writes need `active` keys; reads accept `active` and `verify_decrypt_only`.
//! * **Uniform errors:** every failure is a [`CryptoError`] whose public form is the single code
//!   `CRYPTO_OPERATION_FAILED`; the specific [`Reason`] is for logs only (Section 9.6).
//!
//! Key modes: Mode A (per-purpose key) and Mode C (per-data-subject key, unwrapped by the resolver)
//! use [`EncryptionMode::Symmetric`]; Mode B uses [`EncryptionMode::Kem`], with the data key
//! derived per value through `KEM_DEK:v1`.
//!
//! Wire envelopes (`WIRE:v1`, Section 9.5) follow the receiver verification order of the
//! specification. Replay state lives outside the core: the caller passes the last accepted sequence
//! and whether the `message_id` was already seen, and records them only after a successful open.
//! Files are added in a later release.

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::hybrid;
use crate::kem_dek::{KemDekContext, derive_dek_handle};
use crate::provider::{CryptoProvider, KeyHandle, ProviderError};
use crate::signed_inputs::{
    BlindIndex, BlindIndexCompound, DbField, DbSubjectField, KeyBinding, LogField, Payload,
};
use crate::wire::{self, Channel, WireEnvelope, WireHeader};

// ----------------------------------------------------------------------------- errors

/// Internal reason for a failure. Logged under a correlation identifier; never shown to callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The signature did not verify.
    SignatureInvalid,
    /// The MAC did not verify.
    MacInvalid,
    /// Decryption or decapsulation failed.
    DecryptionFailed,
    /// A key's lifecycle status does not allow the operation.
    KeyStatusNotUsable,
    /// The keys do not match each other or the stored value (binding or lock-step version).
    BindingMismatch,
    /// A key does not fit the algorithm or mode it is used with.
    AlgorithmMismatch,
    /// The stored value is malformed (for example, too short for its IV).
    ValueMalformed,
    /// No provider in the chain serves the algorithm, or a key's provider is not in the chain.
    ProviderUnavailable,
    /// The input could not be encoded (for example, an invalid `key_label` or UUID).
    InvalidInput,
    /// The provider reported a failure.
    ProviderFailure,
    /// A wire envelope is malformed or does not fit the key's mode.
    EnvelopeMalformed,
    /// A wire envelope is for another receiver or channel.
    ContextMismatch,
    /// A wire envelope's timestamp is outside the replay window.
    StaleTimestamp,
    /// A wire envelope's sequence is not greater than the last accepted one.
    SequenceNotIncreasing,
    /// A wire envelope's `message_id` was already accepted.
    ReplayDetected,
    /// No key metadata or key material for the binding.
    KeyNotFound,
    /// A metadata store or secrets store cannot be reached or failed: retry later.
    StoreUnavailable,
    /// Another writer got there first (unique violation, serialization failure): retry now.
    StoreConflict,
    /// The store is overloaded or rate-limiting: retry with backoff.
    StoreBusy,
    /// The store refused the credentials' access (a missing permission or grant).
    StoreRefused,
    /// The store returned data the library cannot read (a malformed row, missing key material).
    StoreDataInvalid,
    /// A private key does not match its registered public key.
    FingerprintMismatch,
    /// No active policy for the field.
    PolicyNotFound,
    /// The policy uses a feature this release does not support.
    PolicyNotSupported,
    /// Reading the input or writing the output stream failed.
    IoFailed,
    /// The data subject was erased for this key label (tombstone); new subject keys are refused
    /// until the application reinstates the identifier.
    SubjectErased,
    /// A Mode C value was opened with a subject key other than the one that wrote it (its
    /// signed commitment does not match); nothing was decrypted.
    SubjectKeyMismatch,
    /// A Mode C value written before the subject key commitment (`DB_FIELD_SUBJECT:v1`), refused
    /// because the deployment no longer accepts such values.
    SubjectValueUncommitted,
    /// A Mode B value was opened with a key set that holds only the KEM public key: such a key
    /// set can write values but not read them.
    DecryptionKeyMissing,
}

impl Reason {
    /// The stable reason code written to logs (contracts Section 6, `InternalReason`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignatureInvalid => "signature_invalid",
            Self::MacInvalid => "mac_invalid",
            Self::DecryptionFailed => "decryption_failed",
            Self::KeyStatusNotUsable => "key_status_not_usable",
            Self::BindingMismatch => "binding_mismatch",
            Self::AlgorithmMismatch => "algorithm_mismatch",
            Self::ValueMalformed => "value_malformed",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::InvalidInput => "invalid_input",
            Self::ProviderFailure => "provider_failure",
            Self::EnvelopeMalformed => "envelope_malformed",
            Self::ContextMismatch => "context_mismatch",
            Self::StaleTimestamp => "stale_timestamp",
            Self::SequenceNotIncreasing => "sequence_not_increasing",
            Self::ReplayDetected => "replay_detected",
            Self::KeyNotFound => "key_not_found",
            Self::StoreUnavailable => "store_unavailable",
            Self::StoreConflict => "store_conflict",
            Self::StoreBusy => "store_busy",
            Self::StoreRefused => "store_refused",
            Self::StoreDataInvalid => "store_data_invalid",
            Self::FingerprintMismatch => "fingerprint_mismatch",
            Self::PolicyNotFound => "policy_not_found",
            Self::PolicyNotSupported => "policy_not_supported",
            Self::IoFailed => "io_failed",
            Self::SubjectErased => "subject_erased",
            Self::SubjectKeyMismatch => "subject_key_mismatch",
            Self::DecryptionKeyMissing => "decryption_key_missing",
            Self::SubjectValueUncommitted => "subject_value_uncommitted",
        }
    }
}

/// The uniform error of every core operation. Its `Display` form is always the public code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoError {
    reason: Reason,
    /// Correlation identifier (a UUID as a 128-bit number), assigned by the engine when the
    /// failure is recorded.
    correlation: Option<u128>,
}

impl CryptoError {
    /// The only code callers see.
    pub const PUBLIC_CODE: &'static str = "CRYPTO_OPERATION_FAILED";

    /// Creates the uniform error with an internal reason (for adapters implementing ports).
    pub fn new(reason: Reason) -> Self {
        Self {
            reason,
            correlation: None,
        }
    }

    /// The internal reason, for logs.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The same error with a correlation identifier (canonical UUID); an identifier that is not
    /// a UUID is ignored.
    #[must_use]
    pub fn with_correlation(self, correlation_id: &str) -> Self {
        let hex: String = correlation_id.chars().filter(|c| *c != '-').collect();
        let parsed = (hex.len() == 32 && crate::ids::is_canonical_uuid(correlation_id))
            .then(|| u128::from_str_radix(&hex, 16).ok())
            .flatten();
        Self {
            correlation: parsed.or(self.correlation),
            ..self
        }
    }

    /// The correlation identifier returned to the caller with the error and written to the
    /// security event log under the same value.
    pub fn correlation_id(&self) -> Option<String> {
        self.correlation.map(|c| {
            let h = format!("{c:032x}");
            let part = |a: usize, b: usize| h.get(a..b).unwrap_or_default().to_owned();
            format!(
                "{}-{}-{}-{}-{}",
                part(0, 8),
                part(8, 12),
                part(12, 16),
                part(16, 20),
                part(20, 32)
            )
        })
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::PUBLIC_CODE)
    }
}

impl std::error::Error for CryptoError {}

impl From<ProviderError> for CryptoError {
    fn from(e: ProviderError) -> Self {
        Self::new(match e {
            ProviderError::Unsupported(_) | ProviderError::NotValidated(_) => {
                Reason::ProviderUnavailable
            }
            ProviderError::InvalidInput(_) => Reason::InvalidInput,
            ProviderError::ExportRefused | ProviderError::Crypto => Reason::ProviderFailure,
        })
    }
}

impl From<crate::Error> for CryptoError {
    fn from(_: crate::Error) -> Self {
        Self::new(Reason::InvalidInput)
    }
}

/// Result of core operations and of ports whose adapters return the uniform error.
pub type CoreResult<T> = Result<T, CryptoError>;

pub(crate) fn fail<T>(reason: Reason) -> CoreResult<T> {
    Err(CryptoError::new(reason))
}

// ----------------------------------------------------------------------------- resolved keys

/// Lifecycle status of a key version (Blueprint Section 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// Usable for new values and for reading.
    Active,
    /// Usable only for reading values written earlier.
    VerifyDecryptOnly,
    /// Not usable.
    CompromisedRevoked,
    /// Not usable.
    Disabled,
    /// Not usable; key material destroyed.
    Destroyed,
}

impl KeyStatus {
    /// Whether new values may be written under this status.
    pub fn can_write(self) -> bool {
        self == KeyStatus::Active
    }

    /// Whether stored values may be verified and decrypted under this status.
    pub fn can_read(self) -> bool {
        matches!(self, KeyStatus::Active | KeyStatus::VerifyDecryptOnly)
    }
}

/// Key binding: the reference that stored values carry instead of algorithm names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Binding {
    /// Tenant identifier (canonical lowercase UUID); `None` for application-scope keys.
    pub org_id: Option<String>,
    /// Key label.
    pub key_label: String,
    /// Key version, in lock-step across the key tables.
    pub key_version: u32,
}

impl Binding {
    fn signed(&self) -> KeyBinding<'_> {
        KeyBinding {
            org_id: self.org_id.as_deref(),
            key_label: &self.key_label,
            key_version: self.key_version,
        }
    }
}

/// How the encryption key protects data.
#[derive(Debug)]
pub enum EncryptionMode {
    /// Mode A (per-purpose key) or Mode C (per-data-subject key): a symmetric key handle.
    Symmetric(KeyHandle),
    /// Mode B: a KEM key pair; the writer needs only the public key.
    Kem {
        /// KEM algorithm (`ML-KEM-768`, `ML-KEM-1024`, `X25519MLKEM768`).
        algorithm: String,
        /// Recipient public key (also bound into `KEM_DEK:v1`).
        public_key: Vec<u8>,
        /// Decapsulation key; required to read.
        private_key: Option<KeyHandle>,
    },
}

/// A Mode C value whose signature has verified (see [`CryptoCore::verify_subject_field`]).
pub struct VerifiedSubjectField {
    parts: Parts,
    /// The signed subject key commitment of a `DB_FIELD_SUBJECT:v2` value; `None` for `v1`.
    commitment: Option<Vec<u8>>,
    data_subject_id: String,
    subject_key_id: String,
}

impl VerifiedSubjectField {
    /// Whether the value carries a subject key commitment (`DB_FIELD_SUBJECT:v2`), so a wrong
    /// subject key is refused before decryption. `v1` values (written before the commitment
    /// existed) are upgraded by rotation.
    pub fn is_committed(&self) -> bool {
        self.commitment.is_some()
    }
}

/// Length of the subject key commitment at the start of a `DB_FIELD_SUBJECT:v2` stored value.
pub const SUBJECT_KEY_COMMITMENT_LEN: usize = 32;

/// The nonce of the subject key commitment: the first `iv_len(cipher)` bytes of
/// SHA-256 over the canonical encoding of `PQCA-SUBJECT-KEY-COMMIT:v1`, `data_subject_id`, and
/// `subject_key_id`. Random value IVs meet it with negligible probability.
fn commitment_nonce(cipher: &str, subject: SubjectKeyRef<'_>) -> CoreResult<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let input = crate::encoding::canonical(&[
        crate::encoding::Field::Utf8("PQCA-SUBJECT-KEY-COMMIT:v1"),
        crate::encoding::Field::Uuid(subject.data_subject_id),
        crate::encoding::Field::Uuid(subject.subject_key_id),
    ])?;
    let digest = Sha256::digest(&input);
    digest
        .get(..iv_len(cipher)?)
        .map(<[u8]>::to_vec)
        .ok_or(CryptoError::new(Reason::AlgorithmMismatch))
}

/// Constant-time equality of two byte strings of public length.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

impl std::fmt::Debug for VerifiedSubjectField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedSubjectField")
    }
}

/// The data subject and subject key a Mode C value is bound to (`DB_FIELD_SUBJECT:v2`, and `v1`
/// for values written before the subject key commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectKeyRef<'a> {
    /// Surrogate data-subject identifier.
    pub data_subject_id: &'a str,
    /// `data_subject_keys.subject_key_id`.
    pub subject_key_id: &'a str,
}

/// Resolved encryption key (metadata from `message_encryption_keys`, material from the secrets store).
#[derive(Debug)]
pub struct EncryptionKey {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// Cipher (`AES-256-CTR`; `XCHACHA20` where enabled).
    pub cipher: String,
    /// Key mode.
    pub mode: EncryptionMode,
}

/// Resolved signature or MAC key (`message_digital_signature_keys`).
#[derive(Debug)]
pub struct AuthenticationKey {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// `HMAC-*`, `KMAC256`, a signature algorithm, or an RFC 10073 composite.
    pub algorithm: String,
    /// MAC key or signing private key; required to write, and to verify a MAC.
    pub secret: Option<KeyHandle>,
    /// Verification public key; required to verify a signature.
    pub public_key: Option<Vec<u8>>,
}

/// Resolved blind-index key (`message_blind_index_keys`).
#[derive(Debug)]
pub struct BlindIndexKey {
    /// Key binding.
    pub binding: Binding,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// `HMAC-SHA256/384/512` or `KMAC256`.
    pub algorithm: String,
    /// The blind-index key.
    pub key: KeyHandle,
}

/// Keys for one field or log field, as resolved by `IKeyResolver`.
#[derive(Debug)]
pub struct ResolvedFieldKeys {
    /// Encryption key.
    pub encryption: EncryptionKey,
    /// Signature or MAC key, in lock-step with the encryption key.
    pub authentication: AuthenticationKey,
    /// Blind-index keys (searchable fields only), one per usable key version.
    pub blind_index: Vec<BlindIndexKey>,
    /// Stored-text encodings of the key version (Section 9.1: encoding at the edge).
    pub encodings: crate::storage::ValueEncodings,
}

// ----------------------------------------------------------------------------- contexts and values

/// Where a database field lives. Service name and data-subject identifier are used by the
/// resolver to select keys and are not part of the signed input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldContext {
    /// Table name.
    pub table: String,
    /// Column name.
    pub column: String,
    /// Canonical primary-key parts (Section 9.1).
    pub record_pk: Vec<String>,
    /// The row's current version counter, when the table keeps one.
    pub row_version: Option<u32>,
}

/// Where a log field lives (Section 9.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogContext {
    /// Log stream.
    pub log_stream: String,
    /// Field name within the entry.
    pub field_name: String,
    /// Log event identifier (UUIDv7), in the role of `record_pk`.
    pub log_event_id: String,
}

/// A protected value as stored: the adapter encodes it (`output_encoding`) for its column or field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedValue {
    /// Key binding.
    pub binding: Binding,
    /// `[kem_ciphertext ||] IV || ciphertext`.
    pub stored_ciphertext: Vec<u8>,
    /// Signature or MAC (`*_ds`).
    pub signature: Vec<u8>,
    /// Blind index (`*_bi`), for searchable fields.
    pub blind_index: Option<Vec<u8>>,
    /// The row version the value was written under.
    pub row_version: Option<u32>,
}

/// Keys for a wire envelope: the sender's signature or MAC key and the key protecting the payload.
#[derive(Debug)]
pub struct ResolvedWireKeys {
    /// Bound to (`sender_org_id`, `signer_key_label`, `signer_key_version`). For sealing: the
    /// sender's signing key or shared MAC key. For opening: the counterparty's registered
    /// verification key or the shared MAC key.
    pub signer: Arc<AuthenticationKey>,
    /// Bound to (`receiver_org_id`, `recipient_key_label`, `recipient_key_version`). Mode B: the
    /// recipient's KEM key (public to seal, private to open); Mode A: a shared symmetric key.
    pub recipient: Arc<EncryptionKey>,
}

/// What the receiver knows, passed in by the caller (receiver steps 2 and 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireOpenContext {
    /// The receiving organization.
    pub receiver_org_id: String,
    /// The channel the envelope arrived on.
    pub channel: Channel,
    /// The receiver's clock, milliseconds since the Unix epoch.
    pub now_epoch_ms: u64,
    /// Replay window (`replay_window_seconds` in milliseconds); timestamps further away are rejected.
    pub window_ms: u64,
    /// The last accepted sequence for this session (and stream), if any (`ws`, `wt`).
    pub last_sequence: Option<u64>,
    /// Whether the envelope's `message_id` is already in the replay store (`b2b`, `webhook`).
    pub message_id_seen: bool,
    /// The endpoint the request actually arrived on (`b2b`, `webhook`); when given, it must equal
    /// the signed `endpoint`, so an envelope cannot be replayed to another API operation.
    pub endpoint: Option<String>,
}

/// An opened envelope. The caller records `message_id` and `sequence` in its replay store only now.
#[derive(Debug)]
pub struct WireOpened {
    /// The sending organization.
    pub sender_org_id: String,
    /// Idempotency key or webhook identifier.
    pub message_id: Option<String>,
    /// Sequence number.
    pub sequence: Option<u64>,
    /// The payload.
    pub payload: Zeroizing<Vec<u8>>,
}

fn binding_of(org_id: &str, key_label: &str, key_version: u32) -> Binding {
    Binding {
        org_id: Some(org_id.to_owned()),
        key_label: key_label.to_owned(),
        key_version,
    }
}

/// A data key: the stored symmetric key, or a per-value key derived through `KEM_DEK:v1`.
pub(crate) enum DataKey<'k> {
    Borrowed(&'k KeyHandle),
    Owned(KeyHandle),
}

impl DataKey<'_> {
    fn handle(&self) -> &KeyHandle {
        match self {
            DataKey::Borrowed(h) => h,
            DataKey::Owned(h) => h,
        }
    }
}

pub(crate) fn iv_len(cipher: &str) -> CoreResult<usize> {
    match cipher {
        "AES-256-CTR" => Ok(16),
        "XCHACHA20" => Ok(24),
        _ => fail(Reason::AlgorithmMismatch),
    }
}

pub(crate) fn kem_ciphertext_len(kem: &str) -> CoreResult<usize> {
    match kem {
        "ML-KEM-768" => Ok(1088),
        "ML-KEM-1024" => Ok(1568),
        hybrid::X25519_MLKEM768 => Ok(1120),
        _ => fail(Reason::AlgorithmMismatch),
    }
}

fn is_mac(algorithm: &str) -> bool {
    algorithm.starts_with("HMAC-") || algorithm == "KMAC256"
}

/// Refuses to protect new data with a public-key algorithm that is not post-quantum on its own
/// (Blueprint Section 7.2): classical algorithms exist only inside post-quantum hybrids and
/// composites, and for verifying existing data. Provisioning checks this too; checking again at use
/// means a key row changed in the metadata store cannot downgrade new values.
fn require_post_quantum(algorithm: &str) -> CoreResult<()> {
    match crate::policy::nist_security_category(algorithm) {
        Some(_) => Ok(()),
        None => fail(Reason::AlgorithmMismatch),
    }
}

/// Payload parts, borrowed from a stored value or owned after encryption.
struct Parts {
    kem_ciphertext: Option<Vec<u8>>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl Parts {
    fn payload(&self) -> Payload<'_> {
        Payload {
            kem_ciphertext: self.kem_ciphertext.as_deref(),
            iv: &self.iv,
            ciphertext: &self.ciphertext,
        }
    }

    fn stored(&self) -> Vec<u8> {
        let mut out = self.kem_ciphertext.clone().unwrap_or_default();
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(&self.ciphertext);
        out
    }
}

// ----------------------------------------------------------------------------- the core

/// The sans-I/O cryptographic core over a provider chain (cheap to clone: it holds an `Arc`).
#[derive(Clone)]
pub struct CryptoCore {
    chain: Arc<ProviderChain>,
}

impl CryptoCore {
    /// Creates the core over a provider chain that has passed the startup capability check.
    pub fn new(chain: Arc<ProviderChain>) -> Self {
        Self { chain }
    }

    /// Protects a database field: encrypt, then sign or MAC `DB_FIELD:v1`; optionally compute the
    /// blind index from the field policy's normalized form of the plaintext.
    pub fn protect_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &FieldContext,
        plaintext: &[u8],
        normalized_for_index: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        self.check_write(keys)?;
        crate::limits::check_plaintext(plaintext)?;
        let parts = self.encrypt(&keys.encryption, plaintext)?;
        self.seal_field(keys, ctx, parts, normalized_for_index, None)
    }

    /// Protects a Mode C field (Section 9.2): the value is encrypted with the data subject's key and
    /// signed with the purpose key version's signature or MAC key. The purpose key must be Mode A.
    pub fn protect_subject_field(
        &self,
        keys: &ResolvedFieldKeys,
        subject_key: &KeyHandle,
        subject: SubjectKeyRef<'_>,
        ctx: &FieldContext,
        plaintext: &[u8],
        normalized_for_index: Option<&str>,
    ) -> CoreResult<ProtectedValue> {
        self.check_write(keys)?;
        crate::limits::check_plaintext(plaintext)?;
        if !matches!(keys.encryption.mode, EncryptionMode::Symmetric(_)) {
            return fail(Reason::PolicyNotSupported);
        }
        let cipher = &keys.encryption.cipher;
        let data_key = DataKey::Borrowed(subject_key);
        let iv = self.random(&data_key, iv_len(cipher)?)?;
        let ciphertext = self.encrypt_with(cipher, &data_key, &iv, plaintext)?;
        let parts = Parts {
            kem_ciphertext: None,
            iv,
            ciphertext,
        };
        let commitment = self.subject_commitment(cipher, subject_key, subject)?;
        self.seal_field(
            keys,
            ctx,
            parts,
            normalized_for_index,
            Some((subject, &commitment)),
        )
    }

    /// The subject key commitment: 32 zero bytes encrypted under the subject key with the field's
    /// cipher and [`commitment_nonce`] (a key check value). It reveals nothing about the key, and
    /// another key gives another value.
    fn subject_commitment(
        &self,
        cipher: &str,
        subject_key: &KeyHandle,
        subject: SubjectKeyRef<'_>,
    ) -> CoreResult<Vec<u8>> {
        let nonce = commitment_nonce(cipher, subject)?;
        self.encrypt_with(
            cipher,
            &DataKey::Borrowed(subject_key),
            &nonce,
            &[0u8; SUBJECT_KEY_COMMITMENT_LEN],
        )
    }

    /// Opens a Mode C field: verifies `DB_FIELD:v1` first and only then obtains the subject key
    /// (`subject_key` is not called for a value that fails verification) and decrypts.
    pub fn open_subject_field<F>(
        &self,
        keys: &ResolvedFieldKeys,
        subject: SubjectKeyRef<'_>,
        ctx: &FieldContext,
        value: &ProtectedValue,
        subject_key: F,
    ) -> CoreResult<Zeroizing<Vec<u8>>>
    where
        F: FnOnce() -> CoreResult<Arc<KeyHandle>>,
    {
        let verified = self.verify_subject_field(keys, subject, ctx, value)?;
        let handle = subject_key()?;
        self.decrypt_verified_subject_field(keys, verified, &handle)
    }

    /// First step of opening a Mode C field: checks the bindings and verifies
    /// `DB_FIELD_SUBJECT:v2` (or `v1` for a value written before the subject key commitment). The
    /// returned token is the only way to reach [`CryptoCore::decrypt_verified_subject_field`], so
    /// the subject key is obtained (unwrapped) only after verification.
    pub fn verify_subject_field(
        &self,
        keys: &ResolvedFieldKeys,
        subject: SubjectKeyRef<'_>,
        ctx: &FieldContext,
        value: &ProtectedValue,
    ) -> CoreResult<VerifiedSubjectField> {
        self.check_read(keys, &value.binding)?;
        crate::limits::check_value(value)?;
        if !matches!(keys.encryption.mode, EncryptionMode::Symmetric(_)) {
            return fail(Reason::PolicyNotSupported);
        }
        let token = |parts: Parts, commitment: Option<&[u8]>| VerifiedSubjectField {
            parts,
            commitment: commitment.map(<[u8]>::to_vec),
            data_subject_id: subject.data_subject_id.to_owned(),
            subject_key_id: subject.subject_key_id.to_owned(),
        };
        // v2: commitment || iv || ciphertext, with the commitment signed.
        if let Some((commitment, rest)) = value
            .stored_ciphertext
            .split_at_checked(SUBJECT_KEY_COMMITMENT_LEN)
            && let Ok(parts) = split(&keys.encryption, rest)
        {
            let input = field_input(
                &value.binding,
                ctx,
                &parts,
                Some((subject, Some(commitment))),
            )?;
            if self
                .verify(&keys.authentication, &input, &value.signature)
                .is_ok()
            {
                return Ok(token(parts, Some(commitment)));
            }
        }
        // v1: iv || ciphertext, written before the commitment existed.
        let parts = split(&keys.encryption, &value.stored_ciphertext)?;
        let input = field_input(&value.binding, ctx, &parts, Some((subject, None)))?;
        self.verify(&keys.authentication, &input, &value.signature)?;
        Ok(token(parts, None))
    }

    /// Second step: checks the subject key against the value's commitment (`v2`), then decrypts.
    /// A wrong subject key fails with `subject_key_mismatch` and nothing is decrypted.
    pub fn decrypt_verified_subject_field(
        &self,
        keys: &ResolvedFieldKeys,
        verified: VerifiedSubjectField,
        subject_key: &KeyHandle,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        if let Some(expected) = &verified.commitment {
            let subject = SubjectKeyRef {
                data_subject_id: &verified.data_subject_id,
                subject_key_id: &verified.subject_key_id,
            };
            let actual = self
                .subject_commitment(&keys.encryption.cipher, subject_key, subject)
                .map_err(|_| CryptoError::new(Reason::SubjectKeyMismatch))?;
            if !ct_eq(&actual, expected) {
                return fail(Reason::SubjectKeyMismatch);
            }
        }
        self.decrypt_with(
            &keys.encryption.cipher,
            &DataKey::Borrowed(subject_key),
            &verified.parts.iv,
            &verified.parts.ciphertext,
        )
    }

    fn seal_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &FieldContext,
        parts: Parts,
        normalized_for_index: Option<&str>,
        subject: Option<(SubjectKeyRef<'_>, &[u8])>,
    ) -> CoreResult<ProtectedValue> {
        let input = field_input(
            &keys.encryption.binding,
            ctx,
            &parts,
            subject.map(|(s, c)| (s, Some(c))),
        )?;
        let signature = self.authenticate(&keys.authentication, &input)?;
        let blind_index = match normalized_for_index {
            Some(normalized) => {
                let key = keys
                    .blind_index
                    .iter()
                    .find(|k| k.binding == keys.encryption.binding && k.status.can_write())
                    .ok_or(CryptoError::new(Reason::KeyStatusNotUsable))?;
                Some(self.blind_index(key, &ctx.table, &ctx.column, normalized)?)
            }
            None => None,
        };
        Ok(ProtectedValue {
            binding: keys.encryption.binding.clone(),
            stored_ciphertext: match subject {
                Some((_, commitment)) => [commitment, &parts.stored()].concat(),
                None => parts.stored(),
            },
            signature,
            blind_index,
            row_version: ctx.row_version,
        })
    }

    /// Opens a database field: verify `DB_FIELD:v1` first, then decrypt. `ctx.row_version` is the
    /// row's current counter, so a value restored from an older row version fails verification.
    pub fn open_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &FieldContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        self.check_read(keys, &value.binding)?;
        crate::limits::check_value(value)?;
        let parts = split(&keys.encryption, &value.stored_ciphertext)?;
        let input = field_input(&value.binding, ctx, &parts, None)?;
        self.verify(&keys.authentication, &input, &value.signature)?;
        self.decrypt(&keys.encryption, &parts)
    }

    /// Blind indexes of a normalized query value, one per usable key version, for `_bi IN (...)`.
    pub fn blind_indexes(
        &self,
        keys: &[BlindIndexKey],
        table: &str,
        column: &str,
        normalized: &str,
    ) -> CoreResult<Vec<Vec<u8>>> {
        keys.iter()
            .filter(|k| k.status.can_read())
            .map(|k| self.blind_index(k, table, column, normalized))
            .collect()
    }

    /// Compound blind indexes (`BLIND_INDEX_COMPOUND:v1`) of normalized values in declared column
    /// order, one per usable key version.
    pub fn compound_blind_indexes(
        &self,
        keys: &[BlindIndexKey],
        table: &str,
        parts: &[(&str, &str)],
    ) -> CoreResult<Vec<Vec<u8>>> {
        keys.iter()
            .filter(|k| k.status.can_read())
            .map(|k| self.compound_blind_index(k, table, parts))
            .collect()
    }

    /// The compound blind index under one key (writes use the active version).
    pub fn compound_blind_index(
        &self,
        key: &BlindIndexKey,
        table: &str,
        parts: &[(&str, &str)],
    ) -> CoreResult<Vec<u8>> {
        if !is_mac(&key.algorithm) {
            return fail(Reason::AlgorithmMismatch);
        }
        let input = BlindIndexCompound {
            key: key.binding.signed(),
            table,
            parts,
        }
        .input()?;
        Ok(self
            .owner(&key.key)?
            .mac(&key.algorithm, &key.key, &input)?)
    }

    /// Protects a log field (`LOG_FIELD:v1`).
    pub fn protect_log_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &LogContext,
        plaintext: &[u8],
    ) -> CoreResult<ProtectedValue> {
        self.check_write(keys)?;
        crate::limits::check_plaintext(plaintext)?;
        let parts = self.encrypt(&keys.encryption, plaintext)?;
        let input = log_input(&keys.encryption.binding, ctx, &parts)?;
        let signature = self.authenticate(&keys.authentication, &input)?;
        Ok(ProtectedValue {
            binding: keys.encryption.binding.clone(),
            stored_ciphertext: parts.stored(),
            signature,
            blind_index: None,
            row_version: None,
        })
    }

    /// Opens a log field: verify first, then decrypt.
    pub fn open_log_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &LogContext,
        value: &ProtectedValue,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        self.check_read(keys, &value.binding)?;
        crate::limits::check_value(value)?;
        let parts = split(&keys.encryption, &value.stored_ciphertext)?;
        let input = log_input(&value.binding, ctx, &parts)?;
        self.verify(&keys.authentication, &input, &value.signature)?;
        self.decrypt(&keys.encryption, &parts)
    }

    /// Seals a wire envelope: encrypt to the recipient key, then sign or MAC `WIRE:v1`.
    pub fn seal_wire(
        &self,
        keys: &ResolvedWireKeys,
        header: &WireHeader,
        payload: &[u8],
    ) -> CoreResult<WireEnvelope> {
        wire::validate_header(header).map_err(|_| CryptoError::new(Reason::EnvelopeMalformed))?;
        if payload.len() > crate::limits::MAX_WIRE_PAYLOAD {
            return fail(Reason::InvalidInput);
        }
        let signer = binding_of(
            &header.sender_org_id,
            &header.signer_key_label,
            header.signer_key_version,
        );
        let recipient = binding_of(
            &header.receiver_org_id,
            &header.recipient_key_label,
            header.recipient_key_version,
        );
        if keys.signer.binding != signer || keys.recipient.binding != recipient {
            return fail(Reason::BindingMismatch);
        }
        if !keys.signer.status.can_write() || !keys.recipient.status.can_write() {
            return fail(Reason::KeyStatusNotUsable);
        }
        let parts = self.encrypt(&keys.recipient, payload)?;
        let input = wire::signed_input(
            header,
            parts.kem_ciphertext.as_deref(),
            &parts.iv,
            &parts.ciphertext,
        )?;
        let signature = self.authenticate(&keys.signer, &input)?;
        Ok(WireEnvelope {
            header: header.clone(),
            kem_ciphertext: parts.kem_ciphertext,
            iv: parts.iv,
            ciphertext: parts.ciphertext,
            signature,
        })
    }

    /// Opens a parsed wire envelope in the receiver verification order of Section 9.5: receiver
    /// and channel, key bindings and status, freshness (timestamp window, sequence, `message_id`),
    /// signature, and only then decapsulation and decryption.
    pub fn open_wire(
        &self,
        keys: &ResolvedWireKeys,
        env: &WireEnvelope,
        ctx: &WireOpenContext,
    ) -> CoreResult<WireOpened> {
        let h = &env.header;
        // Step 2: the envelope is for this receiver and channel.
        if h.receiver_org_id != ctx.receiver_org_id || h.channel != ctx.channel {
            return fail(Reason::ContextMismatch);
        }
        if ctx.endpoint.is_some() && ctx.endpoint != h.endpoint {
            return fail(Reason::ContextMismatch);
        }
        // Step 3: keys resolved for exactly the sender's and recipient's bindings, in a readable state.
        let signer = binding_of(&h.sender_org_id, &h.signer_key_label, h.signer_key_version);
        let recipient = binding_of(
            &h.receiver_org_id,
            &h.recipient_key_label,
            h.recipient_key_version,
        );
        if keys.signer.binding != signer || keys.recipient.binding != recipient {
            return fail(Reason::BindingMismatch);
        }
        if !keys.signer.status.can_read() || !keys.recipient.status.can_read() {
            return fail(Reason::KeyStatusNotUsable);
        }
        // Step 4: freshness.
        if ctx.now_epoch_ms.abs_diff(h.timestamp_epoch_ms) > ctx.window_ms {
            return fail(Reason::StaleTimestamp);
        }
        if matches!(h.channel, Channel::Ws | Channel::Wt)
            && let (Some(seq), Some(last)) = (h.sequence, ctx.last_sequence)
            && seq <= last
        {
            return fail(Reason::SequenceNotIncreasing);
        }
        if ctx.message_id_seen {
            return fail(Reason::ReplayDetected);
        }
        // The payload must fit the recipient key's mode before anything is computed on it.
        let expected_kem = match &keys.recipient.mode {
            EncryptionMode::Symmetric(_) => None,
            EncryptionMode::Kem { algorithm, .. } => Some(kem_ciphertext_len(algorithm)?),
        };
        if env.kem_ciphertext.as_ref().map(Vec::len) != expected_kem
            || env.iv.len() != iv_len(&keys.recipient.cipher)?
        {
            return fail(Reason::EnvelopeMalformed);
        }
        // Step 5: verify.
        let input = env.signed_input()?;
        self.verify(&keys.signer, &input, &env.signature)?;
        // Step 6: decapsulate or resolve the shared key, then decrypt.
        let parts = Parts {
            kem_ciphertext: env.kem_ciphertext.clone(),
            iv: env.iv.clone(),
            ciphertext: env.ciphertext.clone(),
        };
        let payload = self.decrypt(&keys.recipient, &parts)?;
        Ok(WireOpened {
            sender_org_id: h.sender_org_id.clone(),
            message_id: h.message_id.clone(),
            sequence: h.sequence,
            payload,
        })
    }

    // ------------------------------------------------------------------------- checks

    fn check_write(&self, keys: &ResolvedFieldKeys) -> CoreResult<()> {
        if keys.encryption.binding != keys.authentication.binding {
            return fail(Reason::BindingMismatch);
        }
        if !keys.encryption.status.can_write() || !keys.authentication.status.can_write() {
            return fail(Reason::KeyStatusNotUsable);
        }
        Ok(())
    }

    fn check_read(&self, keys: &ResolvedFieldKeys, stored: &Binding) -> CoreResult<()> {
        if keys.encryption.binding != *stored || keys.authentication.binding != *stored {
            return fail(Reason::BindingMismatch);
        }
        if !keys.encryption.status.can_read() || !keys.authentication.status.can_read() {
            return fail(Reason::KeyStatusNotUsable);
        }
        Ok(())
    }

    // ------------------------------------------------------------------------- providers

    fn owner(&self, key: &KeyHandle) -> CoreResult<&dyn CryptoProvider> {
        self.chain
            .by_name(key.provider())
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    }

    fn named(&self, name: &str) -> CoreResult<&dyn CryptoProvider> {
        self.chain
            .by_name(name)
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    }

    fn at(&self, index: usize) -> CoreResult<&dyn CryptoProvider> {
        self.chain
            .provider(index)
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    }

    // ------------------------------------------------------------------------- encryption

    /// The data key for writing: the symmetric key itself (Modes A, C), or a fresh `KEM_DEK:v1`
    /// key from an encapsulation to the recipient public key (Mode B), with its KEM ciphertext.
    pub(crate) fn data_key_for_write<'k>(
        &self,
        key: &'k EncryptionKey,
    ) -> CoreResult<(Option<Vec<u8>>, DataKey<'k>)> {
        match &key.mode {
            EncryptionMode::Symmetric(handle) => Ok((None, DataKey::Borrowed(handle))),
            EncryptionMode::Kem {
                algorithm,
                public_key,
                ..
            } => {
                require_post_quantum(algorithm)?;
                let (kem_ciphertext, dek) = match self.chain.resolve(algorithm)? {
                    Resolution::Direct(i) => {
                        let p = self.at(i)?;
                        let e = p.kem_encapsulate(algorithm, public_key)?;
                        let ctx = kem_ctx(&key.binding, algorithm, public_key, &e.ciphertext);
                        let dek = derive_dek_handle(p, &[&e.shared_secret], &ctx, &key.cipher)?;
                        (e.ciphertext, dek)
                    }
                    Resolution::Composed { pq, classical } => {
                        let (pq, classical) = (self.at(pq)?, self.at(classical)?);
                        let e = hybrid::encapsulate(pq, classical, public_key)?;
                        let ctx = kem_ctx(&key.binding, algorithm, public_key, &e.ciphertext);
                        let dek = derive_dek_handle(pq, &e.shared_secret.ikm(), &ctx, &key.cipher)?;
                        (e.ciphertext, dek)
                    }
                };
                Ok((Some(kem_ciphertext), DataKey::Owned(dek)))
            }
        }
    }

    /// The data key for reading. Callers invoke this only after the signature or MAC has
    /// verified, because Mode B decapsulates here.
    pub(crate) fn data_key_for_read<'k>(
        &self,
        key: &'k EncryptionKey,
        kem_ciphertext: Option<&[u8]>,
    ) -> CoreResult<DataKey<'k>> {
        match &key.mode {
            EncryptionMode::Symmetric(handle) => {
                if kem_ciphertext.is_some() {
                    return fail(Reason::ValueMalformed);
                }
                Ok(DataKey::Borrowed(handle))
            }
            EncryptionMode::Kem {
                algorithm,
                public_key,
                private_key,
            } => {
                let private_key = private_key
                    .as_ref()
                    .ok_or(CryptoError::new(Reason::DecryptionKeyMissing))?;
                let kem_ciphertext =
                    kem_ciphertext.ok_or(CryptoError::new(Reason::ValueMalformed))?;
                let ctx = kem_ctx(&key.binding, algorithm, public_key, kem_ciphertext);
                let decapsulated = match self.chain.resolve(algorithm)? {
                    Resolution::Direct(_) => {
                        let p = self.owner(private_key)?;
                        p.kem_decapsulate(algorithm, private_key, kem_ciphertext)
                            .and_then(|z| derive_dek_handle(p, &[&z], &ctx, &key.cipher))
                    }
                    Resolution::Composed { .. } => {
                        // Private-key components are used by the providers that hold them.
                        let (pq, classical) = hybrid::component_providers(private_key)?;
                        let (pq, classical) = (self.named(pq)?, self.named(classical)?);
                        hybrid::decapsulate(pq, classical, private_key, kem_ciphertext)
                            .and_then(|z| derive_dek_handle(pq, &z.ikm(), &ctx, &key.cipher))
                    }
                };
                decapsulated
                    .map(DataKey::Owned)
                    .map_err(|_| CryptoError::new(Reason::DecryptionFailed))
            }
        }
    }

    pub(crate) fn encrypt_with(
        &self,
        cipher: &str,
        key: &DataKey<'_>,
        iv: &[u8],
        plaintext: &[u8],
    ) -> CoreResult<Vec<u8>> {
        let handle = key.handle();
        Ok(self.owner(handle)?.encrypt(cipher, handle, iv, plaintext)?)
    }

    pub(crate) fn decrypt_with(
        &self,
        cipher: &str,
        key: &DataKey<'_>,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let handle = key.handle();
        self.owner(handle)?
            .decrypt(cipher, handle, iv, ciphertext)
            .map_err(|_| CryptoError::new(Reason::DecryptionFailed))
    }

    pub(crate) fn random(&self, key: &DataKey<'_>, length: usize) -> CoreResult<Vec<u8>> {
        Ok(self.owner(key.handle())?.random_bytes(length)?)
    }

    fn encrypt(&self, key: &EncryptionKey, plaintext: &[u8]) -> CoreResult<Parts> {
        let (kem_ciphertext, data_key) = self.data_key_for_write(key)?;
        let iv = self.random(&data_key, iv_len(&key.cipher)?)?;
        let ciphertext = self.encrypt_with(&key.cipher, &data_key, &iv, plaintext)?;
        Ok(Parts {
            kem_ciphertext,
            iv,
            ciphertext,
        })
    }

    /// Called only after the signature or MAC has verified.
    fn decrypt(&self, key: &EncryptionKey, parts: &Parts) -> CoreResult<Zeroizing<Vec<u8>>> {
        let data_key = self.data_key_for_read(key, parts.kem_ciphertext.as_deref())?;
        self.decrypt_with(&key.cipher, &data_key, &parts.iv, &parts.ciphertext)
    }

    // ------------------------------------------------------------------------- authentication

    pub(crate) fn authenticate(
        &self,
        key: &AuthenticationKey,
        input: &[u8],
    ) -> CoreResult<Vec<u8>> {
        let secret = key
            .secret
            .as_ref()
            .ok_or(CryptoError::new(Reason::AlgorithmMismatch))?;
        if is_mac(&key.algorithm) {
            return Ok(self.owner(secret)?.mac(&key.algorithm, secret, input)?);
        }
        require_post_quantum(&key.algorithm)?;
        match self.chain.resolve(&key.algorithm)? {
            Resolution::Direct(_) => {
                Ok(self
                    .owner(secret)?
                    .sign(&key.algorithm, secret, input, &[])?)
            }
            Resolution::Composed { .. } => {
                // Private-key components are used by the providers that hold them.
                let (pq, classical) = composite::component_providers(&key.algorithm, secret)?;
                Ok(composite::sign(
                    &key.algorithm,
                    self.named(pq)?,
                    self.named(classical)?,
                    secret,
                    input,
                    &[],
                )?)
            }
        }
    }

    pub(crate) fn verify(
        &self,
        key: &AuthenticationKey,
        input: &[u8],
        tag: &[u8],
    ) -> CoreResult<()> {
        if is_mac(&key.algorithm) {
            let secret = key
                .secret
                .as_ref()
                .ok_or(CryptoError::new(Reason::AlgorithmMismatch))?;
            return if self
                .owner(secret)?
                .mac_verify(&key.algorithm, secret, input, tag)?
            {
                Ok(())
            } else {
                fail(Reason::MacInvalid)
            };
        }
        let public_key = key
            .public_key
            .as_deref()
            .ok_or(CryptoError::new(Reason::AlgorithmMismatch))?;
        let valid = match self.chain.resolve(&key.algorithm)? {
            Resolution::Direct(i) => {
                self.at(i)?
                    .verify(&key.algorithm, public_key, input, tag, &[])?
            }
            Resolution::Composed { pq, classical } => composite::verify(
                &key.algorithm,
                self.at(pq)?,
                self.at(classical)?,
                public_key,
                input,
                tag,
                &[],
            )?,
        };
        if valid {
            Ok(())
        } else {
            fail(Reason::SignatureInvalid)
        }
    }

    fn blind_index(
        &self,
        key: &BlindIndexKey,
        table: &str,
        column: &str,
        normalized: &str,
    ) -> CoreResult<Vec<u8>> {
        if !is_mac(&key.algorithm) {
            return fail(Reason::AlgorithmMismatch);
        }
        let input = BlindIndex {
            key: key.binding.signed(),
            table,
            column,
            normalized_plaintext: normalized,
        }
        .input()?;
        Ok(self
            .owner(&key.key)?
            .mac(&key.algorithm, &key.key, &input)?)
    }
}

fn kem_ctx<'a>(
    binding: &'a Binding,
    algorithm: &'a str,
    public_key: &'a [u8],
    kem_ciphertext: &'a [u8],
) -> KemDekContext<'a> {
    KemDekContext {
        org_id: binding.org_id.as_deref(),
        key_label: &binding.key_label,
        key_version: binding.key_version,
        kem_algorithm: algorithm,
        recipient_public_key: public_key,
        kem_ciphertext,
    }
}

fn field_input(
    binding: &Binding,
    ctx: &FieldContext,
    parts: &Parts,
    subject: Option<(SubjectKeyRef<'_>, Option<&[u8]>)>,
) -> CoreResult<Vec<u8>> {
    crate::limits::check_field_context(ctx)?;
    let field = DbField {
        key: binding.signed(),
        table: &ctx.table,
        column: &ctx.column,
        record_pk: &ctx.record_pk,
        row_version: ctx.row_version,
        payload: parts.payload(),
    };
    Ok(match subject {
        None => field.signed_input()?,
        Some((r, commitment)) => DbSubjectField {
            field,
            data_subject_id: r.data_subject_id,
            subject_key_id: r.subject_key_id,
            commitment,
        }
        .signed_input()?,
    })
}

fn log_input(binding: &Binding, ctx: &LogContext, parts: &Parts) -> CoreResult<Vec<u8>> {
    crate::limits::check_log_context(ctx)?;
    Ok(LogField {
        key: binding.signed(),
        log_stream: &ctx.log_stream,
        field_name: &ctx.field_name,
        log_event_id: &ctx.log_event_id,
        payload: parts.payload(),
    }
    .signed_input()?)
}

/// Splits `[kem_ciphertext ||] IV || ciphertext` using the key's mode and cipher.
fn split(key: &EncryptionKey, stored: &[u8]) -> CoreResult<Parts> {
    let malformed = || CryptoError::new(Reason::ValueMalformed);
    let (kem_ciphertext, rest) = match &key.mode {
        EncryptionMode::Symmetric(_) => (None, stored),
        EncryptionMode::Kem { algorithm, .. } => {
            let (kem, rest) = stored
                .split_at_checked(kem_ciphertext_len(algorithm)?)
                .ok_or_else(malformed)?;
            (Some(kem.to_vec()), rest)
        }
    };
    let (iv, ciphertext) = rest
        .split_at_checked(iv_len(&key.cipher)?)
        .ok_or_else(malformed)?;
    Ok(Parts {
        kem_ciphertext,
        iv: iv.to_vec(),
        ciphertext: ciphertext.to_vec(),
    })
}
