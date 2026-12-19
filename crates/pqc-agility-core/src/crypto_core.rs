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
//! derived per value through `KEM_DEK:v1`. Wire envelopes and files are added in a later release.

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::chain::{ProviderChain, Resolution};
use crate::composite;
use crate::hybrid;
use crate::kem_dek::{KemDekContext, derive_dek_handle};
use crate::provider::{CryptoProvider, KeyHandle, ProviderError};
use crate::signed_inputs::{BlindIndex, DbField, KeyBinding, LogField, Payload};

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
}

/// The uniform error of every core operation. Its `Display` form is always the public code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoError {
    reason: Reason,
}

impl CryptoError {
    /// The only code callers see.
    pub const PUBLIC_CODE: &'static str = "CRYPTO_OPERATION_FAILED";

    fn new(reason: Reason) -> Self {
        Self { reason }
    }

    /// The internal reason, for logs.
    pub fn reason(&self) -> Reason {
        self.reason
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

type CoreResult<T> = Result<T, CryptoError>;

fn fail<T>(reason: Reason) -> CoreResult<T> {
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
    fn can_write(self) -> bool {
        self == KeyStatus::Active
    }

    fn can_read(self) -> bool {
        matches!(self, KeyStatus::Active | KeyStatus::VerifyDecryptOnly)
    }
}

/// Key binding: the reference that stored values carry instead of algorithm names.
#[derive(Debug, Clone, PartialEq, Eq)]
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

fn iv_len(cipher: &str) -> CoreResult<usize> {
    match cipher {
        "AES-256-CTR" => Ok(16),
        "XCHACHA20" => Ok(24),
        _ => fail(Reason::AlgorithmMismatch),
    }
}

fn kem_ciphertext_len(kem: &str) -> CoreResult<usize> {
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

/// The sans-I/O cryptographic core over a provider chain.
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
        let parts = self.encrypt(&keys.encryption, plaintext)?;
        let input = field_input(&keys.encryption.binding, ctx, &parts)?;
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
            stored_ciphertext: parts.stored(),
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
        let parts = split(&keys.encryption, &value.stored_ciphertext)?;
        let input = field_input(&value.binding, ctx, &parts)?;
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

    /// Protects a log field (`LOG_FIELD:v1`).
    pub fn protect_log_field(
        &self,
        keys: &ResolvedFieldKeys,
        ctx: &LogContext,
        plaintext: &[u8],
    ) -> CoreResult<ProtectedValue> {
        self.check_write(keys)?;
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
        let parts = split(&keys.encryption, &value.stored_ciphertext)?;
        let input = log_input(&value.binding, ctx, &parts)?;
        self.verify(&keys.authentication, &input, &value.signature)?;
        self.decrypt(&keys.encryption, &parts)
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

    fn at(&self, index: usize) -> CoreResult<&dyn CryptoProvider> {
        self.chain
            .provider(index)
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    }

    // ------------------------------------------------------------------------- encryption

    fn encrypt(&self, key: &EncryptionKey, plaintext: &[u8]) -> CoreResult<Parts> {
        let iv_len = iv_len(&key.cipher)?;
        match &key.mode {
            EncryptionMode::Symmetric(handle) => {
                let p = self.owner(handle)?;
                let iv = p.random_bytes(iv_len)?;
                let ciphertext = p.encrypt(&key.cipher, handle, &iv, plaintext)?;
                Ok(Parts {
                    kem_ciphertext: None,
                    iv,
                    ciphertext,
                })
            }
            EncryptionMode::Kem {
                algorithm,
                public_key,
                ..
            } => {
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
                let p = self.owner(&dek)?;
                let iv = p.random_bytes(iv_len)?;
                let ciphertext = p.encrypt(&key.cipher, &dek, &iv, plaintext)?;
                Ok(Parts {
                    kem_ciphertext: Some(kem_ciphertext),
                    iv,
                    ciphertext,
                })
            }
        }
    }

    /// Called only after the signature or MAC has verified.
    fn decrypt(&self, key: &EncryptionKey, parts: &Parts) -> CoreResult<Zeroizing<Vec<u8>>> {
        let result = match &key.mode {
            EncryptionMode::Symmetric(handle) => {
                self.owner(handle)?
                    .decrypt(&key.cipher, handle, &parts.iv, &parts.ciphertext)
            }
            EncryptionMode::Kem {
                algorithm,
                public_key,
                private_key,
            } => {
                let private_key = private_key
                    .as_ref()
                    .ok_or(CryptoError::new(Reason::AlgorithmMismatch))?;
                let kem_ciphertext = parts
                    .kem_ciphertext
                    .as_deref()
                    .ok_or(CryptoError::new(Reason::ValueMalformed))?;
                let ctx = kem_ctx(&key.binding, algorithm, public_key, kem_ciphertext);
                let dek = match self.chain.resolve(algorithm)? {
                    Resolution::Direct(_) => {
                        let p = self.owner(private_key)?;
                        let z = p.kem_decapsulate(algorithm, private_key, kem_ciphertext)?;
                        derive_dek_handle(p, &[&z], &ctx, &key.cipher)?
                    }
                    Resolution::Composed { pq, classical } => {
                        let (pq, classical) = (self.at(pq)?, self.at(classical)?);
                        let z = hybrid::decapsulate(pq, classical, private_key, kem_ciphertext)?;
                        derive_dek_handle(pq, &z.ikm(), &ctx, &key.cipher)?
                    }
                };
                self.owner(&dek)?
                    .decrypt(&key.cipher, &dek, &parts.iv, &parts.ciphertext)
            }
        };
        result.map_err(|_| CryptoError::new(Reason::DecryptionFailed))
    }

    // ------------------------------------------------------------------------- authentication

    fn authenticate(&self, key: &AuthenticationKey, input: &[u8]) -> CoreResult<Vec<u8>> {
        let secret = key
            .secret
            .as_ref()
            .ok_or(CryptoError::new(Reason::AlgorithmMismatch))?;
        if is_mac(&key.algorithm) {
            return Ok(self.owner(secret)?.mac(&key.algorithm, secret, input)?);
        }
        match self.chain.resolve(&key.algorithm)? {
            Resolution::Direct(_) => {
                Ok(self
                    .owner(secret)?
                    .sign(&key.algorithm, secret, input, &[])?)
            }
            Resolution::Composed { pq, classical } => Ok(composite::sign(
                &key.algorithm,
                self.at(pq)?,
                self.at(classical)?,
                secret,
                input,
                &[],
            )?),
        }
    }

    fn verify(&self, key: &AuthenticationKey, input: &[u8], tag: &[u8]) -> CoreResult<()> {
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

fn field_input(binding: &Binding, ctx: &FieldContext, parts: &Parts) -> CoreResult<Vec<u8>> {
    Ok(DbField {
        key: binding.signed(),
        table: &ctx.table,
        column: &ctx.column,
        record_pk: &ctx.record_pk,
        row_version: ctx.row_version,
        payload: parts.payload(),
    }
    .signed_input()?)
}

fn log_input(binding: &Binding, ctx: &LogContext, parts: &Parts) -> CoreResult<Vec<u8>> {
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
