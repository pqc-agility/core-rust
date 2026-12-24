//! Typed builders for the canonical signed inputs (Blueprint Sections 9.3, 9.5, and 9.7).
//!
//! Each builder fixes the field order of its domain, so callers cannot assemble a signed input
//! with fields out of order, missing, or in a non-canonical form.

use crate::encoding::{Field, canonical};
use crate::error::Error;
use crate::ids::validate_key_label;

/// Key binding carried in every signed input.
#[derive(Debug, Clone, Copy)]
pub struct KeyBinding<'a> {
    /// Tenant identifier; `None` for application-scope keys.
    pub org_id: Option<&'a str>,
    /// Key label (lowercase ASCII identifier).
    pub key_label: &'a str,
    /// Key version (lock-step across the key tables).
    pub key_version: u32,
}

/// Protected payload: optional KEM ciphertext, IV, and ciphertext.
#[derive(Debug, Clone, Copy)]
pub struct Payload<'a> {
    /// KEM ciphertext (Mode B only).
    pub kem_ciphertext: Option<&'a [u8]>,
    /// Initialization vector or nonce.
    pub iv: &'a [u8],
    /// Ciphertext.
    pub ciphertext: &'a [u8],
}

/// `DB_FIELD:v1` signed input (Section 9.3).
#[derive(Debug, Clone)]
pub struct DbField<'a> {
    /// Key binding.
    pub key: KeyBinding<'a>,
    /// Table name.
    pub table: &'a str,
    /// Column name.
    pub column: &'a str,
    /// Canonical primary-key parts (one for a single-column key; see [`crate::ids::record_pk_parts`]).
    pub record_pk: &'a [String],
    /// Optional per-row version counter.
    pub row_version: Option<u32>,
    /// Protected payload.
    pub payload: Payload<'a>,
}

impl DbField<'_> {
    /// Builds the canonical signed input.
    pub fn signed_input(&self) -> Result<Vec<u8>, Error> {
        self.build(None)
    }

    fn build(&self, subject: Option<(&str, &str, Option<&[u8]>)>) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key.key_label)?;
        if self.record_pk.is_empty() {
            return Err(Error::InvalidRecordPk("empty".into()));
        }
        let mut f = match subject {
            None => vec![Field::Utf8("DB_FIELD:v1"), Field::opt_uuid(self.key.org_id)],
            Some((data_subject_id, subject_key_id, None)) => vec![
                Field::Utf8("DB_FIELD_SUBJECT:v1"),
                Field::opt_uuid(self.key.org_id),
                Field::Uuid(data_subject_id),
                Field::Uuid(subject_key_id),
            ],
            Some((data_subject_id, subject_key_id, Some(commitment))) => vec![
                Field::Utf8("DB_FIELD_SUBJECT:v2"),
                Field::opt_uuid(self.key.org_id),
                Field::Uuid(data_subject_id),
                Field::Uuid(subject_key_id),
                Field::Bytes(commitment),
            ],
        };
        f.extend([
            Field::Utf8(self.key.key_label),
            Field::U32(self.key.key_version),
            Field::Utf8(self.table),
            Field::Utf8(self.column),
        ]);
        f.extend(self.record_pk.iter().map(|p| Field::Utf8(p)));
        f.extend([
            Field::opt_u32(self.row_version),
            Field::opt_bytes(self.payload.kem_ciphertext),
            Field::Bytes(self.payload.iv),
            Field::Bytes(self.payload.ciphertext),
        ]);
        canonical(&f)
    }
}

/// `DB_FIELD_SUBJECT:v2` signed input (Section 9.2, Mode C): the `DB_FIELD:v1` fields with
/// `data_subject_id`, `subject_key_id`, and the subject key commitment after `org_id`, so a value
/// read under another subject's key, or under a key that replaced an erased one, fails
/// verification, and a value opened with the wrong subject key fails the commitment check instead
/// of decrypting to wrong plaintext. Without a commitment it is the `DB_FIELD_SUBJECT:v1` input of
/// values written before the commitment existed.
#[derive(Debug, Clone)]
pub struct DbSubjectField<'a> {
    /// The field.
    pub field: DbField<'a>,
    /// Surrogate data-subject identifier (canonical lowercase UUID).
    pub data_subject_id: &'a str,
    /// `data_subject_keys.subject_key_id` of the key that encrypted the value.
    pub subject_key_id: &'a str,
    /// The subject key commitment (`DB_FIELD_SUBJECT:v2`); `None` for a `v1` value.
    pub commitment: Option<&'a [u8]>,
}

impl DbSubjectField<'_> {
    /// Builds the canonical signed input.
    pub fn signed_input(&self) -> Result<Vec<u8>, Error> {
        self.field.build(Some((
            self.data_subject_id,
            self.subject_key_id,
            self.commitment,
        )))
    }
}

/// `BLIND_INDEX:v1` input (Section 9.3). `record_pk` is deliberately excluded.
#[derive(Debug, Clone, Copy)]
pub struct BlindIndex<'a> {
    /// Key binding of the blind-index key.
    pub key: KeyBinding<'a>,
    /// Table name.
    pub table: &'a str,
    /// Column name.
    pub column: &'a str,
    /// Plaintext after the field's normalization rule has been applied.
    pub normalized_plaintext: &'a str,
}

impl BlindIndex<'_> {
    /// Builds the canonical blind-index input.
    pub fn input(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key.key_label)?;
        canonical(&[
            Field::Utf8("BLIND_INDEX:v1"),
            Field::opt_uuid(self.key.org_id),
            Field::Utf8(self.key.key_label),
            Field::U32(self.key.key_version),
            Field::Utf8(self.table),
            Field::Utf8(self.column),
            Field::Utf8(self.normalized_plaintext),
        ])
    }
}

/// `BLIND_INDEX_COMPOUND:v1` input (Section 9.3): one blind index over several columns, each value
/// already normalized with the field's rule, in the policy's declared column order.
#[derive(Debug, Clone, Copy)]
pub struct BlindIndexCompound<'a> {
    /// Key binding of the blind-index key.
    pub key: KeyBinding<'a>,
    /// Table name.
    pub table: &'a str,
    /// `(column, normalized value)` pairs in declared order.
    pub parts: &'a [(&'a str, &'a str)],
}

impl BlindIndexCompound<'_> {
    /// Builds the canonical input.
    pub fn input(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key.key_label)?;
        let count = u32::try_from(self.parts.len())
            .map_err(|_| Error::OutOfRange("compound part count"))?;
        if count < 2 {
            return Err(Error::OutOfRange(
                "compound blind index needs at least two columns",
            ));
        }
        let mut fields = vec![
            Field::Utf8("BLIND_INDEX_COMPOUND:v1"),
            Field::opt_uuid(self.key.org_id),
            Field::Utf8(self.key.key_label),
            Field::U32(self.key.key_version),
            Field::Utf8(self.table),
            Field::U32(count),
        ];
        for (column, value) in self.parts {
            fields.push(Field::Utf8(column));
            fields.push(Field::Utf8(value));
        }
        canonical(&fields)
    }
}

/// Wire channels of `WIRE:v1` (Section 9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// B2B and payment APIs.
    B2b,
    /// WebSockets.
    Ws,
    /// WebTransport streams.
    Wt,
    /// Webhooks.
    Webhook,
}

impl Channel {
    /// The channel's wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::B2b => "b2b",
            Channel::Ws => "ws",
            Channel::Wt => "wt",
            Channel::Webhook => "webhook",
        }
    }
}

/// `WIRE:v1` signed input (Section 9.5). Fields a channel does not use are `None`.
#[derive(Debug, Clone, Copy)]
pub struct Wire<'a> {
    /// Channel.
    pub channel: Channel,
    /// Sender organization.
    pub sender_org_id: &'a str,
    /// Receiver organization.
    pub receiver_org_id: &'a str,
    /// Sender's signature or MAC key label.
    pub signer_key_label: &'a str,
    /// Sender's key version.
    pub signer_key_version: u32,
    /// Label of the key protecting the payload.
    pub recipient_key_label: &'a str,
    /// Version of the key protecting the payload.
    pub recipient_key_version: u32,
    /// Idempotency key or webhook id (b2b, webhook).
    pub message_id: Option<&'a str>,
    /// `METHOD /path?query` (b2b, webhook).
    pub endpoint: Option<&'a str>,
    /// Session identifier (ws, wt).
    pub session_id: Option<&'a str>,
    /// Stream identifier (wt).
    pub stream_id: Option<u64>,
    /// Strictly increasing sequence (ws, wt).
    pub sequence: Option<u64>,
    /// Sender timestamp in milliseconds since the Unix epoch.
    pub timestamp_epoch_ms: u64,
    /// Protected payload.
    pub payload: Payload<'a>,
}

impl Wire<'_> {
    /// Builds the canonical signed input.
    pub fn signed_input(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.signer_key_label)?;
        validate_key_label(self.recipient_key_label)?;
        canonical(&[
            Field::Utf8("WIRE:v1"),
            Field::Utf8(self.channel.as_str()),
            Field::Uuid(self.sender_org_id),
            Field::Uuid(self.receiver_org_id),
            Field::Utf8(self.signer_key_label),
            Field::U32(self.signer_key_version),
            Field::Utf8(self.recipient_key_label),
            Field::U32(self.recipient_key_version),
            Field::opt_uuid(self.message_id),
            Field::opt_utf8(self.endpoint),
            Field::opt_utf8(self.session_id),
            Field::opt_u64(self.stream_id),
            Field::opt_u64(self.sequence),
            Field::U64(self.timestamp_epoch_ms),
            Field::opt_bytes(self.payload.kem_ciphertext),
            Field::Bytes(self.payload.iv),
            Field::Bytes(self.payload.ciphertext),
        ])
    }
}

/// `LOG_FIELD:v1` signed input (Section 9.7).
#[derive(Debug, Clone, Copy)]
pub struct LogField<'a> {
    /// Key binding.
    pub key: KeyBinding<'a>,
    /// Log stream name.
    pub log_stream: &'a str,
    /// Field name within the log entry.
    pub field_name: &'a str,
    /// Log event identifier (plays the role of `record_pk`).
    pub log_event_id: &'a str,
    /// Protected payload.
    pub payload: Payload<'a>,
}

impl LogField<'_> {
    /// Builds the canonical signed input.
    pub fn signed_input(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key.key_label)?;
        canonical(&[
            Field::Utf8("LOG_FIELD:v1"),
            Field::opt_uuid(self.key.org_id),
            Field::Utf8(self.key.key_label),
            Field::U32(self.key.key_version),
            Field::Utf8(self.log_stream),
            Field::Utf8(self.field_name),
            Field::Uuid(self.log_event_id),
            Field::Absent, // row_version is not used for log fields
            Field::opt_bytes(self.payload.kem_ciphertext),
            Field::Bytes(self.payload.iv),
            Field::Bytes(self.payload.ciphertext),
        ])
    }
}
