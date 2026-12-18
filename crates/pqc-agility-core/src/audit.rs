//! `AUDIT_EVENT:v1` hash chain of the key lifecycle audit log (interface contracts, Section 4.4).
//!
//! `row_hash = SHA-256(prev_row_hash || canonical event)`; the first event's `prev_row_hash` is 32
//! zero bytes. The chain links define the order of the log.

use sha2::{Digest, Sha256};

use crate::encoding::{Field, canonical};
use crate::error::Error;

/// `prev_row_hash` of the first event in a chain.
pub const GENESIS: [u8; 32] = [0u8; 32];

/// One audit event, as stored in `key_lifecycle_audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct AuditEvent<'a> {
    /// Event identifier.
    pub audit_event_id: &'a str,
    /// Event type, e.g., `key_version_added`.
    pub event_type: &'a str,
    /// Tenant identifier, if any.
    pub org_id: Option<&'a str>,
    /// Key label, if any.
    pub key_label: Option<&'a str>,
    /// Key version, if any.
    pub key_version: Option<u32>,
    /// Target table, if any.
    pub target_table: Option<&'a str>,
    /// Target row identifier, if any.
    pub target_id: Option<&'a str>,
    /// Previous value, if any.
    pub old_value: Option<&'a str>,
    /// New value, if any.
    pub new_value: Option<&'a str>,
    /// Change ticket or approval reference, if any.
    pub request_ref: Option<&'a str>,
    /// Details as stored (UTF-8 JSON text), if any.
    pub details_json: Option<&'a str>,
    /// Actor identifier.
    pub actor: &'a str,
    /// Event time in milliseconds since the Unix epoch.
    pub event_datetime_epoch: u64,
}

impl AuditEvent<'_> {
    /// Builds the canonical event encoding.
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        canonical(&[
            Field::Utf8("AUDIT_EVENT:v1"),
            Field::Uuid(self.audit_event_id),
            Field::Utf8(self.event_type),
            Field::opt_uuid(self.org_id),
            Field::opt_utf8(self.key_label),
            Field::opt_u32(self.key_version),
            Field::opt_utf8(self.target_table),
            Field::opt_uuid(self.target_id),
            Field::opt_utf8(self.old_value),
            Field::opt_utf8(self.new_value),
            Field::opt_utf8(self.request_ref),
            Field::opt_utf8(self.details_json),
            Field::Uuid(self.actor),
            Field::U64(self.event_datetime_epoch),
        ])
    }

    /// Computes this event's `row_hash` given the previous row's hash.
    pub fn row_hash(&self, prev_row_hash: &[u8; 32]) -> Result<[u8; 32], Error> {
        let mut h = Sha256::new();
        h.update(prev_row_hash);
        h.update(self.canonical()?);
        Ok(h.finalize().into())
    }
}
