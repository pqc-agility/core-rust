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

/// Canonical form of `details_json` (RFC 8785, JSON Canonicalization Scheme): object members
/// sorted by the UTF-16 code units of their names, no insignificant whitespace, strings escaped as
/// in RFC 8785. Numbers are restricted to integers, so every database that preserves JSON values
/// reproduces the same text. The audit hash covers this form; verification parses the stored
/// value and canonicalizes it again, whatever formatting the database applied.
pub fn canonical_details(value: &serde_json::Value) -> Result<String, Error> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Parses stored details and returns their canonical form.
pub fn canonical_details_from_str(stored: &str) -> Result<String, Error> {
    let value: serde_json::Value = serde_json::from_str(stored)
        .map_err(|_| Error::OutOfRange("details_json is not valid JSON"))?;
    canonical_details(&value)
}

fn write_canonical(value: &serde_json::Value, out: &mut String) -> Result<(), Error> {
    use serde_json::Value;
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(Error::OutOfRange("details_json numbers must be integers"));
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(name, out);
                out.push(':');
                let member = members
                    .get(name)
                    .ok_or(Error::OutOfRange("details_json member"))?;
                write_canonical(member, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}
