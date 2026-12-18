//! Error type for the core crate.

use std::fmt;

/// Errors raised while building canonical inputs or validating identifiers.
///
/// These are internal reasons (Blueprint Section 9.6): callers of the public library API see a
/// single uniform error, while the specific reason is logged under a correlation identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A UUID field was not in canonical lowercase 36-character form.
    NonCanonicalUuid(String),
    /// Input could not be parsed as a UUID in 36-character hyphenated form.
    InvalidUuid(String),
    /// A `key_label` did not match `^[a-z0-9][a-z0-9._:-]*$`.
    InvalidKeyLabel(String),
    /// A primary-key column value could not be canonicalized.
    InvalidRecordPk(String),
    /// A field exceeded the 2^32 - 1 byte limit of the length prefix.
    FieldTooLong(usize),
    /// A value was outside the range allowed by the format.
    OutOfRange(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NonCanonicalUuid(v) => write!(f, "UUID is not in canonical lowercase form: {v}"),
            Error::InvalidUuid(v) => write!(f, "not a 36-character hyphenated UUID: {v}"),
            Error::InvalidKeyLabel(v) => write!(f, "invalid key_label: {v}"),
            Error::InvalidRecordPk(v) => write!(f, "invalid record_pk value: {v}"),
            Error::FieldTooLong(n) => write!(f, "field of {n} bytes exceeds the length prefix"),
            Error::OutOfRange(what) => write!(f, "value out of range: {what}"),
        }
    }
}

impl std::error::Error for Error {}
