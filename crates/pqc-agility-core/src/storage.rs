//! Storage binding (Blueprint Section 10, `IStorageBindingAdapter`): where a protected field's
//! ciphertext, signature, blind index, and key references are stored.
//!
//! * Pattern A (inline): the columns sit on the business table.
//! * Pattern B (sidecar): the business table stays unchanged; a `crypto_envelopes` table keyed by
//!   (service, table, record primary key, column) holds them.
//!
//! Values cross this port in their stored text form ([`StoredValue`]): ciphertext, signature, and
//! blind index encoded per the key version's `output_encoding`, `ds_output_encoding`, and
//! `bi_output_encoding` (raw bytes inside, encoding at the edge, Section 9.1). The engine converts
//! between [`ProtectedValue`](crate::crypto_core::ProtectedValue) and [`StoredValue`] and produces
//! encoded blind indexes for queries, so adapters never need key metadata.
//!
//! On data-subject erasure the application clears the subject's blind indexes for the erased key
//! labels ([`StorageBinding::clear_blind_indexes_for_subject`], Section 9.8 step 3); labels still
//! under retention keep theirs.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::crypto_core::{Binding, FieldContext};
use crate::engine::{StoreError, StoreResult};

/// Text encoding of a stored byte string (`HEX` | `BASE64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextEncoding {
    /// Standard Base64 with padding (RFC 4648 Section 4).
    #[default]
    Base64,
    /// Lowercase hexadecimal (uppercase is accepted when decoding).
    Hex,
}

impl TextEncoding {
    /// Parses the schema value (`BASE64`, `HEX`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "BASE64" => Some(Self::Base64),
            "HEX" => Some(Self::Hex),
            _ => None,
        }
    }

    /// Encodes bytes.
    pub fn encode(self, bytes: &[u8]) -> String {
        match self {
            Self::Base64 => STANDARD.encode(bytes),
            Self::Hex => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    /// Decodes text; `None` if it is not valid in this encoding.
    pub fn decode(self, text: &str) -> Option<Vec<u8>> {
        match self {
            Self::Base64 => STANDARD.decode(text).ok(),
            Self::Hex => {
                let bytes = text.as_bytes();
                let (pairs, rest) = bytes.as_chunks::<2>();
                if !rest.is_empty() || !bytes.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                pairs
                    .iter()
                    .map(|p| {
                        std::str::from_utf8(p)
                            .ok()
                            .and_then(|s| u8::from_str_radix(s, 16).ok())
                    })
                    .collect()
            }
        }
    }
}

/// The encodings of one key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValueEncodings {
    /// `output_encoding` (ciphertext with its IV and, in Mode B, the KEM ciphertext).
    pub value: TextEncoding,
    /// `ds_output_encoding` (signature or MAC).
    pub signature: TextEncoding,
    /// `bi_output_encoding` (blind index).
    pub blind_index: TextEncoding,
}

/// A protected field in its stored text form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredValue {
    /// Key binding (`org_id`, `key_label`, `key_version`).
    pub binding: Binding,
    /// Encoded `[kem_ciphertext ||] IV || ciphertext`.
    pub ciphertext: String,
    /// Encoded signature or MAC (`*_ds`).
    pub signature: String,
    /// Encoded blind index (`*_bi`), for searchable fields; `None` once cleared.
    pub blind_index: Option<String>,
    /// The row version the value was written under.
    pub row_version: Option<u32>,
}

/// Canonical primary-key parts of a business row (Section 9.1).
pub type RecordPk = Vec<String>;

/// Upper bound on the number of blind indexes in one lookup.
pub const MAX_BLIND_INDEX_LOOKUP: usize = 64;

/// Longest `record_pk` the sidecar stores.
pub const MAX_RECORD_PK_LEN: usize = 255;

/// The sidecar form of a record key: the single part itself, or a JSON array of the parts for a
/// composite key (Section 10). A single part starting with `[` is refused, so the two forms never
/// collide.
pub fn record_pk_string(parts: &[String]) -> Option<String> {
    if parts.len() > crate::limits::MAX_RECORD_PK_PARTS {
        return None;
    }
    let s = match parts {
        [] => return None,
        [one] if one.is_empty() || one.starts_with('[') => return None,
        [one] => one.clone(),
        many => serde_json::to_string(many).ok()?,
    };
    (s.len() <= MAX_RECORD_PK_LEN).then_some(s)
}

/// Parses the sidecar form of a record key.
pub fn parse_record_pk(s: &str) -> Option<RecordPk> {
    if s.starts_with('[') {
        let parts: Vec<String> = serde_json::from_str(s).ok()?;
        (parts.len() >= 2).then_some(parts)
    } else if s.is_empty() {
        None
    } else {
        Some(vec![s.to_owned()])
    }
}

/// `IStorageBindingAdapter`: one adapter per service. Every write of a co-located store should
/// share the business row's transaction (adapters expose transaction-scoped variants).
pub trait StorageBinding: Send + Sync {
    /// Stores (inserts or replaces) a field's value. `data_subject_id` names the person the row
    /// belongs to (any mode), so the subject's blind indexes can be cleared on erasure.
    fn write(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()>;
    /// Reads a field's value; `None` when absent. A missing value fails closed in the engine.
    fn read(&self, ctx: &FieldContext) -> StoreResult<Option<StoredValue>>;
    /// Removes a field's value (sidecar: the envelope; inline: the protected columns are
    /// cleared). Returns the number of values removed.
    fn delete(&self, ctx: &FieldContext) -> StoreResult<u64>;
    /// Records whose column holds any of the encoded blind indexes (at most
    /// [`MAX_BLIND_INDEX_LOOKUP`]).
    fn find_by_blind_index(
        &self,
        table: &str,
        column: &str,
        blind_indexes: &[String],
    ) -> StoreResult<Vec<RecordPk>>;
    /// Clears a data subject's blind indexes, for the given key labels or all (`None`); returns
    /// the number of values cleared.
    fn clear_blind_indexes_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_labels: Option<&[String]>,
    ) -> StoreResult<u64>;
}

/// A protected value read for rotation (Section 11), with the row it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRow {
    /// Canonical primary-key parts of the business row.
    pub record_pk: RecordPk,
    /// The value as stored.
    pub value: StoredValue,
    /// The row's data subject, when recorded (required for Mode C fields).
    pub data_subject_id: Option<String>,
}

/// Upper bound on a rotation batch.
pub const MAX_ROTATION_BATCH: u32 = 10_000;

/// Read side for rotation workers, normally on a read replica of the source database (Section 11
/// step 3): values of one field still under an older key version, in record-key order.
pub trait RotationSource: Send + Sync {
    /// Up to `limit` values of `table.column` for (`org_id`, `key_label`) with
    /// `key_version < below_version`, after the record key `after` (keyset paging), ordered by
    /// record key.
    #[allow(clippy::too_many_arguments)]
    fn scan_for_rotation(
        &self,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        key_label: &str,
        below_version: u32,
        after: Option<&[String]>,
        limit: u32,
    ) -> StoreResult<Vec<RotationRow>>;
}

/// Validates a lookup list.
pub fn check_lookup(blind_indexes: &[String]) -> StoreResult<()> {
    if blind_indexes.is_empty()
        || blind_indexes.len() > MAX_BLIND_INDEX_LOOKUP
        || blind_indexes.iter().any(String::is_empty)
    {
        return Err(StoreError("blind-index lookup list".into()));
    }
    Ok(())
}

// ----------------------------------------------------------------------------- memory adapter

type FieldKey = (String, String, String);

#[derive(Debug, Clone)]
struct Entry {
    value: StoredValue,
    data_subject_id: Option<String>,
}

/// In-memory sidecar (tests, examples).
#[derive(Debug, Default)]
pub struct MemoryStorageBinding {
    inner: Mutex<HashMap<FieldKey, Entry>>,
}

impl MemoryStorageBinding {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> MutexGuard<'_, HashMap<FieldKey, Entry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn key(table: &str, column: &str, record_pk: &[String]) -> StoreResult<FieldKey> {
        let pk = record_pk_string(record_pk).ok_or(StoreError("record_pk".into()))?;
        Ok((table.to_owned(), column.to_owned(), pk))
    }
}

impl StorageBinding for MemoryStorageBinding {
    fn write(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let k = Self::key(&ctx.table, &ctx.column, &ctx.record_pk)?;
        self.map().insert(
            k,
            Entry {
                value: value.clone(),
                data_subject_id: data_subject_id.map(str::to_owned),
            },
        );
        Ok(())
    }

    fn read(&self, ctx: &FieldContext) -> StoreResult<Option<StoredValue>> {
        let k = Self::key(&ctx.table, &ctx.column, &ctx.record_pk)?;
        Ok(self.map().get(&k).map(|e| e.value.clone()))
    }

    fn delete(&self, ctx: &FieldContext) -> StoreResult<u64> {
        let k = Self::key(&ctx.table, &ctx.column, &ctx.record_pk)?;
        Ok(u64::from(self.map().remove(&k).is_some()))
    }

    fn find_by_blind_index(
        &self,
        table: &str,
        column: &str,
        blind_indexes: &[String],
    ) -> StoreResult<Vec<RecordPk>> {
        check_lookup(blind_indexes)?;
        let mut out: Vec<RecordPk> = self
            .map()
            .iter()
            .filter(|((t, c, _), e)| {
                t == table
                    && c == column
                    && e.value
                        .blind_index
                        .as_ref()
                        .is_some_and(|b| blind_indexes.contains(b))
            })
            .filter_map(|((_, _, pk), _)| parse_record_pk(pk))
            .collect();
        out.sort();
        Ok(out)
    }

    fn clear_blind_indexes_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_labels: Option<&[String]>,
    ) -> StoreResult<u64> {
        let mut n: u64 = 0;
        for e in self.map().values_mut() {
            let matches = e.data_subject_id.as_deref() == Some(data_subject_id)
                && e.value.binding.org_id.as_deref() == org_id
                && key_labels.is_none_or(|l| l.contains(&e.value.binding.key_label))
                && e.value.blind_index.is_some();
            if matches {
                e.value.blind_index = None;
                n = n.saturating_add(1);
            }
        }
        Ok(n)
    }
}

impl RotationSource for MemoryStorageBinding {
    fn scan_for_rotation(
        &self,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        key_label: &str,
        below_version: u32,
        after: Option<&[String]>,
        limit: u32,
    ) -> StoreResult<Vec<RotationRow>> {
        let after = match after {
            Some(a) => Some(record_pk_string(a).ok_or(StoreError("record_pk".into()))?),
            None => None,
        };
        let mut rows: Vec<(String, RotationRow)> = self
            .map()
            .iter()
            .filter(|((t, c, pk), e)| {
                let b = &e.value.binding;
                t == table
                    && c == column
                    && b.org_id.as_deref() == org_id
                    && b.key_label == key_label
                    && b.key_version < below_version
                    && after.as_ref().is_none_or(|a| pk > a)
            })
            .filter_map(|((_, _, pk), e)| {
                Some((
                    pk.clone(),
                    RotationRow {
                        record_pk: parse_record_pk(pk)?,
                        value: e.value.clone(),
                        data_subject_id: e.data_subject_id.clone(),
                    },
                ))
            })
            .collect();
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        Ok(rows
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(_, r)| r)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn encodings_round_trip() {
        let bytes = [0u8, 1, 0x7f, 0x80, 0xfe, 0xff];
        for e in [TextEncoding::Base64, TextEncoding::Hex] {
            assert_eq!(e.decode(&e.encode(&bytes)).unwrap(), bytes);
        }
        assert_eq!(TextEncoding::Hex.encode(&bytes), "00017f80feff");
        assert_eq!(TextEncoding::Base64.encode(&bytes), "AAF/gP7/");
        assert_eq!(TextEncoding::Hex.decode("00017F80FEFF").unwrap(), bytes);
        for bad in ["0", "0g", "+1", " 1", "zz"] {
            assert!(TextEncoding::Hex.decode(bad).is_none(), "{bad}");
        }
        assert!(TextEncoding::Base64.decode("AAF/gP7").is_none());
        assert_eq!(TextEncoding::parse("HEX"), Some(TextEncoding::Hex));
        assert_eq!(TextEncoding::parse("hex"), None);
    }

    #[test]
    fn record_pk_forms() {
        let one = vec!["0190f1a2-0000-7000-8000-000000000001".to_owned()];
        assert_eq!(record_pk_string(&one).unwrap(), one[0]);
        let two = vec!["42".to_owned(), "7".to_owned()];
        let s = record_pk_string(&two).unwrap();
        assert_eq!(s, r#"["42","7"]"#);
        assert_eq!(parse_record_pk(&s).unwrap(), two);
        assert_eq!(parse_record_pk("42").unwrap(), vec!["42".to_owned()]);
        assert!(record_pk_string(&[]).is_none());
        assert!(record_pk_string(&["[x".to_owned()]).is_none());
        assert!(record_pk_string(&["".to_owned()]).is_none());
        assert!(record_pk_string(&["x".repeat(256)]).is_none());
        assert!(parse_record_pk(r#"["only"]"#).is_none());
        assert!(parse_record_pk("").is_none());
    }

    fn value(label: &str, bi: &str) -> StoredValue {
        StoredValue {
            binding: Binding {
                org_id: None,
                key_label: label.into(),
                key_version: 1,
            },
            ciphertext: "c".into(),
            signature: "s".into(),
            blind_index: Some(bi.into()),
            row_version: None,
        }
    }

    fn ctx(column: &str, pk: &str) -> FieldContext {
        FieldContext {
            table: "customers".into(),
            column: column.into(),
            record_pk: vec![pk.into()],
            row_version: None,
        }
    }

    #[test]
    fn memory_binding() {
        let s = MemoryStorageBinding::new();
        s.write(&ctx("email", "1"), &value("kyc", "a"), Some("alice"))
            .unwrap();
        s.write(&ctx("newsletter", "1"), &value("mkt", "b"), Some("alice"))
            .unwrap();
        s.write(&ctx("email", "2"), &value("kyc", "c"), Some("bob"))
            .unwrap();
        assert_eq!(
            s.find_by_blind_index("customers", "email", &["a".into(), "c".into()])
                .unwrap(),
            vec![vec!["1".to_owned()], vec!["2".to_owned()]]
        );
        assert!(s.find_by_blind_index("customers", "email", &[]).is_err());
        // Only the erased label's blind indexes are cleared.
        assert_eq!(
            s.clear_blind_indexes_for_subject(None, "alice", Some(&["mkt".to_owned()]))
                .unwrap(),
            1
        );
        assert!(
            s.find_by_blind_index("customers", "newsletter", &["b".into()])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            s.read(&ctx("email", "1"))
                .unwrap()
                .unwrap()
                .blind_index
                .as_deref(),
            Some("a")
        );
        assert_eq!(
            s.clear_blind_indexes_for_subject(None, "alice", None)
                .unwrap(),
            1
        );
        assert_eq!(s.delete(&ctx("email", "1")).unwrap(), 1);
        assert!(s.read(&ctx("email", "1")).unwrap().is_none());
    }
}
