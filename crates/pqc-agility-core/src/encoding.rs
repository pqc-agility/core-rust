//! Canonical byte encoding (Blueprint Section 9.1).
//!
//! Every field is serialized as `uint32_be(byte_length) || bytes`, and a canonical input is the
//! concatenation of its fields in the order defined for its domain. Absent optional fields are
//! encoded as zero-length fields and are never omitted.

use crate::error::Error;
use crate::ids::is_canonical_uuid;

/// One field of a canonical input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    /// A string, encoded as UTF-8 bytes.
    Utf8(&'a str),
    /// A UUID in canonical lowercase 36-character form, encoded as its ASCII bytes.
    Uuid(&'a str),
    /// A 4-byte big-endian unsigned integer.
    U32(u32),
    /// An 8-byte big-endian unsigned integer.
    U64(u64),
    /// Raw bytes.
    Bytes(&'a [u8]),
    /// An absent optional field, encoded with length zero.
    Absent,
}

impl<'a> Field<'a> {
    /// Encodes an optional string, using [`Field::Absent`] for `None`.
    pub fn opt_utf8(v: Option<&'a str>) -> Self {
        v.map_or(Field::Absent, Field::Utf8)
    }

    /// Encodes an optional UUID, using [`Field::Absent`] for `None`.
    pub fn opt_uuid(v: Option<&'a str>) -> Self {
        v.map_or(Field::Absent, Field::Uuid)
    }

    /// Encodes optional bytes, using [`Field::Absent`] for `None`.
    pub fn opt_bytes(v: Option<&'a [u8]>) -> Self {
        v.map_or(Field::Absent, Field::Bytes)
    }

    /// Encodes an optional 32-bit integer, using [`Field::Absent`] for `None`.
    pub fn opt_u32(v: Option<u32>) -> Self {
        v.map_or(Field::Absent, Field::U32)
    }

    /// Encodes an optional 64-bit integer, using [`Field::Absent`] for `None`.
    pub fn opt_u64(v: Option<u64>) -> Self {
        v.map_or(Field::Absent, Field::U64)
    }
}

/// Appends one field, length-prefixed, to `out`.
pub fn append_field(out: &mut Vec<u8>, field: &Field<'_>) -> Result<(), Error> {
    let mut push = |bytes: &[u8]| -> Result<(), Error> {
        let len = u32::try_from(bytes.len()).map_err(|_| Error::FieldTooLong(bytes.len()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
        Ok(())
    };
    match field {
        Field::Utf8(s) => push(s.as_bytes()),
        Field::Uuid(s) => {
            if !is_canonical_uuid(s) {
                return Err(Error::NonCanonicalUuid((*s).to_owned()));
            }
            push(s.as_bytes())
        }
        Field::U32(v) => push(&v.to_be_bytes()),
        Field::U64(v) => push(&v.to_be_bytes()),
        Field::Bytes(b) => push(b),
        Field::Absent => push(&[]),
    }
}

/// Encodes a list of fields as a canonical input.
pub fn canonical(fields: &[Field<'_>]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for f in fields {
        append_field(&mut out, f)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefix_removes_ambiguity() {
        let a = canonical(&[Field::Utf8("ab"), Field::Utf8("cde")]).unwrap();
        let b = canonical(&[Field::Utf8("abc"), Field::Utf8("de")]).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, [0, 0, 0, 2, b'a', b'b', 0, 0, 0, 3, b'c', b'd', b'e']);
    }

    #[test]
    fn absent_is_zero_length_and_integers_are_big_endian() {
        let c = canonical(&[Field::Absent, Field::U32(3), Field::U64(1)]).unwrap();
        assert_eq!(
            c,
            [
                0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1
            ]
        );
    }

    #[test]
    fn uppercase_uuid_is_rejected() {
        let e = canonical(&[Field::Uuid("0190F1A2-7B3C-7D4E-8F50-123456789ABC")]).unwrap_err();
        assert!(matches!(e, Error::NonCanonicalUuid(_)));
    }
}
