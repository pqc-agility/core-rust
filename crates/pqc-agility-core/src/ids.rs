//! Identifier rules (Blueprint Sections 8.1 and 9.1).
//!
//! * UUIDs are accepted in the 36-character hyphenated form in either case and emitted in
//!   lowercase (RFC 9562); every other textual form is rejected.
//! * `key_label` values are lowercase ASCII identifiers, because they enter signed inputs.
//! * `record_pk` values have one canonical string form per key column.

use crate::error::Error;

const HYPHENS: [usize; 4] = [8, 13, 18, 23];

fn is_uuid_shape(s: &str, lowercase_only: bool) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if HYPHENS.contains(&i) {
                *c == b'-'
            } else if lowercase_only {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Returns `true` if `s` is a UUID in canonical lowercase 36-character form.
pub fn is_canonical_uuid(s: &str) -> bool {
    is_uuid_shape(s, true)
}

/// Formats a UUIDv7 (RFC 9562) from a Unix millisecond timestamp and 10 random bytes from a CSPRNG.
pub fn uuid_v7(unix_ms: u64, random: &[u8; 10]) -> String {
    let [_, _, m0, m1, m2, m3, m4, m5] = unix_ms.to_be_bytes();
    let [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9] = *random;
    let b = [
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        0x70 | (r0 & 0x0f),
        r1,
        0x80 | (r2 & 0x3f),
        r3,
        r4,
        r5,
        r6,
        r7,
        r8,
        r9,
    ];
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or_default();
    format!(
        "{}-{}-{}-{}-{}",
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32)
    )
}

/// Normalizes a UUID received at an input boundary: accepts either case, returns lowercase.
pub fn normalize_uuid(input: &str) -> Result<String, Error> {
    if is_uuid_shape(input, false) {
        Ok(input.to_ascii_lowercase())
    } else {
        Err(Error::InvalidUuid(input.to_owned()))
    }
}

/// Validates a `key_label` against `^[a-z0-9][a-z0-9._:-]*$`.
pub fn validate_key_label(label: &str) -> Result<(), Error> {
    let mut chars = label.bytes();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_digit() || c.is_ascii_lowercase());
    let rest_ok = chars.all(|c| {
        c.is_ascii_digit() || c.is_ascii_lowercase() || matches!(c, b'.' | b'_' | b':' | b'-')
    });
    if first_ok && rest_ok {
        Ok(())
    } else {
        Err(Error::InvalidKeyLabel(label.to_owned()))
    }
}

/// One primary-key column value, before canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkColumn<'a> {
    /// A UUID key column (either case accepted).
    Uuid(&'a str),
    /// An integer key column, given as its decimal text (leading zeros allowed on input).
    Integer(&'a str),
    /// Any other key column, used as-is.
    Text(&'a str),
}

/// Returns the canonical string of each key column, in declared key-column order.
pub fn record_pk_parts(columns: &[PkColumn<'_>]) -> Result<Vec<String>, Error> {
    columns
        .iter()
        .map(|c| match c {
            PkColumn::Uuid(v) => normalize_uuid(v),
            PkColumn::Integer(v) => v
                .parse::<i128>()
                .map(|n| n.to_string())
                .map_err(|_| Error::InvalidRecordPk((*v).to_owned())),
            PkColumn::Text(v) => Ok((*v).to_owned()),
        })
        .collect()
}

/// Returns the value stored in `crypto_envelopes.record_pk` (Section 10): the single part for a
/// one-column key, or a JSON array of the parts without whitespace for a composite key.
pub fn sidecar_record_pk(parts: &[String]) -> String {
    if let [single] = parts {
        return single.clone();
    }
    let mut out = String::from("[");
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for ch in p.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_normalization() {
        assert_eq!(
            normalize_uuid("0190F1A2-7B3C-7D4E-8F50-123456789ABC").unwrap(),
            "0190f1a2-7b3c-7d4e-8f50-123456789abc"
        );
        assert!(normalize_uuid("{0190f1a2-7b3c-7d4e-8f50-123456789abc}").is_err());
    }

    #[test]
    fn composite_sidecar_form_escapes_json() {
        let parts = vec!["1001".to_owned(), "a\"b".to_owned()];
        assert_eq!(sidecar_record_pk(&parts), r#"["1001","a\"b"]"#);
    }
}
