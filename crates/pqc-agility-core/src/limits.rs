//! Maximum sizes of inputs (Blueprint Section 9.9). Every value from outside the process—stored
//! values, wire envelopes, policy packs, contexts—is checked against these limits before it is
//! decoded, parsed, or processed, so oversized input fails with `InvalidInput` (or
//! `ValueMalformed` / `EnvelopeMalformed`) instead of consuming memory or time. Implementations in
//! other languages apply the same limits; a deployment may configure lower ones.

use crate::crypto_core::{
    CoreResult, CryptoError, FieldContext, LogContext, ProtectedValue, Reason,
};

/// Plaintext of a database field or log field, and a blind-index query value: 4 MiB.
pub const MAX_FIELD_PLAINTEXT: usize = 4 * 1024 * 1024;
/// A stored value (`[kem_ciphertext ||] IV || ciphertext`): the plaintext limit plus 4 KiB for the
/// KEM ciphertext (ML-KEM-1024: 1,568 bytes; post-quantum hybrid: 1,120 bytes) and the IV.
pub const MAX_STORED_VALUE: usize = MAX_FIELD_PLAINTEXT + 4 * 1024;
/// A signature or MAC: 64 KiB (SLH-DSA-SHA2-256f: 49,856 bytes).
pub const MAX_SIGNATURE: usize = 64 * 1024;
/// A blind index: 64 bytes (HMAC-SHA512 and KMAC256 output).
pub const MAX_BLIND_INDEX: usize = 64;
/// Text encodings expand by at most a factor of two (hexadecimal).
pub const MAX_ENCODING_EXPANSION: usize = 2;
/// Table, column, log stream, and log field names: 128 bytes.
pub const MAX_NAME: usize = 128;
/// Primary-key parts of one record.
pub const MAX_RECORD_PK_PARTS: usize = 16;
/// One primary-key part: 255 bytes.
pub const MAX_RECORD_PK_PART: usize = 255;
/// Columns of a compound blind index.
pub const MAX_COMPOUND_COLUMNS: usize = 16;
/// A `key_label`: 200 bytes (the schema's `varchar(200)`).
pub const MAX_KEY_LABEL: usize = 200;
/// A wire envelope as JSON text: 16 MiB.
pub const MAX_WIRE_ENVELOPE: usize = 16 * 1024 * 1024;
/// A wire payload before encryption: 8 MiB (its Base64 form stays within the envelope limit).
pub const MAX_WIRE_PAYLOAD: usize = 8 * 1024 * 1024;
/// A policy data pack as JSON text: 16 MiB.
pub const MAX_POLICY_PACK: usize = 16 * 1024 * 1024;

fn invalid<T>() -> CoreResult<T> {
    Err(CryptoError::new(Reason::InvalidInput))
}

/// A field or log plaintext (or query value) within [`MAX_FIELD_PLAINTEXT`].
pub fn check_plaintext(plaintext: &[u8]) -> CoreResult<()> {
    if plaintext.len() > MAX_FIELD_PLAINTEXT {
        return invalid();
    }
    Ok(())
}

/// A protected value within [`MAX_STORED_VALUE`], [`MAX_SIGNATURE`], and [`MAX_BLIND_INDEX`].
pub fn check_value(value: &ProtectedValue) -> CoreResult<()> {
    if value.stored_ciphertext.len() > MAX_STORED_VALUE
        || value.signature.len() > MAX_SIGNATURE
        || value
            .blind_index
            .as_ref()
            .is_some_and(|b| b.len() > MAX_BLIND_INDEX)
    {
        return Err(CryptoError::new(Reason::ValueMalformed));
    }
    Ok(())
}

/// Stored text no longer than `max_raw` bytes could encode to.
pub fn check_encoded(text: &str, max_raw: usize) -> CoreResult<()> {
    if text.len() > max_raw.saturating_mul(MAX_ENCODING_EXPANSION) {
        return Err(CryptoError::new(Reason::ValueMalformed));
    }
    Ok(())
}

fn record_pk_ok(parts: &[String]) -> bool {
    parts.len() <= MAX_RECORD_PK_PARTS && parts.iter().all(|p| p.len() <= MAX_RECORD_PK_PART)
}

/// A field context within [`MAX_NAME`], [`MAX_RECORD_PK_PARTS`], and [`MAX_RECORD_PK_PART`].
pub fn check_field_context(ctx: &FieldContext) -> CoreResult<()> {
    if ctx.table.len() > MAX_NAME || ctx.column.len() > MAX_NAME || !record_pk_ok(&ctx.record_pk) {
        return invalid();
    }
    Ok(())
}

/// A log context within [`MAX_NAME`].
pub fn check_log_context(ctx: &LogContext) -> CoreResult<()> {
    if ctx.log_stream.len() > MAX_NAME
        || ctx.field_name.len() > MAX_NAME
        || ctx.log_event_id.len() > MAX_RECORD_PK_PART
    {
        return invalid();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::crypto_core::Binding;

    fn value(ct: usize, sig: usize, bi: Option<usize>) -> ProtectedValue {
        ProtectedValue {
            binding: Binding {
                org_id: None,
                key_label: "l".into(),
                key_version: 1,
            },
            stored_ciphertext: vec![0; ct],
            signature: vec![0; sig],
            blind_index: bi.map(|n| vec![0; n]),
            row_version: None,
        }
    }

    #[test]
    fn boundaries() {
        assert!(check_plaintext(&vec![0; MAX_FIELD_PLAINTEXT]).is_ok());
        assert!(check_plaintext(&vec![0; MAX_FIELD_PLAINTEXT + 1]).is_err());
        assert!(
            check_value(&value(
                MAX_STORED_VALUE,
                MAX_SIGNATURE,
                Some(MAX_BLIND_INDEX)
            ))
            .is_ok()
        );
        for v in [
            value(MAX_STORED_VALUE + 1, 1, None),
            value(1, MAX_SIGNATURE + 1, None),
            value(1, 1, Some(MAX_BLIND_INDEX + 1)),
        ] {
            assert_eq!(
                check_value(&v).unwrap_err().reason(),
                Reason::ValueMalformed
            );
        }
        assert!(check_encoded(&"a".repeat(128), MAX_BLIND_INDEX).is_ok());
        assert!(check_encoded(&"a".repeat(129), MAX_BLIND_INDEX).is_err());
        let ctx = |table: usize, parts: usize, part: usize| FieldContext {
            table: "t".repeat(table),
            column: "c".into(),
            record_pk: vec!["p".repeat(part); parts],
            row_version: None,
        };
        assert!(
            check_field_context(&ctx(MAX_NAME, MAX_RECORD_PK_PARTS, MAX_RECORD_PK_PART)).is_ok()
        );
        assert!(check_field_context(&ctx(MAX_NAME + 1, 1, 1)).is_err());
        assert!(check_field_context(&ctx(1, MAX_RECORD_PK_PARTS + 1, 1)).is_err());
        assert!(check_field_context(&ctx(1, 1, MAX_RECORD_PK_PART + 1)).is_err());
        let log = |n: usize| LogContext {
            log_stream: "s".repeat(n),
            field_name: "f".into(),
            log_event_id: "0190f1a2-7b3c-7d4e-8f50-123456789abc".into(),
        };
        assert!(check_log_context(&log(MAX_NAME)).is_ok());
        assert!(check_log_context(&log(MAX_NAME + 1)).is_err());
    }
}
