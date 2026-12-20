//! Shared setup for the fuzz targets: one in-memory engine with provisioned keys, built once.
//!
//! Every target feeds untrusted bytes to a parser or an open/verify path and only requires that
//! it returns (an error is a correct outcome); a panic, an abort, or a sanitizer report is a bug.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, OnceLock};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, LogContext};
use pqc_agility_core::engine::{BlindIndexMode, Engine, FieldPolicy, SubjectPorts, SystemClock};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

/// Organization of every provisioned key.
pub const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
/// Mode A label (HMAC signatures, blind index).
pub const LABEL_A: &str = "fuzz-mac";
/// Mode A label with ML-DSA-65 signatures.
pub const LABEL_SIG: &str = "fuzz-sig";
/// Mode B label (ML-KEM-768).
pub const LABEL_KEM: &str = "fuzz-kem";

/// The engine, built on first use.
pub fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let chain = Arc::new(ProviderChain::new(
            vec![
                Arc::new(AwsLcProvider::new().unwrap()),
                Arc::new(RustCryptoProvider::new()),
            ],
            false,
        ));
        let store = Arc::new(MemoryStore::new());
        for (label, ds, kem, subject_kek) in [
            (LABEL_A, "HMAC-SHA512", None, true),
            (LABEL_SIG, "ML-DSA-65", None, false),
            (LABEL_KEM, "ML-DSA-65", Some("ML-KEM-768"), false),
        ] {
            store
                .provision(
                    &chain,
                    &Binding {
                        org_id: Some(ORG.into()),
                        key_label: label.into(),
                        key_version: 1,
                    },
                    &KeySetSpec {
                        cipher: "AES-256-CTR".into(),
                        kem: kem.map(Into::into),
                        ds_algorithm: ds.into(),
                        blind_index: Some("HMAC-SHA512".into()),
                        subject_kek,
                    },
                )
                .unwrap();
        }
        for (column, label, subject) in [
            ("a", LABEL_A, false),
            ("sig", LABEL_SIG, false),
            ("kem", LABEL_KEM, false),
            ("subject", LABEL_A, true),
        ] {
            store.put_policy(
                "fuzz",
                "t",
                column,
                FieldPolicy {
                    key_label: label.into(),
                    data_subject_scope: subject,
                    blind_index: BlindIndexMode::Standalone,
                    normalization_rule: Some("nfc_trim_lower".into()),
                    compound_columns: Vec::new(),
                    active: true,
                },
            );
        }
        Engine::new(
            "fuzz",
            chain.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            Arc::new(SystemClock),
            3600,
        )
        .with_data_subjects(SubjectPorts {
            keys: store.clone(),
            wrapper: Arc::new(LocalKeyWrapper::new(chain, store)),
        })
    })
}

/// A field context for `column` of table `t`.
pub fn field(column: &str) -> FieldContext {
    FieldContext {
        table: "t".into(),
        column: column.into(),
        record_pk: vec!["0190f1a2-7c00-7a11-9b22-0123456789ab".into()],
        row_version: None,
    }
}

/// A log context.
pub fn log() -> LogContext {
    LogContext {
        log_stream: "app".into(),
        field_name: "message".into(),
        log_event_id: "0190f1a2-7c00-7a11-9b22-0123456789ab".into(),
    }
}

/// Splits `data` into up to `n` pieces at the positions its leading bytes name.
pub fn pieces(data: &[u8], n: usize) -> Vec<&[u8]> {
    let (head, mut rest) = data.split_at(n.min(data.len()));
    let mut out = Vec::with_capacity(n);
    for (i, b) in head.iter().enumerate() {
        if i + 1 == n {
            out.push(rest);
            return out;
        }
        let cut = if rest.is_empty() { 0 } else { usize::from(*b) * rest.len() / 256 };
        let (piece, tail) = rest.split_at(cut);
        out.push(piece);
        rest = tail;
    }
    out.push(rest);
    out
}
