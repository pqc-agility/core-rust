//! Tests for the runtime engine and key resolver (`pqc_agility_core::engine`) with the in-memory
//! reference adapter, over a chain of aws-lc-rs and RustCrypto.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic_in_result_fn
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::composite;
use pqc_agility_core::crypto_core::{
    Binding, CryptoError, FieldContext, KeyStatus, LogContext, Reason,
};
use pqc_agility_core::engine::{
    BlindIndexMode, Clock, EncryptionKeyRecord, Engine, FieldPolicy, SignatureKeyRecord, normalize,
};
use pqc_agility_core::hybrid;
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::signed_inputs::{DbField, KeyBinding, Payload};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const SERVICE: &str = "crm";
const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ROW: &str = "0190f1a2-7c00-7a11-9b22-0123456789ab";

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Setup {
    engine: Engine,
    store: Arc<MemoryStore>,
    chain: Arc<ProviderChain>,
    clock: Arc<ManualClock>,
}

fn setup() -> Setup {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock(AtomicU64::new(1_000_000)));
    let engine = Engine::new(
        SERVICE,
        chain.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        clock.clone(),
        300,
    );
    Setup {
        engine,
        store,
        chain,
        clock,
    }
}

fn binding(label: &str, version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: label.into(),
        key_version: version,
    }
}

fn spec(ds: &str, kem: Option<&str>, bi: bool) -> KeySetSpec {
    KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: kem.map(Into::into),
        ds_algorithm: ds.into(),
        blind_index: bi.then(|| "HMAC-SHA512".into()),
        subject_kek: false,
    }
}

fn email_policy() -> FieldPolicy {
    FieldPolicy {
        key_label: "customer-pii".into(),
        data_subject_scope: false,
        blind_index: BlindIndexMode::Standalone,
        normalization_rule: Some("nfc_trim_lower".into()),
        compound_columns: Vec::new(),
        active: true,
    }
}

fn ctx(column: &str) -> FieldContext {
    FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![ROW.into()],
        row_version: None,
    }
}

fn reason<T: std::fmt::Debug>(r: Result<T, CryptoError>) -> Reason {
    r.expect_err("operation must fail").reason()
}

#[test]
fn normalization_rules() {
    // Blueprint Section 8.4 example.
    assert_eq!(
        normalize("nfc_trim_lower", "  Alice@Example.COM ").unwrap(),
        "alice@example.com"
    );
    assert_eq!(
        normalize("nfc", "e\u{301}").unwrap(),
        "\u{e9}",
        "NFC composes e + combining acute"
    );
    assert_eq!(normalize("nfc_trim", "  X ").unwrap(), "X");
    assert_eq!(normalize("exact", " A ").unwrap(), " A ");
    assert_eq!(
        reason(normalize("soundex", "x")),
        Reason::PolicyNotSupported
    );
}

#[test]
fn protect_open_and_search() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("ML-DSA-65", None, true),
        )
        .unwrap();
    let v = s
        .engine
        .protect_field(&ctx("email"), b"Alice@Example.com", Some(ORG))
        .unwrap();
    assert_eq!(v.binding, binding("customer-pii", 1));
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &v).unwrap(),
        b"Alice@Example.com"
    );
    // Searching with any casing or surrounding whitespace finds the value.
    let q = s
        .engine
        .blind_indexes_for_query("customers", "email", "  ALICE@example.COM ", Some(ORG))
        .unwrap();
    assert_eq!(q, vec![v.blind_index.clone().unwrap()]);
}

/// Counts what the engine reads from the secrets store.
struct CountingSecrets {
    store: Arc<MemoryStore>,
    reads: AtomicU64,
}

impl pqc_agility_core::engine::SecretKeyStore for CountingSecrets {
    fn load(
        &self,
        reference: &str,
    ) -> pqc_agility_core::engine::StoreResult<zeroize::Zeroizing<Vec<u8>>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.store.load(reference)
    }
}

#[test]
fn secret_reads_without_the_key_cache() {
    // With the key cache off, every call reads its keys: the stored-form conversions read none,
    // and a search reads only the blind-index key.
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("ML-DSA-65", None, true),
        )
        .unwrap();
    let secrets = Arc::new(CountingSecrets {
        store: s.store.clone(),
        reads: AtomicU64::new(0),
    });
    let engine = Engine::new(
        SERVICE,
        s.chain.clone(),
        s.store.clone(),
        secrets.clone(),
        s.store.clone(),
        s.clock.clone(),
        0,
    );
    let reads = || secrets.reads.swap(0, Ordering::SeqCst);
    let v = engine
        .protect_field(&ctx("email"), b"alice@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        reads(),
        3,
        "protect: encryption, signature and blind-index keys"
    );
    let stored = engine.to_stored(&v).unwrap();
    let back = engine.from_stored(&stored).unwrap();
    assert_eq!(back, v);
    assert_eq!(reads(), 0, "stored-form conversions");
    assert_eq!(
        *engine.open_field(&ctx("email"), &back).unwrap(),
        b"alice@example.com"
    );
    assert_eq!(reads(), 3, "open");
    let q = engine
        .blind_index_query_values("customers", "email", "alice@example.com", Some(ORG))
        .unwrap();
    assert_eq!(q, vec![stored.blind_index.clone().unwrap()]);
    assert_eq!(reads(), 1, "search: the blind-index key only");
    // A value whose key version does not exist still fails to convert.
    let mut unknown = stored.clone();
    unknown.binding.key_version = 9;
    assert_eq!(reason(engine.from_stored(&unknown)), Reason::KeyNotFound);
}

#[test]
fn rotation_cache_and_status() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("HMAC-SHA512", None, true),
        )
        .unwrap();
    let old = s
        .engine
        .protect_field(&ctx("email"), b"bob@example.com", Some(ORG))
        .unwrap();

    // Rotation: version 2 becomes active, version 1 moves to verify_decrypt_only.
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 2),
            &spec("HMAC-SHA512", None, true),
        )
        .unwrap();
    s.store
        .set_status(&binding("customer-pii", 1), KeyStatus::VerifyDecryptOnly);
    s.engine.resolver().invalidate(&binding("customer-pii", 1));
    let new = s
        .engine
        .protect_field(&ctx("email"), b"bob@example.com", Some(ORG))
        .unwrap();
    assert_eq!(new.binding.key_version, 2);
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &old).unwrap(),
        b"bob@example.com"
    );
    // Queries cover both usable versions, so rows not yet re-encrypted are still found.
    let q = s
        .engine
        .blind_indexes_for_query("customers", "email", "bob@example.com", Some(ORG))
        .unwrap();
    assert_eq!(q.len(), 2);
    assert!(
        q.contains(old.blind_index.as_ref().unwrap())
            && q.contains(new.blind_index.as_ref().unwrap())
    );

    // Disabling version 1 takes effect when the cache entry expires (or on invalidation).
    s.store
        .set_status(&binding("customer-pii", 1), KeyStatus::Disabled);
    assert!(
        s.engine.open_field(&ctx("email"), &old).is_ok(),
        "still cached"
    );
    s.clock.0.fetch_add(300_001, Ordering::SeqCst);
    assert_eq!(
        reason(s.engine.open_field(&ctx("email"), &old)),
        Reason::KeyStatusNotUsable
    );
}

#[test]
fn policies_are_enforced() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store.put_policy(
        SERVICE,
        "customers",
        "notes",
        FieldPolicy {
            key_label: "notes".into(),
            blind_index: BlindIndexMode::None,
            normalization_rule: None,
            ..email_policy()
        },
    );
    s.store.put_policy(
        SERVICE,
        "customers",
        "dob",
        FieldPolicy {
            data_subject_scope: true,
            ..email_policy()
        },
    );
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("HMAC-SHA512", None, true),
        )
        .unwrap();
    s.store
        .provision(
            &s.chain,
            &binding("notes", 1),
            &spec("HMAC-SHA512", None, false),
        )
        .unwrap();

    let notes = s
        .engine
        .protect_field(&ctx("notes"), b"call back", Some(ORG))
        .unwrap();
    assert!(notes.blind_index.is_none());
    // A value of another field's key label does not open in this field.
    assert_eq!(
        reason(s.engine.open_field(&ctx("email"), &notes)),
        Reason::BindingMismatch
    );
    assert_eq!(
        reason(s.engine.protect_field(&ctx("phone"), b"x", Some(ORG))),
        Reason::PolicyNotFound
    );
    assert_eq!(
        reason(s.engine.protect_field(&ctx("dob"), b"x", Some(ORG))),
        Reason::PolicyNotSupported
    );
    assert_eq!(
        reason(s.engine.protect_field(&ctx("email"), b"x", None)),
        Reason::KeyNotFound,
        "no application-scope key"
    );
    assert_eq!(
        reason(
            s.engine
                .blind_indexes_for_query("customers", "notes", "x", Some(ORG))
        ),
        Reason::PolicyNotSupported
    );
}

#[test]
fn mode_b_write_only_deployment() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("ML-DSA-65", Some("ML-KEM-768"), true),
        )
        .unwrap();
    let v = s
        .engine
        .protect_field(&ctx("email"), b"carol@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &v).unwrap(),
        b"carol@example.com"
    );
    // A write-only deployment has no reference to the decapsulation key: it can write but not read.
    use pqc_agility_core::engine::KeyMetadataRepository;
    let b = binding("customer-pii", 1);
    let mut enc = s.store.encryption_key(&b).unwrap().unwrap();
    enc.secret_key_ref = None;
    let sig = s.store.signature_key(&b).unwrap().unwrap();
    let bi = s.store.blind_index_key(&b).unwrap();
    s.store.put_records(enc, sig, bi);
    s.engine.resolver().clear();
    let w = s
        .engine
        .protect_field(&ctx("email"), b"dave@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        reason(s.engine.open_field(&ctx("email"), &w)),
        Reason::DecryptionKeyMissing
    );
}

/// A secrets store that refuses one reference, as Vault or OpenBao refuse a writer the
/// decapsulation key.
struct Refusing {
    inner: Arc<MemoryStore>,
    refused: String,
}

impl pqc_agility_core::engine::SecretKeyStore for Refusing {
    fn load(
        &self,
        reference: &str,
    ) -> pqc_agility_core::engine::StoreResult<zeroize::Zeroizing<Vec<u8>>> {
        if reference == self.refused {
            return Err(pqc_agility_core::engine::StoreError::refused(
                "permission denied",
            ));
        }
        pqc_agility_core::engine::SecretKeyStore::load(&*self.inner, reference)
    }
}

#[test]
fn mode_b_writer_refused_the_private_key_protects_but_cannot_open() {
    use pqc_agility_core::engine::KeyMetadataRepository;
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    let b = binding("customer-pii", 1);
    s.store
        .provision(
            &s.chain,
            &b,
            &spec("ML-DSA-65", Some(hybrid::X25519_MLKEM768), true),
        )
        .unwrap();
    let private_ref = s
        .store
        .encryption_key(&b)
        .unwrap()
        .unwrap()
        .secret_key_ref
        .unwrap();
    // The writer: same metadata, but the secrets store refuses it the decapsulation key.
    let writer = Engine::new(
        SERVICE,
        s.chain.clone(),
        s.store.clone(),
        Arc::new(Refusing {
            inner: s.store.clone(),
            refused: private_ref,
        }),
        s.store.clone(),
        s.clock.clone(),
        300,
    );
    let v = writer
        .protect_field(&ctx("email"), b"erin@example.com", Some(ORG))
        .unwrap();
    assert!(writer.open_field(&ctx("email"), &v).is_err());
    // The reader opens what the writer protected.
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &v).unwrap(),
        b"erin@example.com"
    );
    // Opening after protecting loads the private key once the reader needs it (cache upgrade).
    let w = s
        .engine
        .protect_field(&ctx("email"), b"frank@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &w).unwrap(),
        b"frank@example.com"
    );
}

/// A secrets store that refuses everything.
struct NoSecrets;

impl pqc_agility_core::engine::SecretKeyStore for NoSecrets {
    fn load(&self, _: &str) -> pqc_agility_core::engine::StoreResult<zeroize::Zeroizing<Vec<u8>>> {
        Err(pqc_agility_core::engine::StoreError::refused(
            "permission denied",
        ))
    }
}

#[test]
fn public_keys_need_no_secret() {
    let s = setup();
    let b = binding("customer-pii", 1);
    s.store
        .provision(
            &s.chain,
            &b,
            &spec("ML-DSA-65", Some(hybrid::X25519_MLKEM768), true),
        )
        .unwrap();
    let publisher = Engine::new(
        SERVICE,
        s.chain.clone(),
        s.store.clone(),
        Arc::new(NoSecrets),
        s.store.clone(),
        s.clock.clone(),
        300,
    );
    let keys = publisher.public_keys(&b).unwrap();
    let full = s.engine.resolve_keys(&b).unwrap();
    let pqc_agility_core::crypto_core::EncryptionMode::Kem { public_key, .. } =
        &full.encryption.mode
    else {
        panic!("a key pair was provisioned");
    };
    let enc = keys.encryption.unwrap();
    assert_eq!(
        (
            enc.cipher.as_str(),
            enc.kem_algorithm.as_str(),
            &enc.public_key
        ),
        ("AES-256-CTR", hybrid::X25519_MLKEM768, public_key)
    );
    let sig = keys.signature.unwrap();
    assert_eq!(sig.algorithm, "ML-DSA-65");
    assert_eq!(
        Some(&sig.public_key),
        full.authentication.public_key.as_ref()
    );
    // A shared key (Mode A) with a MAC has no public keys.
    let shared = binding("customer-mac", 1);
    s.store
        .provision(&s.chain, &shared, &spec("HMAC-SHA512", None, true))
        .unwrap();
    let none = publisher.public_keys(&shared).unwrap();
    assert_eq!((none.encryption, none.signature), (None, None));
    assert_eq!(
        reason(publisher.public_keys(&binding("missing", 1))),
        Reason::KeyNotFound
    );
}

#[test]
fn composite_and_hybrid_key_sets() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec(
                composite::MLDSA87_ED448_SHAKE256,
                Some(hybrid::X25519_MLKEM768),
                true,
            ),
        )
        .unwrap();
    let v = s
        .engine
        .protect_field(&ctx("email"), b"erin@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        *s.engine.open_field(&ctx("email"), &v).unwrap(),
        b"erin@example.com"
    );
}

#[test]
fn mismatched_key_material_is_rejected() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("ML-DSA-65", None, true),
        )
        .unwrap();
    // Register another key's public key against this signing key.
    let other = RustCryptoProvider::new();
    let wrong_public =
        pqc_agility_core::provider::CryptoProvider::generate_key(&other, "ML-DSA-65")
            .unwrap()
            .public;
    s.store.put_records(
        EncryptionKeyRecord {
            binding: binding("customer-pii", 2),
            status: KeyStatus::Active,
            cipher: "AES-256-CTR".into(),
            kem_algorithm: None,
            secret_key_ref: Some(format!("{ORG}/customer-pii/v1/enc")),
            public_key: None,
            subject_kek_ref: None,
            output_encoding: Default::default(),
        },
        SignatureKeyRecord {
            binding: binding("customer-pii", 2),
            status: KeyStatus::Active,
            algorithm: "ML-DSA-65".into(),
            signing_key_ref: Some(format!("{ORG}/customer-pii/v1/ds")),
            public_key: Some(wrong_public),
            output_encoding: Default::default(),
        },
        None,
    );
    assert_eq!(
        reason(s.engine.resolve_keys(&binding("customer-pii", 2))),
        Reason::FingerprintMismatch
    );
    // A missing secret is stored data the library cannot use (an integrity alert, not an outage);
    // callers still see only the public code.
    s.store.remove_secret(&format!("{ORG}/customer-pii/v1/ds"));
    s.engine.resolver().clear();
    let e = s
        .engine
        .protect_field(&ctx("email"), b"x", Some(ORG))
        .unwrap_err();
    assert_eq!(
        (e.reason(), e.to_string().as_str()),
        (Reason::StoreDataInvalid, "CRYPTO_OPERATION_FAILED")
    );
}

#[test]
fn log_fields() {
    let s = setup();
    s.store
        .provision(
            &s.chain,
            &binding("payment-logs", 1),
            &spec("HMAC-SHA512", None, false),
        )
        .unwrap();
    let lc = LogContext {
        log_stream: "payments".into(),
        field_name: "card_holder".into(),
        log_event_id: "0190f1a2-7d00-7a11-9b22-0123456789ab".into(),
    };
    let v = s
        .engine
        .protect_log_field(&lc, b"A. Kumar", "payment-logs", Some(ORG))
        .unwrap();
    assert_eq!(*s.engine.open_log_field(&lc, &v).unwrap(), b"A. Kumar");
}

#[test]
fn compound_blind_indexes() {
    let s = setup();
    let status_policy = FieldPolicy {
        blind_index: BlindIndexMode::Compound,
        compound_columns: vec!["branch_code".into(), "status".into()],
        ..email_policy()
    };
    s.store
        .put_policy(SERVICE, "customers", "status", status_policy.clone());
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 1),
            &spec("HMAC-SHA512", None, true),
        )
        .unwrap();

    let v = s
        .engine
        .protect_field_compound(
            &ctx("status"),
            b"Active",
            &[("branch_code", "BLR-01 ")],
            Some(ORG),
        )
        .unwrap();
    assert_eq!(*s.engine.open_field(&ctx("status"), &v).unwrap(), b"Active");
    let query = |values: &[(&str, &str)]| {
        s.engine
            .compound_blind_indexes_for_query("customers", "status", values, Some(ORG))
    };
    // Values are normalized and placed in declared order whatever order the caller uses.
    let q = query(&[("status", "active"), ("branch_code", "blr-01")]).unwrap();
    assert_eq!(q, vec![v.blind_index.clone().unwrap()]);
    // Another branch with the same status does not match: the index covers both columns.
    let other = query(&[("branch_code", "blr-02"), ("status", "active")]).unwrap();
    assert_ne!(other, q);
    // The compound index differs from a standalone index of the same value.
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    let standalone = s
        .engine
        .blind_indexes_for_query("customers", "email", "active", Some(ORG))
        .unwrap();
    assert_ne!(standalone, q);

    // Every listed column exactly once.
    assert_eq!(reason(query(&[("status", "active")])), Reason::InvalidInput);
    assert_eq!(
        reason(query(&[("status", "active"), ("status", "active")])),
        Reason::InvalidInput
    );
    assert_eq!(
        reason(query(&[
            ("status", "active"),
            ("branch_code", "a"),
            ("email", "x")
        ])),
        Reason::InvalidInput
    );
    assert_eq!(
        reason(query(&[("status", "active"), ("region", "blr-01")])),
        Reason::InvalidInput
    );
    // The standalone and compound APIs are not interchangeable.
    assert_eq!(
        reason(s.engine.protect_field(&ctx("status"), b"Active", Some(ORG))),
        Reason::PolicyNotSupported
    );
    assert_eq!(
        reason(
            s.engine
                .blind_indexes_for_query("customers", "status", "active", Some(ORG))
        ),
        Reason::PolicyNotSupported
    );
    // A policy whose column list omits the field itself, or has one column, is refused.
    for cols in [vec!["branch_code", "region"], vec!["status"]] {
        s.store.put_policy(
            SERVICE,
            "customers",
            "status",
            FieldPolicy {
                compound_columns: cols.into_iter().map(Into::into).collect(),
                ..status_policy.clone()
            },
        );
        assert_eq!(
            reason(query(&[("status", "a"), ("branch_code", "b")])),
            Reason::PolicyNotSupported
        );
    }
    s.store
        .put_policy(SERVICE, "customers", "status", status_policy);

    // After rotation, a query covers both usable versions and still finds the old row.
    s.store
        .provision(
            &s.chain,
            &binding("customer-pii", 2),
            &spec("HMAC-SHA512", None, true),
        )
        .unwrap();
    s.store
        .set_status(&binding("customer-pii", 1), KeyStatus::VerifyDecryptOnly);
    s.engine.resolver().invalidate(&binding("customer-pii", 1));
    let q2 = query(&[("branch_code", "blr-01"), ("status", "active")]).unwrap();
    assert_eq!(q2.len(), 2);
    assert!(q2.contains(v.blind_index.as_ref().unwrap()));
}

/// Classical public-key algorithms exist only as hybrid components (Blueprint Section 7.2). A key
/// record that names one on its own, for example because its row was changed in the metadata
/// store, must not protect new values.
#[test]
fn classical_only_key_records_protect_nothing() {
    for (ds, kem) in [
        ("Ed25519", None),
        ("Ed448", None),
        ("ECDSA-P384", None),
        ("ML-DSA-65", Some("X25519")),
    ] {
        let s = setup();
        s.store
            .put_policy(SERVICE, "customers", "email", email_policy());
        s.store
            .provision(&s.chain, &binding("customer-pii", 1), &spec(ds, kem, true))
            .unwrap();
        assert_eq!(
            reason(s.engine.protect_field(&ctx("email"), b"x", Some(ORG))),
            Reason::AlgorithmMismatch,
            "{ds} {kem:?}"
        );
    }
}

/// Values signed with a classical algorithm before the migration stay readable.
#[test]
fn classical_signatures_still_verify() {
    let s = setup();
    s.store
        .put_policy(SERVICE, "customers", "email", email_policy());
    let b = binding("customer-pii", 1);
    s.store
        .provision(&s.chain, &b, &spec("ML-DSA-65", None, true))
        .unwrap();
    let mut v = s
        .engine
        .protect_field(&ctx("email"), b"alice@example.com", Some(ORG))
        .unwrap();

    // Re-sign the stored value with Ed25519 and register that key as version 1's.
    let field = ctx("email");
    let (iv, ciphertext) = v.stored_ciphertext.split_at(16);
    let input = DbField {
        key: KeyBinding {
            org_id: Some(ORG),
            key_label: "customer-pii",
            key_version: 1,
        },
        table: &field.table,
        column: &field.column,
        record_pk: &field.record_pk,
        row_version: None,
        payload: Payload {
            kem_ciphertext: None,
            iv,
            ciphertext,
        },
    }
    .signed_input()
    .unwrap();
    let rc = RustCryptoProvider::new();
    let legacy = rc.generate_key("Ed25519").unwrap();
    v.signature = rc.sign("Ed25519", &legacy.handle, &input, &[]).unwrap();
    s.store.put_records(
        EncryptionKeyRecord {
            binding: b.clone(),
            status: KeyStatus::VerifyDecryptOnly,
            cipher: "AES-256-CTR".into(),
            kem_algorithm: None,
            secret_key_ref: Some(format!("{ORG}/customer-pii/v1/enc")),
            public_key: None,
            subject_kek_ref: None,
            output_encoding: Default::default(),
        },
        SignatureKeyRecord {
            binding: b,
            status: KeyStatus::VerifyDecryptOnly,
            algorithm: "Ed25519".into(),
            signing_key_ref: None,
            public_key: Some(legacy.public),
            output_encoding: Default::default(),
        },
        None,
    );
    s.clock.0.fetch_add(301_000, Ordering::SeqCst);
    assert_eq!(
        *s.engine.open_field(&field, &v).unwrap(),
        b"alice@example.com"
    );
    v.signature[0] ^= 1;
    assert_eq!(
        reason(s.engine.open_field(&field, &v)),
        Reason::SignatureInvalid
    );
}
