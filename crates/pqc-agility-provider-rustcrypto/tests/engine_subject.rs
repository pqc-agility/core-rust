//! Mode C through the engine: per-data-subject keys wrapped under a dedicated key-encryption key,
//! erasure, legal holds, re-wrapping after rotation, and binding of the subject identifier.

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
use pqc_agility_core::crypto_core::{
    Binding, CryptoError, FieldContext, KeyStatus, ProtectedValue, Reason,
    SUBJECT_KEY_COMMITMENT_LEN,
};
use pqc_agility_core::engine::{
    BlindIndexMode, Clock, Engine, FieldPolicy, SecretKeyStore, SubjectPorts, SubjectValueCount,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::signed_inputs::{DbField, DbSubjectField, KeyBinding, Payload};
use pqc_agility_core::storage::{MemoryStorageBinding, StorageBinding};
use pqc_agility_core::subject::{DataSubjectKeyRepository, ErasureOutcome, LocalKeyWrapper};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const SERVICE: &str = "clinic";
const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ALICE: &str = "0190f1a2-8a00-7b11-9c22-00000000a11c";
const BOB: &str = "0190f1a2-8a00-7b11-9c22-000000000b0b";
const CAROL: &str = "0190f1a2-8a00-7b11-9c22-00000000ca01";
const LABEL: &str = "patient-pii";
const TTL_S: u64 = 300;

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Setup {
    store: Arc<MemoryStore>,
    chain: Arc<ProviderChain>,
    clock: Arc<ManualClock>,
}

impl Setup {
    /// An engine (one application process) over the shared store.
    fn engine(&self) -> Engine {
        Engine::new(
            SERVICE,
            self.chain.clone(),
            self.store.clone(),
            self.store.clone(),
            self.store.clone(),
            self.clock.clone(),
            TTL_S,
        )
        .with_data_subjects(SubjectPorts {
            keys: self.store.clone(),
            wrapper: Arc::new(LocalKeyWrapper::new(self.chain.clone(), self.store.clone())),
        })
    }

    fn provision(&self, version: u32) {
        self.store
            .provision(&self.chain, &b(version), &spec(true))
            .unwrap();
    }
}

fn setup() -> Setup {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let s = Setup {
        store: Arc::new(MemoryStore::new()),
        chain,
        clock: Arc::new(ManualClock(AtomicU64::new(1_000_000))),
    };
    s.store.put_policy(
        SERVICE,
        "patients",
        "date_of_birth",
        FieldPolicy {
            key_label: LABEL.into(),
            data_subject_scope: true,
            blind_index: BlindIndexMode::Standalone,
            normalization_rule: Some("nfc_trim".into()),
            compound_columns: Vec::new(),
            active: true,
        },
    );
    s.provision(1);
    s
}

fn b(version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: LABEL.into(),
        key_version: version,
    }
}

fn spec(subject_kek: bool) -> KeySetSpec {
    KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index: Some("HMAC-SHA512".into()),
        subject_kek,
    }
}

fn ctx(row: &str) -> FieldContext {
    FieldContext {
        table: "patients".into(),
        column: "date_of_birth".into(),
        record_pk: vec![row.into()],
        row_version: None,
    }
}

const ROW_A: &str = "0190f1a2-7c00-7a11-9b22-00000000000a";
const ROW_B: &str = "0190f1a2-7c00-7a11-9b22-00000000000b";

fn reason<T: std::fmt::Debug>(r: Result<T, CryptoError>) -> Reason {
    r.expect_err("operation must fail").reason()
}

#[test]
fn protect_open_and_search() {
    let s = setup();
    let e = s.engine();
    let v = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    assert_eq!(
        *e.open_subject_field(&ctx(ROW_A), &v, ALICE).unwrap(),
        b"1990-04-01"
    );
    // A second value for the same subject reuses the subject key; another subject gets its own.
    let v2 = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-02", ALICE, Some(ORG))
        .unwrap();
    e.protect_subject_field(&ctx(ROW_B), b"1985-01-01", BOB, Some(ORG))
        .unwrap();
    assert_eq!(
        *e.open_subject_field(&ctx(ROW_A), &v2, ALICE).unwrap(),
        b"1990-04-02"
    );
    assert_eq!(s.store.find_for_subject(Some(ORG), ALICE).unwrap().len(), 1);
    assert_eq!(s.store.find_for_subject(Some(ORG), BOB).unwrap().len(), 1);
    let id = s
        .store
        .find(Some(ORG), ALICE, LABEL)
        .unwrap()
        .unwrap()
        .subject_key_id;
    assert!(pqc_agility_core::ids::is_canonical_uuid(&id) && id.as_bytes()[14] == b'7');
    // Blind indexes use the purpose key, so equality search works across subjects.
    let q = e
        .blind_indexes_for_query("patients", "date_of_birth", " 1990-04-01 ", Some(ORG))
        .unwrap();
    assert_eq!(q, vec![v.blind_index.clone().unwrap()]);
    // The plain field API refuses Mode C fields, and vice versa.
    assert_eq!(
        reason(e.protect_field(&ctx(ROW_A), b"x", Some(ORG))),
        Reason::PolicyNotSupported
    );
    assert_eq!(
        reason(e.open_field(&ctx(ROW_A), &v)),
        Reason::PolicyNotSupported
    );
    assert_eq!(
        reason(e.protect_subject_field(&ctx(ROW_A), b"x", "alice@example.com", Some(ORG))),
        Reason::InvalidInput
    );
}

#[test]
fn subject_identifier_is_bound() {
    let s = setup();
    let e = s.engine();
    let v = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    e.protect_subject_field(&ctx(ROW_B), b"1985-01-01", BOB, Some(ORG))
        .unwrap();
    // Read under another subject's identifier: verification fails, so Bob's key is never used to
    // decrypt Alice's value into wrong plaintext.
    assert_eq!(
        reason(e.open_subject_field(&ctx(ROW_A), &v, BOB)),
        Reason::SignatureInvalid
    );
}

#[test]
fn erasure_and_cache_lifetime() {
    let s = setup();
    let (writer, other_process) = (s.engine(), s.engine());
    let va = writer
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    let vb = writer
        .protect_subject_field(&ctx(ROW_B), b"1985-01-01", BOB, Some(ORG))
        .unwrap();
    // Another process reads Alice's value and caches her key.
    assert!(
        other_process
            .open_subject_field(&ctx(ROW_A), &va, ALICE)
            .is_ok()
    );

    assert_eq!(
        writer.erase_data_subject(Some(ORG), ALICE).unwrap(),
        ErasureOutcome::Executed { deleted: 1 }
    );
    assert_eq!(
        reason(writer.open_subject_field(&ctx(ROW_A), &va, ALICE)),
        Reason::KeyNotFound
    );
    assert!(
        writer.open_subject_field(&ctx(ROW_B), &vb, BOB).is_ok(),
        "other subjects are unaffected"
    );
    // The other process keeps its cached key only until the key-cache lifetime ends.
    assert!(
        other_process
            .open_subject_field(&ctx(ROW_A), &va, ALICE)
            .is_ok()
    );
    s.clock.0.fetch_add(TTL_S * 1000, Ordering::SeqCst);
    assert_eq!(
        reason(other_process.open_subject_field(&ctx(ROW_A), &va, ALICE)),
        Reason::KeyNotFound
    );

    // The erased identifier is tombstoned: no new subject key until the application reinstates it.
    assert_eq!(
        reason(writer.protect_subject_field(&ctx(ROW_A), b"2000-01-01", ALICE, Some(ORG))),
        Reason::SubjectErased
    );
    assert_eq!(
        writer
            .reinstate_data_subject(Some(ORG), ALICE, LABEL)
            .unwrap(),
        1
    );
    // After reinstatement a new write creates a new key. Old values name the erased key's
    // identifier, so they fail verification instead of decrypting to wrong plaintext.
    let fresh = writer
        .protect_subject_field(&ctx(ROW_A), b"2000-01-01", ALICE, Some(ORG))
        .unwrap();
    assert_eq!(
        *writer
            .open_subject_field(&ctx(ROW_A), &fresh, ALICE)
            .unwrap(),
        b"2000-01-01"
    );
    assert_eq!(
        reason(writer.open_subject_field(&ctx(ROW_A), &va, ALICE)),
        Reason::SignatureInvalid
    );
    // Verify first: a tampered value fails verification.
    let mut tampered = vb.clone();
    tampered.stored_ciphertext[20] ^= 1;
    assert_eq!(
        reason(writer.open_subject_field(&ctx(ROW_B), &tampered, BOB)),
        Reason::SignatureInvalid
    );
}

#[test]
fn legal_hold_defers_erasure() {
    let s = setup();
    let e = s.engine();
    let v = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    assert_eq!(
        reason(e.set_legal_hold(Some(ORG), ALICE, " ")),
        Reason::InvalidInput
    );
    assert_eq!(
        e.set_legal_hold(Some(ORG), ALICE, "AML record retention")
            .unwrap(),
        1
    );
    assert_eq!(
        e.erase_data_subject(Some(ORG), ALICE).unwrap(),
        ErasureOutcome::DeferredLegalHold
    );
    let rec = s.store.find(Some(ORG), ALICE, LABEL).unwrap().unwrap();
    assert!(rec.legal_hold && rec.erasure_deferred);
    assert!(
        e.open_subject_field(&ctx(ROW_A), &v, ALICE).is_ok(),
        "retained while held"
    );
    e.release_legal_hold(Some(ORG), ALICE).unwrap();
    assert_eq!(
        e.erase_data_subject(Some(ORG), ALICE).unwrap(),
        ErasureOutcome::Executed { deleted: 1 }
    );
    assert_eq!(
        reason(e.open_subject_field(&ctx(ROW_A), &v, ALICE)),
        Reason::KeyNotFound
    );
}

#[test]
fn rotation_rewraps_without_reencrypting() {
    let s = setup();
    let e = s.engine();
    let old = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    e.protect_subject_field(&ctx(ROW_B), b"1985-01-01", BOB, Some(ORG))
        .unwrap();

    s.provision(2);
    s.store.set_status(&b(1), KeyStatus::VerifyDecryptOnly);
    e.resolver().invalidate(&b(1));
    // New values are signed under version 2 and still use the subject's existing key.
    let new = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    assert_eq!(new.binding.key_version, 2);
    assert_eq!(
        s.store
            .find(Some(ORG), ALICE, LABEL)
            .unwrap()
            .unwrap()
            .wrapping_key_version,
        1
    );

    assert_eq!(
        e.rewrap_subject_keys(Some(ORG), LABEL, 1).unwrap(),
        1,
        "batch limit"
    );
    assert_eq!(e.rewrap_subject_keys(Some(ORG), LABEL, 100).unwrap(), 1);
    assert_eq!(e.rewrap_subject_keys(Some(ORG), LABEL, 100).unwrap(), 0);
    for subject in [ALICE, BOB] {
        assert_eq!(
            s.store
                .find(Some(ORG), subject, LABEL)
                .unwrap()
                .unwrap()
                .wrapping_key_version,
            2
        );
    }
    // Old and new values open with the re-wrapped key from a fresh process (no cache).
    let fresh = s.engine();
    assert_eq!(
        *fresh.open_subject_field(&ctx(ROW_A), &old, ALICE).unwrap(),
        b"1990-04-01"
    );
    assert_eq!(
        *fresh.open_subject_field(&ctx(ROW_A), &new, ALICE).unwrap(),
        b"1990-04-01"
    );
}

#[test]
fn kek_is_separate_from_the_data_key() {
    let s = setup();
    let e = s.engine();
    e.protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    let wrapped = s
        .store
        .find(Some(ORG), ALICE, LABEL)
        .unwrap()
        .unwrap()
        .wrapped_key;
    assert_eq!(wrapped.len(), 40);
    let p = AwsLcProvider::new().unwrap();
    let unwrap_with = |reference: &str| {
        let kek = p
            .import_key("AES-256-KW", &s.store.load(reference).unwrap())
            .unwrap();
        p.unwrap_key("AES-256-KW", &kek, &wrapped, "AES-256-CTR")
    };
    assert!(unwrap_with(&format!("{ORG}/{LABEL}/v1/kek")).is_ok());
    assert!(
        unwrap_with(&format!("{ORG}/{LABEL}/v1/enc")).is_err(),
        "the data key does not wrap subject keys"
    );

    // A label without a KEK cannot serve Mode C fields; a Mode B label cannot have one.
    let t = setup();
    t.store.provision(&t.chain, &b(2), &spec(false)).unwrap();
    t.store.set_status(&b(1), KeyStatus::VerifyDecryptOnly);
    assert_eq!(
        reason(
            t.engine()
                .protect_subject_field(&ctx(ROW_A), b"x", ALICE, Some(ORG))
        ),
        Reason::KeyNotFound
    );
    let mode_b = KeySetSpec {
        kem: Some("ML-KEM-768".into()),
        ..spec(true)
    };
    assert_eq!(
        reason(t.store.provision(&t.chain, &b(3), &mode_b)),
        Reason::PolicyNotSupported
    );
}

#[test]
fn swapped_wrapped_key_is_refused_before_decrypting() {
    let s = setup();
    let e = s.engine();
    let va = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    e.protect_subject_field(&ctx(ROW_B), b"1985-01-01", BOB, Some(ORG))
        .unwrap();
    // Someone with write access to data_subject_keys copies Bob's wrapped key into Alice's row
    // (same KEK, so it unwraps). The value names Alice's subject_key_id, so it verifies; the
    // commitment check then refuses Bob's key instead of decrypting to wrong plaintext.
    let bob = s.store.find(Some(ORG), BOB, LABEL).unwrap().unwrap();
    assert!(
        s.store
            .rewrap(Some(ORG), ALICE, LABEL, 1, 1, &bob.wrapped_key)
            .unwrap()
    );
    let fresh = s.engine();
    assert_eq!(
        reason(fresh.open_subject_field(&ctx(ROW_A), &va, ALICE)),
        Reason::SubjectKeyMismatch
    );
}

#[test]
fn uncommitted_values_open_until_turned_off() {
    let s = setup();
    let e = s.engine();
    let v2 = e
        .protect_subject_field(&ctx(ROW_A), b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    let v1 = as_v1(&s, &e, &v2, ROW_A, ALICE);
    assert_eq!(
        *e.open_subject_field(&ctx(ROW_A), &v1, ALICE).unwrap(),
        b"1990-04-01"
    );
    // Once every value has been rewritten, v1 values can be refused.
    let strict = s.engine().with_uncommitted_subject_values(false);
    assert_eq!(
        reason(strict.open_subject_field(&ctx(ROW_A), &v1, ALICE)),
        Reason::SubjectValueUncommitted
    );
    assert_eq!(
        *strict.open_subject_field(&ctx(ROW_A), &v2, ALICE).unwrap(),
        b"1990-04-01"
    );
}

/// The v2 value `v2` of `row` as it would have been written before the subject key commitment
/// existed (`0.1.0-beta.4` and earlier): iv || ciphertext, signed as `DB_FIELD_SUBJECT:v1`.
fn as_v1(s: &Setup, e: &Engine, v2: &ProtectedValue, row: &str, subject: &str) -> ProtectedValue {
    let subject_key_id = s
        .store
        .find(Some(ORG), subject, LABEL)
        .unwrap()
        .unwrap()
        .subject_key_id;
    let rest = &v2.stored_ciphertext[SUBJECT_KEY_COMMITMENT_LEN..];
    let (iv, ciphertext) = rest.split_at(16);
    let c = ctx(row);
    let input = DbSubjectField {
        field: DbField {
            key: KeyBinding {
                org_id: Some(ORG),
                key_label: LABEL,
                key_version: 1,
            },
            table: &c.table,
            column: &c.column,
            record_pk: &c.record_pk,
            row_version: c.row_version,
            payload: Payload {
                kem_ciphertext: None,
                iv,
                ciphertext,
            },
        },
        data_subject_id: subject,
        subject_key_id: &subject_key_id,
        commitment: None,
    }
    .signed_input()
    .unwrap();
    let keys = e.resolve_keys(&b(1)).unwrap();
    let signer = keys.authentication.secret.as_ref().unwrap();
    ProtectedValue {
        stored_ciphertext: rest.to_vec(),
        signature: AwsLcProvider::new()
            .unwrap()
            .sign("ML-DSA-65", signer, &input, &[])
            .unwrap(),
        ..v2.clone()
    }
}

#[test]
fn count_subject_values_by_format() {
    let s = setup();
    s.store.put_policy(
        SERVICE,
        "patients",
        "notes",
        FieldPolicy {
            key_label: LABEL.into(),
            data_subject_scope: false,
            blind_index: BlindIndexMode::None,
            normalization_rule: None,
            compound_columns: Vec::new(),
            active: true,
        },
    );
    let e = s.engine();
    let table = Arc::new(MemoryStorageBinding::new());
    let rows: Vec<String> = (1..=7)
        .map(|i| format!("0190f1a2-7c00-7a11-9b22-00000000010{i}"))
        .collect();
    let put = |row: &str, subject: &str, value: &ProtectedValue| {
        let stored = e.to_stored(value).unwrap();
        table.write(&ctx(row), &stored, Some(subject)).unwrap();
    };
    // Rows 1 to 3: v2 (two subjects); 4 and 5: v1; 6: an altered v2 value; 7: an erased subject.
    for (i, row) in rows.iter().enumerate() {
        let subject = if i % 2 == 0 { ALICE } else { BOB };
        let subject = if i == 6 { CAROL } else { subject };
        let v2 = e
            .protect_subject_field(&ctx(row), b"1990-04-01", subject, Some(ORG))
            .unwrap();
        let value = match i {
            3 | 4 => as_v1(&s, &e, &v2, row, subject),
            5 => {
                let mut altered = v2.clone();
                altered.signature[0] ^= 1;
                altered
            }
            _ => v2,
        };
        put(row, subject, &value);
    }
    e.erase_data_subject(Some(ORG), CAROL).unwrap();
    // Pages of three, as an operator would page through a large column.
    let source: Arc<dyn pqc_agility_core::storage::RotationSource> = table.clone();
    let mut total = SubjectValueCount::default();
    let mut after = None;
    let mut pages = 0;
    loop {
        let page = e
            .count_subject_values(
                source.clone(),
                "patients",
                "date_of_birth",
                Some(ORG),
                after.as_deref(),
                3,
            )
            .unwrap();
        pages += 1;
        after = page.next_after.clone();
        let done = page.done;
        total.merge(page);
        if done {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!((total.committed, total.uncommitted), (3, 2));
    assert_eq!(
        total.unverifiable,
        vec![
            (vec![rows[5].clone()], Reason::SignatureInvalid),
            (vec![rows[6].clone()], Reason::KeyNotFound),
        ]
    );
    // After rewriting the v1 values (as a rotation job would), the count is 0.
    for i in [3, 4] {
        let subject = if i % 2 == 0 { ALICE } else { BOB };
        let v2 = e
            .protect_subject_field(&ctx(&rows[i]), b"1990-04-01", subject, Some(ORG))
            .unwrap();
        put(&rows[i], subject, &v2);
    }
    let all = e
        .count_subject_values(
            source.clone(),
            "patients",
            "date_of_birth",
            Some(ORG),
            None,
            100,
        )
        .unwrap();
    assert_eq!((all.committed, all.uncommitted, all.done), (5, 0, true));
    // Only Mode C fields; batch limits as for rotation.
    assert_eq!(
        reason(e.count_subject_values(source.clone(), "patients", "notes", Some(ORG), None, 10)),
        Reason::PolicyNotSupported
    );
    assert_eq!(
        reason(e.count_subject_values(source, "patients", "date_of_birth", Some(ORG), None, 0)),
        Reason::InvalidInput
    );
}
