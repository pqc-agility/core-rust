//! Rotation batches through the storage binding (Blueprint Section 11 step 3) with the in-memory
//! adapters: a source (the read replica) and a separate target.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus, Reason};
use pqc_agility_core::engine::{
    BlindIndexMode, Engine, FieldPolicy, RotationBatch, RotationProgress, SubjectPorts,
    SystemClock, ValidationReport,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::storage::{MemoryStorageBinding, StorageBinding};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const SERVICE: &str = "crm";
const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ALICE: &str = "0190f1a2-8a00-7b11-9c22-00000000a11c";
const BOB: &str = "0190f1a2-8a00-7b11-9c22-000000000b0b";
const CAROL: &str = "0190f1a2-8a00-7b11-9c22-0000000ca201";
const DAVE: &str = "0190f1a2-8a00-7b11-9c22-00000000da7e";

fn binding(label: &str, version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: label.into(),
        key_version: version,
    }
}

fn policy(label: &str, subject: bool, bi: BlindIndexMode, compound: &[&str]) -> FieldPolicy {
    FieldPolicy {
        key_label: label.into(),
        data_subject_scope: subject,
        blind_index: bi,
        normalization_rule: (bi != BlindIndexMode::None).then(|| "nfc_trim_lower".into()),
        compound_columns: compound.iter().map(|c| (*c).to_owned()).collect(),
        active: true,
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

fn batch(
    column: &str,
    target_version: u32,
    after: Option<Vec<String>>,
    limit: u32,
) -> RotationBatch {
    RotationBatch {
        table: "customers".into(),
        column: column.into(),
        org_id: Some(ORG.into()),
        target_version,
        after,
        limit,
    }
}

/// Runs batches until the pass is complete.
fn run_pass(
    engine: &Engine,
    source: &Arc<MemoryStorageBinding>,
    target: &Arc<MemoryStorageBinding>,
    column: &str,
    limit: u32,
) -> (u64, Vec<(Vec<String>, Reason)>, usize) {
    let (mut rotated, mut failed, mut batches) = (0, Vec::new(), 0);
    let mut after = None;
    loop {
        let p: RotationProgress = engine
            .rotate_batch(
                source.clone(),
                target.clone(),
                &batch(column, 2, after, limit),
            )
            .unwrap();
        batches += 1;
        rotated += p.rotated;
        failed.extend(p.failed);
        if p.done {
            return (rotated, failed, batches);
        }
        after = p.next_after;
    }
}

#[test]
fn rotation_batches() {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let spec = |subject_kek: bool, bi: bool| KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: bi.then(|| "HMAC-SHA512".into()),
        subject_kek,
    };
    store
        .provision(&chain, &binding("contact-pii", 1), &spec(false, true))
        .unwrap();
    store
        .provision(&chain, &binding("dob-pii", 1), &spec(true, false))
        .unwrap();
    store.put_policy(
        SERVICE,
        "customers",
        "email",
        policy("contact-pii", false, BlindIndexMode::Standalone, &[]),
    );
    store.put_policy(
        SERVICE,
        "customers",
        "date_of_birth",
        policy("dob-pii", true, BlindIndexMode::None, &[]),
    );
    store.put_policy(
        SERVICE,
        "customers",
        "status",
        policy(
            "contact-pii",
            false,
            BlindIndexMode::Compound,
            &["branch", "status"],
        ),
    );
    let engine = Engine::new(
        SERVICE,
        chain.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        Arc::new(SystemClock),
        300,
    )
    .with_data_subjects(SubjectPorts {
        keys: store.clone(),
        wrapper: Arc::new(LocalKeyWrapper::new(chain.clone(), store.clone())),
    });

    // The source database (read through its replica) and the separate target database.
    let source = Arc::new(MemoryStorageBinding::new());
    let target = Arc::new(MemoryStorageBinding::new());
    let rows: Vec<String> = (1..=5).map(|i| format!("row-{i:02}")).collect();
    for (i, row) in rows.iter().enumerate() {
        let c = ctx("email", row);
        let v = engine
            .protect_field(&c, format!("user{i}@example.com").as_bytes(), Some(ORG))
            .unwrap();
        // Row 4 belongs to Dave, whose contact data was erased (blind index cleared).
        let subject = (row == "row-04").then_some(DAVE);
        source
            .write(&c, &engine.to_stored(&v).unwrap(), subject)
            .unwrap();
    }
    assert_eq!(
        source
            .clear_blind_indexes_for_subject(Some(ORG), DAVE, None)
            .unwrap(),
        1
    );
    // An altered value: another row's signature.
    let mut altered = source.read(&ctx("email", "row-03")).unwrap().unwrap();
    altered.signature = source
        .read(&ctx("email", "row-01"))
        .unwrap()
        .unwrap()
        .signature;
    source
        .write(&ctx("email", "row-03"), &altered, None)
        .unwrap();
    for (subject, row, dob) in [
        (ALICE, "row-01", "1990-04-01"),
        (BOB, "row-02", "1985-11-30"),
        (CAROL, "row-03", "1979-01-15"),
    ] {
        let c = ctx("date_of_birth", row);
        let v = engine
            .protect_subject_field(&c, dob.as_bytes(), subject, Some(ORG))
            .unwrap();
        source
            .write(&c, &engine.to_stored(&v).unwrap(), Some(subject))
            .unwrap();
    }
    engine.erase_data_subject(Some(ORG), CAROL).unwrap();

    // Refused until the target version is the label's active version.
    let refuse = |b: RotationBatch| {
        engine
            .rotate_batch(source.clone(), target.clone(), &b)
            .unwrap_err()
            .reason()
    };
    assert_eq!(refuse(batch("email", 2, None, 10)), Reason::BindingMismatch);

    // Provision version 2; version 1 stays readable for the migration.
    for label in ["contact-pii", "dob-pii"] {
        store
            .provision(
                &chain,
                &binding(label, 2),
                &spec(label == "dob-pii", label == "contact-pii"),
            )
            .unwrap();
        store.set_status(&binding(label, 1), KeyStatus::VerifyDecryptOnly);
        engine.resolver().invalidate(&binding(label, 1));
    }
    assert_eq!(refuse(batch("email", 2, None, 0)), Reason::InvalidInput);
    assert_eq!(refuse(batch("email", 1, None, 10)), Reason::BindingMismatch);
    assert_eq!(
        refuse(batch("status", 2, None, 10)),
        Reason::PolicyNotSupported
    );

    // Searchable Mode A field, in batches of two (three batches for five rows).
    let (rotated, failed, batches) = run_pass(&engine, &source, &target, "email", 2);
    assert_eq!((rotated, batches), (4, 3));
    assert_eq!(
        failed,
        vec![(vec!["row-03".to_owned()], Reason::MacInvalid)]
    );
    let moved = target.read(&ctx("email", "row-02")).unwrap().unwrap();
    assert_eq!(moved.binding, binding("contact-pii", 2));
    assert_eq!(
        *engine
            .open_field(
                &ctx("email", "row-02"),
                &engine.from_stored(&moved).unwrap()
            )
            .unwrap(),
        b"user1@example.com"
    );
    assert!(target.read(&ctx("email", "row-03")).unwrap().is_none());
    // A cleared blind index stays cleared.
    assert!(
        target
            .read(&ctx("email", "row-04"))
            .unwrap()
            .unwrap()
            .blind_index
            .is_none()
    );
    // The recomputed blind index is found in the target.
    let q = engine
        .blind_index_query_values("customers", "email", "USER4@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        target
            .find_by_blind_index("customers", "email", &q)
            .unwrap(),
        vec![vec!["row-05".to_owned()]]
    );

    // Mode C field: the erased subject's value cannot be opened and is reported.
    let (rotated, failed, _) = run_pass(&engine, &source, &target, "date_of_birth", 100);
    assert_eq!(rotated, 2);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, vec!["row-03".to_owned()]);
    let moved = target
        .read(&ctx("date_of_birth", "row-01"))
        .unwrap()
        .unwrap();
    assert_eq!(moved.binding, binding("dob-pii", 2));
    assert_eq!(
        *engine
            .open_subject_field(
                &ctx("date_of_birth", "row-01"),
                &engine.from_stored(&moved).unwrap(),
                ALICE
            )
            .unwrap(),
        b"1990-04-01"
    );
    // The subject is recorded in the target as well (for blind-index clearing on erasure).
    assert_eq!(
        target
            .clear_blind_indexes_for_subject(Some(ORG), ALICE, None)
            .unwrap(),
        0,
        "the date of birth has no blind index"
    );

    // ---------------------------------------------------------------- validation (step 4)
    // CDC also carried the unreadable row to the target unchanged.
    let unreadable = source.read(&ctx("email", "row-03")).unwrap().unwrap();
    target
        .write(&ctx("email", "row-03"), &unreadable, None)
        .unwrap();
    let validate = |limit: u32| {
        let mut report = ValidationReport::default();
        let mut after = None;
        loop {
            let r = engine
                .validate_batch(
                    source.clone(),
                    target.clone(),
                    &batch("email", 2, after, limit),
                )
                .unwrap();
            let done = r.done;
            after = r.next_after.clone();
            report.merge(r);
            if done {
                return report;
            }
        }
    };
    let counts = || {
        (
            engine
                .count_values(source.clone(), "customers", "email", Some(ORG))
                .unwrap(),
            engine
                .count_values(target.clone(), "customers", "email", Some(ORG))
                .unwrap(),
        )
    };
    let report = validate(2);
    assert_eq!(
        (report.source_values, report.compared, report.verified),
        (5, 4, 4)
    );
    assert_eq!(
        report.unreadable_at_source,
        vec![(vec!["row-03".to_owned()], Reason::MacInvalid)]
    );
    let (s, t) = counts();
    let checks = report.checks(s, t);
    assert_eq!(
        checks
            .iter()
            .map(|c| (c.check_type, c.passed))
            .collect::<Vec<_>>(),
        [
            ("row_count", true),
            ("signature_verification", true),
            ("plaintext_hash_comparison", true),
            ("blind_index_result_set", true),
        ]
    );
    assert_eq!(
        (checks[0].expected.as_str(), checks[0].actual.as_str()),
        ("5", "5")
    );

    // Failures are detected: a value moved to another record, a missing value, a restored index.
    let r1 = target.read(&ctx("email", "row-01")).unwrap().unwrap();
    target.write(&ctx("email", "row-05"), &r1, None).unwrap();
    target.delete(&ctx("email", "row-02")).unwrap();
    let mut restored = target.read(&ctx("email", "row-04")).unwrap().unwrap();
    restored.blind_index = Some(r1.blind_index.clone().unwrap());
    target
        .write(&ctx("email", "row-04"), &restored, Some(DAVE))
        .unwrap();
    let report = validate(100);
    let pk = |r: &str| vec![r.to_owned()];
    assert_eq!(report.signature_failures, vec![pk("row-05")]);
    assert_eq!(report.not_rotated, vec![pk("row-02")]);
    assert_eq!(report.blind_index_mismatches, vec![pk("row-04")]);
    let (s, t) = counts();
    assert!(report.checks(s, t).iter().all(|c| !c.passed));
}
