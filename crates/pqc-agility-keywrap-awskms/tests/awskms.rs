//! Integration tests against a local AWS KMS emulator (`nsmithuk/local-kms`). Set
//! `PQCA_TEST_AWS_KMS_ENDPOINT` (e.g. `http://127.0.0.1:18080`); without it the tests are skipped.
//! The emulator does not check signatures; SigV4 is verified by the unit tests against AWS's
//! published examples.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::sync::Arc;
use std::time::Duration;

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, KeyStatus, Reason};
use pqc_agility_core::engine::{
    BlindIndexMode, Engine, FieldPolicy, KeyMetadataRepository, SubjectPorts, SystemClock,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_core::subject::{DataSubjectKeyRepository, ErasureOutcome, KekBinding, KeyWrapper};
use pqc_agility_keywrap_awskms::{ALGORITHM, AwsKmsConfig, AwsKmsKeyWrapper, Credentials};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use zeroize::Zeroizing;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ALICE: &str = "0190f1a2-8a00-7b11-9c22-00000000a11c";
const LABEL: &str = "patient-pii";
const REGION: &str = "eu-west-2";

fn endpoint() -> Option<String> {
    std::env::var("PQCA_TEST_AWS_KMS_ENDPOINT").ok()
}

fn creds() -> Arc<Credentials> {
    Arc::new(Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: Zeroizing::new("test-only-secret".into()),
        session_token: None,
    })
}

fn config(endpoint: &str) -> AwsKmsConfig {
    let mut c = AwsKmsConfig::new(REGION);
    c.endpoint = Some(endpoint.into());
    c.allow_plain_http = true;
    c
}

/// Creates a symmetric KMS key on the emulator (test setup; the emulator ignores signatures).
fn create_key(endpoint: &str) -> String {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post(format!("{endpoint}/"))
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", "TrentService.CreateKey")
        .send("{}")
        .unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap();
    json["KeyMetadata"]["Arn"].as_str().unwrap().to_owned()
}

fn b(v: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: LABEL.into(),
        key_version: v,
    }
}

fn provision(store: &MemoryStore, chain: &ProviderChain, v: u32, kms_key: &str) {
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: false,
    };
    store.provision(chain, &b(v), &spec).unwrap();
    let mut enc = store.encryption_key(&b(v)).unwrap().unwrap();
    enc.subject_kek_ref = Some(kms_key.into());
    let sig = store.signature_key(&b(v)).unwrap().unwrap();
    store.put_records(enc, sig, None);
}

#[test]
fn mode_c_with_aws_kms() {
    let Some(ep) = endpoint() else {
        eprintln!("skipped: PQCA_TEST_AWS_KMS_ENDPOINT not set");
        return;
    };
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let (k1, k2) = (create_key(&ep), create_key(&ep));
    let store = Arc::new(MemoryStore::new());
    store.put_policy(
        "clinic",
        "patients",
        "date_of_birth",
        FieldPolicy {
            key_label: LABEL.into(),
            data_subject_scope: true,
            blind_index: BlindIndexMode::None,
            normalization_rule: None,
            compound_columns: Vec::new(),
            active: true,
        },
    );
    provision(&store, &chain, 1, &k1);
    let wrapper = Arc::new(AwsKmsKeyWrapper::new(&config(&ep), creds(), chain.clone()).unwrap());
    let engine = || {
        Engine::new(
            "clinic",
            chain.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            Arc::new(SystemClock),
            300,
        )
        .with_data_subjects(SubjectPorts {
            keys: store.clone(),
            wrapper: wrapper.clone(),
        })
    };
    let ctx = FieldContext {
        table: "patients".into(),
        column: "date_of_birth".into(),
        record_pk: vec![ALICE.into()],
        row_version: None,
    };

    let v = engine()
        .protect_subject_field(&ctx, b"1990-04-01", ALICE, Some(ORG))
        .unwrap();
    let rec = store.find(Some(ORG), ALICE, LABEL).unwrap().unwrap();
    assert_eq!(rec.wrap_algorithm, ALGORITHM);
    assert!(
        rec.wrapped_key.len() > 40,
        "a KMS ciphertext blob, {} bytes",
        rec.wrapped_key.len()
    );
    assert_eq!(
        *engine().open_subject_field(&ctx, &v, ALICE).unwrap(),
        b"1990-04-01"
    );

    // Bound to the purpose key version (encryption context) and authenticated.
    let kek1 = KekBinding {
        binding: &b(1),
        kek_ref: &k1,
    };
    let as_v2 = KekBinding {
        binding: &b(2),
        kek_ref: &k1,
    };
    assert!(
        wrapper
            .unwrap(&kek1, &rec.wrapped_key, "AES-256-CTR")
            .is_ok()
    );
    assert_eq!(
        wrapper
            .unwrap(&as_v2, &rec.wrapped_key, "AES-256-CTR")
            .unwrap_err()
            .reason(),
        Reason::DecryptionFailed
    );
    let mut tampered = rec.wrapped_key.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        wrapper
            .unwrap(&kek1, &tampered, "AES-256-CTR")
            .unwrap_err()
            .reason(),
        Reason::DecryptionFailed
    );

    // Rotation to a second KMS key; re-wrap moves the subject key; old values still open.
    provision(&store, &chain, 2, &k2);
    store.set_status(&b(1), KeyStatus::VerifyDecryptOnly);
    let e = engine();
    assert_eq!(e.rewrap_subject_keys(Some(ORG), LABEL, 10).unwrap(), 1);
    assert_eq!(
        store
            .find(Some(ORG), ALICE, LABEL)
            .unwrap()
            .unwrap()
            .wrapping_key_version,
        2
    );
    assert_eq!(
        *engine().open_subject_field(&ctx, &v, ALICE).unwrap(),
        b"1990-04-01"
    );

    // Erasure.
    assert_eq!(
        e.erase_data_subject(Some(ORG), ALICE).unwrap(),
        ErasureOutcome::Executed { deleted: 1 }
    );
    assert_eq!(
        engine()
            .open_subject_field(&ctx, &v, ALICE)
            .unwrap_err()
            .reason(),
        Reason::KeyNotFound
    );

    // An unknown key is refused.
    let key = AwsLcProvider::new()
        .unwrap()
        .generate_key("AES-256-CTR")
        .unwrap()
        .handle;
    let missing =
        format!("arn:aws:kms:{REGION}:111122223333:key/00000000-0000-0000-0000-000000000000");
    assert_eq!(
        wrapper
            .wrap(
                &KekBinding {
                    binding: &b(1),
                    kek_ref: &missing
                },
                &key
            )
            .unwrap_err()
            .reason(),
        Reason::StoreUnavailable
    );
}

#[test]
fn unreachable_endpoint_fails_closed_and_fast() {
    let mut c = config("http://127.0.0.1:9");
    c.timeout = Duration::from_millis(500);
    c.retries = 1;
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let w = AwsKmsKeyWrapper::new(&c, creds(), chain).unwrap();
    let key = AwsLcProvider::new()
        .unwrap()
        .generate_key("AES-256-CTR")
        .unwrap()
        .handle;
    let started = std::time::Instant::now();
    let err = w
        .wrap(
            &KekBinding {
                binding: &b(1),
                kek_ref: "alias/pqca-test",
            },
            &key,
        )
        .unwrap_err();
    assert_eq!(err.reason(), Reason::StoreUnavailable);
    assert!(started.elapsed() < Duration::from_secs(3));
}
