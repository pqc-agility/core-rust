//! Integration tests against an S3-compatible server that verifies SigV4 (SeaweedFS and RustFS in CI). Set
//! `PQCA_TEST_S3_ENDPOINT`, `PQCA_TEST_S3_ACCESS_KEY`, and `PQCA_TEST_S3_SECRET_KEY`; without them
//! the tests are skipped.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqc_agility_aws_sigv4::Credentials;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::Binding;
use pqc_agility_core::engine::{Engine, FileVerification, RangeReader, SystemClock};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_objectstore_s3::{S3Bucket, S3Config, S3RangeReader};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use zeroize::Zeroizing;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";

struct Env {
    endpoint: String,
    access: String,
    secret: String,
}

fn env() -> Option<Env> {
    Some(Env {
        endpoint: std::env::var("PQCA_TEST_S3_ENDPOINT").ok()?,
        access: std::env::var("PQCA_TEST_S3_ACCESS_KEY").ok()?,
        secret: std::env::var("PQCA_TEST_S3_SECRET_KEY").ok()?,
    })
}

fn bucket(e: &Env, secret: &str) -> Arc<S3Bucket> {
    let mut c = S3Config::new(&e.endpoint, "us-east-1");
    c.path_style = true;
    c.allow_plain_http = true;
    let creds = Arc::new(Credentials {
        access_key_id: e.access.clone(),
        secret_access_key: Zeroizing::new(secret.into()),
        session_token: None,
    });
    Arc::new(S3Bucket::new(&c, "pqca-files", creds).unwrap())
}

/// Counts ranged reads.
struct Counting(S3RangeReader, AtomicUsize);
impl RangeReader for Counting {
    fn size(&self) -> std::io::Result<u64> {
        self.0.size()
    }
    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.read_at(offset, length)
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(131) ^ (i >> 9)) as u8)
        .collect()
}

#[test]
fn encrypted_files_in_s3() {
    let Some(e) = env() else {
        eprintln!("skipped: PQCA_TEST_S3_ENDPOINT / _ACCESS_KEY / _SECRET_KEY not set");
        return;
    };
    let b = bucket(&e, &e.secret);
    b.create_bucket().unwrap();

    // Protect a file through the engine and upload the object.
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let binding = Binding {
        org_id: Some(ORG.into()),
        key_label: "documents".into(),
        key_version: 1,
    };
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index: None,
        subject_kek: false,
    };
    store.provision(&chain, &binding, &spec).unwrap();
    let engine = Engine::new(
        "docs",
        chain,
        store.clone(),
        store.clone(),
        store,
        Arc::new(SystemClock),
        300,
    );
    let input = data(300_000);
    let mut object = Vec::new();
    let p = engine
        .protect_file(
            &input[..],
            &mut object,
            "documents",
            Some(ORG),
            Some(64 * 1024),
        )
        .unwrap();
    let key = format!("org/{ORG}/{}.pqcf", p.file_id);
    b.put_object(&key, &object).unwrap();

    // Whole-file and progressive opening straight from S3.
    for mode in [FileVerification::WholeFile, FileVerification::Progressive] {
        let reader = S3RangeReader::open(b.clone(), &key).unwrap();
        assert_eq!(reader.size().unwrap(), object.len() as u64);
        let mut out = Vec::new();
        engine
            .open_file(&reader, &mut out, "documents", mode)
            .unwrap();
        assert!(out == input, "{mode:?}");
    }

    // A ranged read fetches the prefix, the footer, and only the covered chunks.
    let reader = Counting(
        S3RangeReader::open(b.clone(), &key).unwrap(),
        AtomicUsize::new(0),
    );
    let mut out = Vec::new();
    engine
        .open_file_range(&reader, 200_000, 5_000, &mut out, "documents")
        .unwrap();
    assert_eq!(out, input[200_000..205_000]);
    assert_eq!(
        reader.1.load(Ordering::SeqCst),
        4 + 1,
        "prefix and footer (two reads each) plus one chunk"
    );

    // An object replaced after opening is refused rather than mixed.
    let pinned = S3RangeReader::open(b.clone(), &key).unwrap();
    b.put_object(&key, b"replaced object").unwrap();
    assert_eq!(
        pinned.read_at(0, 8).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // Signatures are verified by the server: a wrong secret is refused.
    let wrong = bucket(&e, "not-the-secret");
    assert_eq!(
        S3RangeReader::open(wrong, &key).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        S3RangeReader::open(b, "org/missing.pqcf")
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}
