//! Audit checkpoint signing through the AWS KMS JSON API, against a stand-in KMS endpoint in this
//! test (`GetPublicKey` and `Sign` answered with a local ML-DSA-65 key). The local-kms emulator
//! has no ML-DSA key specs (its `CreateKey` refuses `ML_DSA_65`), and these tests do not call AWS
//! itself: they check the request shape, the `SubjectPublicKeyInfo` parsing, the key spec check,
//! and that the signatures verify.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::audit::GENESIS;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{
    CheckpointHead, CheckpointSigner, sign_checkpoint, verify_checkpoint,
};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle};
use pqc_agility_keywrap_awskms::{
    AwsKmsCheckpointSigner, AwsKmsConfig, AwsKmsError, Credentials, ml_dsa_65_public_key_from_spki,
};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use zeroize::Zeroizing;

const ARN: &str = "arn:aws:kms:eu-west-2:111122223333:key/0190f1a2-aaaa-7bbb-8ccc-0123456789ab";
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

struct Fake {
    key: KeyHandle,
    public_key: Vec<u8>,
    key_spec: &'static str,
    requests: Mutex<Vec<serde_json::Value>>,
}

/// Serves KMS JSON requests until the test ends (one request per connection).
fn serve(fake: Arc<Fake>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let provider = AwsLcProvider::new().unwrap();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut target, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let l = line.trim_end().to_ascii_lowercase();
                if l.is_empty() {
                    break;
                }
                if let Some(v) = l.strip_prefix("x-amz-target:") {
                    target = v.trim().to_owned();
                }
                if let Some(v) = l.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
            fake.requests.lock().unwrap().push(req.clone());
            let resp = match target.as_str() {
                "trentservice.getpublickey" => serde_json::json!({
                    "KeyId": ARN,
                    "KeySpec": fake.key_spec,
                    "KeyUsage": "SIGN_VERIFY",
                    "PublicKey": B64.encode([&SPKI_PREFIX[..], &fake.public_key].concat()),
                    "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
                }),
                "trentservice.sign" => {
                    let message = B64.decode(req["Message"].as_str().unwrap()).unwrap();
                    let signature = provider
                        .sign("ML-DSA-65", &fake.key, &message, &[])
                        .unwrap();
                    serde_json::json!({
                        "KeyId": ARN,
                        "Signature": B64.encode(signature),
                        "SigningAlgorithm": "ML_DSA_SHAKE_256",
                    })
                }
                other => panic!("unexpected action {other}"),
            }
            .to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                resp.len()
            )
            .unwrap();
        }
    });
    format!("http://{addr}")
}

fn fake(key_spec: &'static str) -> Arc<Fake> {
    let g = AwsLcProvider::new()
        .unwrap()
        .generate_key("ML-DSA-65")
        .unwrap();
    Arc::new(Fake {
        key: g.handle,
        public_key: g.public,
        key_spec,
        requests: Mutex::new(Vec::new()),
    })
}

fn config(endpoint: &str) -> AwsKmsConfig {
    let mut c = AwsKmsConfig::new("eu-west-2");
    c.endpoint = Some(endpoint.into());
    c.allow_plain_http = true;
    c
}

fn creds() -> Arc<Credentials> {
    Arc::new(Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: Zeroizing::new("test-only-secret".into()),
        session_token: None,
    })
}

#[test]
fn kms_signs_checkpoints_that_verify() {
    let f = fake("ML_DSA_65");
    let ep = serve(f.clone());
    let signer =
        AwsKmsCheckpointSigner::new(&config(&ep), creds(), "alias/pqca-checkpoints").unwrap();
    assert_eq!(signer.key_id(), ARN, "the ARN, not the alias, is recorded");
    assert_eq!(signer.public_key().unwrap(), f.public_key);
    let cp = sign_checkpoint(
        &signer,
        CheckpointHead {
            checkpoint_id: "0190f1a2-9100-7c01-8d02-000000000001".into(),
            event_count: 0,
            last_row_hash: GENESIS,
            last_audit_event_id: None,
            created_epoch_ms: 1_766_016_060_000,
        },
    )
    .unwrap();
    let chain = ProviderChain::new(vec![Arc::new(AwsLcProvider::new().unwrap())], false);
    let trusted = HashMap::from([(ARN.to_owned(), f.public_key.clone())]);
    verify_checkpoint(&chain, &cp, &trusted).unwrap();
    // The Sign request: the canonical input, raw, ML_DSA_SHAKE_256, under the ARN.
    let requests = f.requests.lock().unwrap();
    let sign = requests
        .iter()
        .find(|r| r.get("Message").is_some())
        .unwrap();
    assert_eq!(sign["MessageType"], "RAW");
    assert_eq!(sign["SigningAlgorithm"], "ML_DSA_SHAKE_256");
    assert_eq!(sign["KeyId"], ARN);
    assert_eq!(
        B64.decode(sign["Message"].as_str().unwrap()).unwrap(),
        cp.signed_input().unwrap()
    );
}

#[test]
fn other_key_specs_are_refused_with_the_requirement() {
    let ep = serve(fake("ECC_NIST_P256"));
    match AwsKmsCheckpointSigner::new(&config(&ep), creds(), "alias/pqca-checkpoints") {
        Err(AwsKmsError::Config(m)) => assert!(m.contains("ML_DSA_65"), "{m}"),
        other => panic!("expected a configuration error, got {other:?}"),
    }
}

#[test]
fn spki_parsing_is_strict() {
    let pk = vec![0x42u8; 1952];
    let spki = [&SPKI_PREFIX[..], &pk].concat();
    assert_eq!(ml_dsa_65_public_key_from_spki(&spki).unwrap(), pk);
    assert!(ml_dsa_65_public_key_from_spki(&spki[..spki.len() - 1]).is_none());
    let mut other_oid = spki.clone();
    other_oid[16] = 0x13; // id-ml-dsa-87
    assert!(ml_dsa_65_public_key_from_spki(&other_oid).is_none());
}
