//! Integration tests against an AWS Secrets Manager emulator (moto server). Set
//! `PQCA_TEST_AWS_SM_ENDPOINT` (for example `http://127.0.0.1:15000`); CI starts the emulator.
//! The emulator does not verify request signatures; the signing itself is verified against
//! AWS's published examples in `pqc-agility-aws-sigv4`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::{SecretKeyStore, SecretKeyWriter};
use pqc_agility_core::memory::generate_key_material;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_secrets_aws::{AwsConfig, AwsSecretsStore, Credentials, PROVIDER_ID};
use zeroize::Zeroizing;

fn chain() -> Arc<ProviderChain> {
    Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ))
}

fn store(endpoint: &str, prefix: &str) -> AwsSecretsStore {
    let mut c = AwsConfig::new("eu-west-2");
    c.endpoint = Some(endpoint.into());
    c.allow_plain_http = true; // local emulator
    AwsSecretsStore::new(
        &c,
        Arc::new(Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: Zeroizing::new("emulator-only".into()),
            session_token: None,
        }),
        prefix,
        chain(),
    )
    .unwrap()
}

#[test]
fn store_load_destroy_on_the_emulator() {
    let Ok(endpoint) = std::env::var("PQCA_TEST_AWS_SM_ENDPOINT") else {
        eprintln!("skipped: PQCA_TEST_AWS_SM_ENDPOINT not set");
        return;
    };
    let ch = chain();
    let s = store(&endpoint, "pqc-agility-test/");
    assert_eq!(s.provider_id(), PROVIDER_ID);
    for (kind, alg) in [
        ("symmetric_key", "AES-256-CTR"),
        ("private_key", "ML-DSA-65"),
        ("private_key", "ML-KEM-768"),
    ] {
        let (secret, public) = generate_key_material(&ch, alg).unwrap();
        let r = s.store(kind, alg, &secret).unwrap();
        assert!(r.starts_with("pqc-agility-test/"), "{r}");
        assert_eq!(*s.load(&r).unwrap(), *secret, "{alg}");
        if !public.is_empty() {
            let rp = s.store("public_key", alg, &public).unwrap();
            assert_eq!(*s.load(&rp).unwrap(), public);
            s.destroy(&rp).unwrap();
        }
        s.destroy(&r).unwrap();
        s.destroy(&r).unwrap();
        let e = s.load(&r).unwrap_err();
        assert!(
            e.message().contains("not found")
                && e.kind() == pqc_agility_core::engine::StoreErrorKind::Data,
            "{alg}"
        );
    }
    // Names outside the prefix are never read or destroyed, even if the secret exists.
    let other = store(&endpoint, "other-team/");
    let foreign = other
        .store("symmetric_key", "AES-256-CTR", &[7; 32])
        .unwrap();
    let e = s.load(&foreign).unwrap_err();
    assert!(
        e.message().contains("prefix")
            && e.kind() == pqc_agility_core::engine::StoreErrorKind::InvalidInput
    );
    assert!(s.destroy(&foreign).is_err());
    assert_eq!(*other.load(&foreign).unwrap(), [7; 32]);
    other.destroy(&foreign).unwrap();
}

#[test]
fn unreachable_endpoint_fails_closed_within_the_timeout() {
    let mut c = AwsConfig::new("eu-west-2");
    c.endpoint = Some("http://127.0.0.1:9".into());
    c.allow_plain_http = true;
    c.retries = 1;
    c.timeout = Duration::from_millis(500);
    let s = AwsSecretsStore::new(
        &c,
        Arc::new(Credentials {
            access_key_id: "AKID".into(),
            secret_access_key: Zeroizing::new("x".into()),
            session_token: None,
        }),
        "pqc-agility/",
        chain(),
    )
    .unwrap();
    let started = Instant::now();
    let e = s
        .load("pqc-agility/0190f1a2-0000-7000-8000-000000000001")
        .unwrap_err();
    assert!(
        e.message().contains("unavailable")
            && e.kind() == pqc_agility_core::engine::StoreErrorKind::Unavailable,
        "{e:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}
