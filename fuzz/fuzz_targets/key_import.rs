//! Importing stored key material into each provider: malformed material must be rejected.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const ALGORITHMS: &[&str] = &[
    "AES-256-CTR",
    "XCHACHA20",
    "HMAC-SHA256",
    "HMAC-SHA512",
    "KMAC256",
    "AES-256-KW",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519",
    "ML-DSA-65",
    "ML-DSA-87",
    "Ed25519",
    "SLH-DSA-SHA2-128s",
];

fuzz_target!(|data: &[u8]| {
    let Some((selector, material)) = data.split_first() else {
        return;
    };
    let algorithm = ALGORITHMS[usize::from(*selector) % ALGORITHMS.len()];
    let aws = AwsLcProvider::new().expect("aws-lc-rs");
    let rc = RustCryptoProvider::new();
    for p in [&aws as &dyn CryptoProvider, &rc] {
        if p.supports(algorithm) {
            let _ = p.import_key(algorithm, material);
        }
    }
});
