//! Differential and interoperability tests between the RustCrypto and aws-lc-rs providers.
//!
//! Stored keys must be portable between backends (a deployment can change `crypto_backend`
//! without re-keying), deterministic algorithms must give identical outputs, and data protected
//! by one backend must open with the other. Hybrid KEMs and composite signatures are also
//! composed from components of different providers.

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

use pqc_agility_core::composite;
use pqc_agility_core::hybrid;
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek_handle};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle, SECRET};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

fn providers() -> (AwsLcProvider, RustCryptoProvider) {
    (AwsLcProvider::new().unwrap(), RustCryptoProvider::new())
}

/// Moves a key from one provider to the other through its stored form.
fn transfer(from: &dyn CryptoProvider, to: &dyn CryptoProvider, k: &KeyHandle) -> KeyHandle {
    to.import_key(k.algorithm(), &from.export_key(k).unwrap())
        .unwrap()
}

fn bytes(p: &dyn CryptoProvider, k: &KeyHandle) -> Vec<u8> {
    p.export_key(k).unwrap().to_vec()
}

#[test]
fn symmetric_algorithms_give_identical_outputs() {
    let (aws, rc) = providers();
    let iv = aws.random_bytes(16).unwrap();
    let msg = aws.random_bytes(1000).unwrap();

    let k_aws = aws.generate_key("AES-256-CTR").unwrap().handle;
    let k_rc = transfer(&aws, &rc, &k_aws);
    let ct = aws.encrypt("AES-256-CTR", &k_aws, &iv, &msg).unwrap();
    assert_eq!(rc.encrypt("AES-256-CTR", &k_rc, &iv, &msg).unwrap(), ct);
    assert_eq!(*rc.decrypt("AES-256-CTR", &k_rc, &iv, &ct).unwrap(), msg);

    for alg in ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"] {
        let k = rc.generate_key(alg).unwrap().handle;
        let k2 = transfer(&rc, &aws, &k);
        assert_eq!(
            rc.mac(alg, &k, &msg).unwrap(),
            aws.mac(alg, &k2, &msg).unwrap(),
            "{alg}"
        );
    }
    for alg in ["SHA-256", "SHA-384", "SHA-512"] {
        assert_eq!(
            rc.digest(alg, &msg).unwrap(),
            aws.digest(alg, &msg).unwrap(),
            "{alg}"
        );
    }

    let ikm = aws.random_bytes(64).unwrap();
    let (i1, i2) = (
        aws.import_key(SECRET, &ikm).unwrap(),
        rc.import_key(SECRET, &ikm).unwrap(),
    );
    let d1 = aws
        .hkdf("HKDF-SHA-256", &[&i1], b"salt", b"info", SECRET, 80)
        .unwrap();
    let d2 = rc
        .hkdf("HKDF-SHA-256", &[&i2], b"salt", b"info", SECRET, 80)
        .unwrap();
    assert_eq!(bytes(&aws, &d1), bytes(&rc, &d2));

    let kek = aws.generate_key("AES-256-KW").unwrap().handle;
    let kek_rc = transfer(&aws, &rc, &kek);
    let wrapped = aws.wrap_key("AES-256-KW", &kek, &k_aws).unwrap();
    assert_eq!(rc.wrap_key("AES-256-KW", &kek_rc, &k_rc).unwrap(), wrapped);
    let unwrapped = rc
        .unwrap_key("AES-256-KW", &kek_rc, &wrapped, "AES-256-CTR")
        .unwrap();
    assert_eq!(bytes(&rc, &unwrapped), bytes(&aws, &k_aws));
}

#[test]
fn ml_kem_keys_and_ciphertexts_are_portable() {
    let (aws, rc) = providers();
    let pairs: [(&dyn CryptoProvider, &dyn CryptoProvider); 2] = [(&aws, &rc), (&rc, &aws)];
    for alg in ["ML-KEM-768", "ML-KEM-1024"] {
        for (a, b) in pairs {
            let g = a.generate_key(alg).unwrap();
            let moved = transfer(a, b, &g.handle);
            assert_eq!(
                moved.fingerprint(),
                g.handle.fingerprint(),
                "{alg}: same public key"
            );
            // b encapsulates to a's public key; a decapsulates, and vice versa.
            let e = b.kem_encapsulate(alg, &g.public).unwrap();
            let z = a.kem_decapsulate(alg, &g.handle, &e.ciphertext).unwrap();
            assert_eq!(bytes(a, &z), bytes(b, &e.shared_secret), "{alg}");
            let e2 = a.kem_encapsulate(alg, &g.public).unwrap();
            let z2 = b.kem_decapsulate(alg, &moved, &e2.ciphertext).unwrap();
            assert_eq!(bytes(b, &z2), bytes(a, &e2.shared_secret), "{alg}");
        }
    }
}

#[test]
fn ml_dsa_and_ed25519_keys_and_signatures_are_portable() {
    let (aws, rc) = providers();
    let pairs: [(&dyn CryptoProvider, &dyn CryptoProvider); 2] = [(&aws, &rc), (&rc, &aws)];
    for alg in ["ML-DSA-65", "ML-DSA-87"] {
        for (a, b) in pairs {
            let g = a.generate_key(alg).unwrap();
            let moved = transfer(a, b, &g.handle);
            assert_eq!(
                moved.fingerprint(),
                g.handle.fingerprint(),
                "{alg}: same public key"
            );
            for ctx in [&b""[..], b"COMPSIG-label"] {
                let sig = a.sign(alg, &g.handle, b"m", ctx).unwrap();
                assert!(b.verify(alg, &g.public, b"m", &sig, ctx).unwrap(), "{alg}");
                let sig2 = b.sign(alg, &moved, b"m", ctx).unwrap();
                assert!(a.verify(alg, &g.public, b"m", &sig2, ctx).unwrap(), "{alg}");
            }
        }
    }
    // Ed25519 is deterministic: identical signatures.
    let g = rc.generate_key("Ed25519").unwrap();
    let moved = transfer(&rc, &aws, &g.handle);
    assert_eq!(
        rc.sign("Ed25519", &g.handle, b"m", &[]).unwrap(),
        aws.sign("Ed25519", &moved, b"m", &[]).unwrap()
    );
}

#[test]
fn hybrid_kem_across_providers() {
    let (aws, rc) = providers();
    // Recipient key: ML-KEM from aws-lc-rs, X25519 from RustCrypto.
    let g = hybrid::generate(&aws, &rc).unwrap();
    // Sender composes the other way round, from the public key only.
    let e = hybrid::encapsulate(&rc, &aws, &g.public).unwrap();
    let z = hybrid::decapsulate(&aws, &rc, &g.handle, &e.ciphertext).unwrap();
    let ctx = KemDekContext {
        org_id: None,
        key_label: "partner-feed",
        key_version: 1,
        kem_algorithm: hybrid::X25519_MLKEM768,
        recipient_public_key: &g.public,
        kem_ciphertext: &e.ciphertext,
    };
    let sender = derive_dek_handle(&rc, &e.shared_secret.ikm(), &ctx, "AES-256-CTR").unwrap();
    let receiver = derive_dek_handle(&aws, &z.ikm(), &ctx, "AES-256-CTR").unwrap();
    assert_eq!(bytes(&rc, &sender), bytes(&aws, &receiver));

    // The stored hybrid key reloads entirely into RustCrypto and still decapsulates.
    let stored = hybrid::export(&aws, &rc, &g.handle).unwrap();
    let reloaded = hybrid::import(&rc, &rc, &stored).unwrap();
    let z2 = hybrid::decapsulate(&rc, &rc, &reloaded, &e.ciphertext).unwrap();
    let again = derive_dek_handle(&rc, &z2.ikm(), &ctx, "AES-256-CTR").unwrap();
    assert_eq!(bytes(&rc, &again), bytes(&rc, &sender));
}

#[test]
fn composites_across_providers() {
    let (aws, rc) = providers();
    for c in composite::COMBINATIONS {
        // ML-DSA from aws-lc-rs; the classical component from RustCrypto (needed for ECDSA P-384
        // and Ed448, which the aws-lc-rs provider does not expose).
        let g = composite::generate(c.name, &aws, &rc).unwrap();
        let sig = composite::sign(c.name, &aws, &rc, &g.handle, b"WIRE:v1", &[]).unwrap();
        // Verified entirely with RustCrypto.
        assert!(
            composite::verify(c.name, &rc, &rc, &g.public, b"WIRE:v1", &sig, &[]).unwrap(),
            "{}",
            c.name
        );
        assert!(
            !composite::verify(c.name, &rc, &rc, &g.public, b"WIRE:v2", &sig, &[]).unwrap(),
            "{}",
            c.name
        );
        // The stored key moves to RustCrypto; its signatures verify with the mixed composition.
        let stored = composite::export(c.name, &aws, &rc, &g.handle).unwrap();
        let moved = composite::import(c.name, &rc, &rc, &stored).unwrap();
        let sig2 = composite::sign(c.name, &rc, &rc, &moved, b"WIRE:v1", &[]).unwrap();
        assert!(
            composite::verify(c.name, &aws, &rc, &g.public, b"WIRE:v1", &sig2, &[]).unwrap(),
            "{}",
            c.name
        );
    }
}
