//! Tests for the aws-lc-rs provider: published known-answer tests, the specification's conformance
//! vectors, key-handle isolation, round trips for randomized post-quantum algorithms, and the
//! startup capability check.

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

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::composite;
use pqc_agility_core::hybrid;
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek, derive_dek_handle};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle, ProviderError, SECRET};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use serde_json::Value;

fn p() -> AwsLcProvider {
    AwsLcProvider::new().expect("provider")
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

fn key(alg: &str, hex_key: &str) -> KeyHandle {
    p().import_key(alg, &h(hex_key)).unwrap()
}

fn export(k: &KeyHandle) -> Vec<u8> {
    p().export_key(k).unwrap().to_vec()
}

fn spec(path: &str) -> Value {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    let text = std::fs::read_to_string(dir.join(path))
        .expect("spec submodule (git submodule update --init)");
    serde_json::from_str(&text).unwrap()
}

// ----------------------------------------------------------------------------- known-answer tests

#[test]
fn aes_256_ctr_sp800_38a_f55() {
    let k = key(
        "AES-256-CTR",
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    );
    let iv = h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let pt = h(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    let ct = h(
        "601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5 2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6",
    );
    assert_eq!(p().encrypt("AES-256-CTR", &k, &iv, &pt).unwrap(), ct);
    assert_eq!(*p().decrypt("AES-256-CTR", &k, &iv, &ct).unwrap(), pt);
    assert!(p().encrypt("AES-256-CTR", &k, &iv[..12], &pt).is_err());
}

#[test]
fn hmac_rfc4231_test_case_6_and_7() {
    // Test cases 6 and 7 use a 131-byte key, which satisfies the 32-byte import minimum.
    let k_hex = "aa".repeat(131);
    let k256 = key("HMAC-SHA256", &k_hex);
    let k512 = key("HMAC-SHA512", &k_hex);
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(
        p().mac("HMAC-SHA256", &k256, data).unwrap(),
        h("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    let t512 = h(
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    );
    assert_eq!(p().mac("HMAC-SHA512", &k512, data).unwrap(), t512);
    assert!(p().mac_verify("HMAC-SHA512", &k512, data, &t512).unwrap());
    let mut bad = t512.clone();
    bad[0] ^= 1;
    assert!(!p().mac_verify("HMAC-SHA512", &k512, data, &bad).unwrap());
    // Short HMAC keys are rejected on import.
    assert!(p().import_key("HMAC-SHA512", b"Jefe").is_err());
}

#[test]
fn sha2_abc_one_shot_and_incremental() {
    let expected = h(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    assert_eq!(p().digest("SHA-512", b"abc").unwrap(), expected);
    let mut inc = p().hash("SHA-512").unwrap();
    inc.update(b"a");
    inc.update(b"");
    inc.update(b"bc");
    assert_eq!(inc.finish(), expected);
    assert_eq!(
        p().digest("SHA-256", b"abc").unwrap(),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[test]
fn hkdf_rfc5869_test_case_1() {
    let ikm = p().import_key(SECRET, &[0x0b; 22]).unwrap();
    let okm = p()
        .hkdf(
            "HKDF-SHA-256",
            &[&ikm],
            &h("000102030405060708090a0b0c"),
            &h("f0f1f2f3f4f5f6f7f8f9"),
            SECRET,
            42,
        )
        .unwrap();
    assert_eq!(
        export(&okm),
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    // Split input keying material is concatenated in order.
    let a = p().import_key(SECRET, &[0x0b; 10]).unwrap();
    let b = p().import_key(SECRET, &[0x0b; 12]).unwrap();
    let split = p()
        .hkdf(
            "HKDF-SHA-256",
            &[&a, &b],
            &h("000102030405060708090a0b0c"),
            &h("f0f1f2f3f4f5f6f7f8f9"),
            SECRET,
            42,
        )
        .unwrap();
    assert_eq!(export(&split), export(&okm));
}

#[test]
fn aes_key_wrap_rfc3394_4_6() {
    let kek = key(
        "AES-256-KW",
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    );
    let data_key = key(
        "AES-256-CTR",
        "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
    );
    let wrapped =
        h("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    assert_eq!(
        p().wrap_key("AES-256-KW", &kek, &data_key).unwrap(),
        wrapped
    );
    let unwrapped = p()
        .unwrap_key("AES-256-KW", &kek, &wrapped, "AES-256-CTR")
        .unwrap();
    assert_eq!(unwrapped.algorithm(), "AES-256-CTR");
    assert_eq!(export(&unwrapped), export(&data_key));
    let mut bad = wrapped.clone();
    bad[5] ^= 1;
    assert!(
        p().unwrap_key("AES-256-KW", &kek, &bad, "AES-256-CTR")
            .is_err()
    );
}

#[test]
fn ed25519_rfc8032_test_1() {
    let sk = key(
        "Ed25519",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    );
    let public = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = h(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(p().sign("Ed25519", &sk, b"", &[]).unwrap(), sig);
    assert!(p().verify("Ed25519", &public, b"", &sig, &[]).unwrap());
    assert!(!p().verify("Ed25519", &public, b"x", &sig, &[]).unwrap());
    // The handle's fingerprint is the SHA-256 of the public key.
    assert_eq!(
        sk.fingerprint().unwrap(),
        hex::encode(p().digest("SHA-256", &public).unwrap())
    );
}

// ----------------------------------------------------------------------------- key-handle isolation

#[test]
fn key_handles_are_bound_to_one_algorithm() {
    let raw = "11".repeat(32);
    let enc = key("AES-256-CTR", &raw);
    let mac = key("HMAC-SHA256", &raw);
    let iv = [0u8; 16];
    // An encryption key cannot MAC, and a MAC key cannot encrypt or wrap.
    assert!(matches!(
        p().mac("HMAC-SHA256", &enc, b"x"),
        Err(ProviderError::InvalidInput(_))
    ));
    assert!(matches!(
        p().encrypt("AES-256-CTR", &mac, &iv, b"x"),
        Err(ProviderError::InvalidInput(_))
    ));
    assert!(p().wrap_key("AES-256-KW", &mac, &enc).is_err());
    // A data-key handle cannot be used as HKDF input keying material.
    assert!(
        p().hkdf("HKDF-SHA-256", &[&enc], &[], b"", SECRET, 32)
            .is_err()
    );
    // A signing key cannot decapsulate.
    let sig = p().generate_key("ML-DSA-65").unwrap();
    assert!(
        p().kem_decapsulate("ML-KEM-768", &sig.handle, &[0u8; 1088])
            .is_err()
    );
    // Debug output never shows key material.
    let shown = format!("{enc:?}");
    assert!(shown.contains("AES-256-CTR") && !shown.contains(&raw));
}

#[test]
fn generated_keys_export_and_reimport() {
    for alg in [
        "AES-256-CTR",
        "HMAC-SHA512",
        "ML-KEM-768",
        "X25519",
        "ML-DSA-87",
        "Ed25519",
    ] {
        let g = p().generate_key(alg).unwrap();
        let again = p()
            .import_key(alg, &p().export_key(&g.handle).unwrap())
            .unwrap();
        assert_eq!(export(&again), export(&g.handle), "{alg}");
        assert_eq!(again.fingerprint(), g.handle.fingerprint(), "{alg}");
    }
}

// ----------------------------------------------------------------------------- conformance vectors

#[test]
fn provider_reproduces_conformance_vectors() {
    let doc = spec("conformance/vectors/canonical-v1.json");
    let vectors = doc["vectors"].as_array().unwrap();
    let by_id = |id: &str| vectors.iter().find(|v| v["id"] == id).unwrap().clone();

    // Subject key commitment (Mode C): 32 zero bytes under the subject key and derived nonce.
    let sc = by_id("subject-key-commit-001");
    let sk = key("AES-256-CTR", sc["subject_key_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(
            p().encrypt(
                "AES-256-CTR",
                &sk,
                &h(sc["expected"]["nonce_hex"].as_str().unwrap()),
                &[0u8; 32]
            )
            .unwrap()
        ),
        sc["expected"]["commitment_hex"].as_str().unwrap()
    );

    // HMAC-SHA512 over the DB_FIELD canonical input.
    let k = key("HMAC-SHA512", doc["keys"]["ds_key"].as_str().unwrap());
    let db = by_id("db-field-001");
    let input = h(db["expected"]["canonical_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(p().mac("HMAC-SHA512", &k, &input).unwrap()),
        db["expected"]["mac_hex"].as_str().unwrap()
    );

    // KEM_DEK:v1 through the provider equals the core reference derivation and the vector.
    let kd = by_id("kem-dek-001");
    let (pk, ct) = (vec![0x11u8; 1184], vec![0x5au8; 1088]);
    let ctx = KemDekContext {
        org_id: Some("0190f1a2-7b3c-7d4e-8f50-123456789abc"),
        key_label: "customer-pii",
        key_version: 3,
        kem_algorithm: "ML-KEM-768",
        recipient_public_key: &pk,
        kem_ciphertext: &ct,
    };
    let ikm_bytes = h(kd["ikm_hex"].as_str().unwrap());
    let ikm = p().import_key(SECRET, &ikm_bytes).unwrap();
    let dek = derive_dek_handle(&p(), &[&ikm], &ctx, "AES-256-CTR").unwrap();
    assert_eq!(dek.algorithm(), "AES-256-CTR");
    assert_eq!(
        hex::encode(export(&dek)),
        kd["expected"]["okm_hex"].as_str().unwrap()
    );
    assert_eq!(export(&dek), derive_dek(&ikm_bytes, &ctx).unwrap().to_vec());
}

// ----------------------------------------------------------------------------- post-quantum round trips

#[test]
fn ml_kem_round_trip_and_sizes() {
    for (alg, pk_len, ct_len) in [("ML-KEM-768", 1184, 1088), ("ML-KEM-1024", 1568, 1568)] {
        let kp = p().generate_key(alg).unwrap();
        assert_eq!(kp.public.len(), pk_len, "{alg} public key");
        let enc = p().kem_encapsulate(alg, &kp.public).unwrap();
        assert_eq!(enc.ciphertext.len(), ct_len, "{alg} ciphertext");
        let ss = p()
            .kem_decapsulate(alg, &kp.handle, &enc.ciphertext)
            .unwrap();
        assert_eq!(export(&ss).len(), 32);
        assert_eq!(
            export(&ss),
            export(&enc.shared_secret),
            "{alg} shared secret"
        );
        // Implicit rejection: a modified ciphertext yields a different secret, not an error.
        let mut bad = enc.ciphertext.clone();
        bad[0] ^= 1;
        let other = p().kem_decapsulate(alg, &kp.handle, &bad).unwrap();
        assert_ne!(export(&other), export(&enc.shared_secret));
        // A stored key whose embedded public key was altered fails the FIPS 203 hash check.
        let mut stored = export(&kp.handle);
        let k = pk_len / 384;
        stored[384 * k] ^= 1;
        assert!(p().import_key(alg, &stored).is_err());
        assert!(p().import_key(alg, &stored[1..]).is_err());
    }
}

#[test]
fn x25519_component_round_trip() {
    let kp = p().generate_key("X25519").unwrap();
    assert_eq!(kp.public.len(), 32);
    let enc = p().kem_encapsulate("X25519", &kp.public).unwrap();
    let ss = p()
        .kem_decapsulate("X25519", &kp.handle, &enc.ciphertext)
        .unwrap();
    assert_eq!(export(&ss), export(&enc.shared_secret));
}

#[test]
fn hybrid_kem_round_trip_with_kem_dek() {
    let prov = p();
    let kp = hybrid::generate(&prov, &prov).unwrap();
    assert_eq!(kp.public.len(), 1216);
    let enc = hybrid::encapsulate(&prov, &prov, &kp.public).unwrap();
    assert_eq!(enc.ciphertext.len(), 1120);
    let z = hybrid::decapsulate(&prov, &prov, &kp.handle, &enc.ciphertext).unwrap();

    // Both sides derive the same data key, bound to the ciphertext and the recipient public key.
    let ctx = KemDekContext {
        org_id: None,
        key_label: "ingest",
        key_version: 1,
        kem_algorithm: hybrid::X25519_MLKEM768,
        recipient_public_key: &kp.public,
        kem_ciphertext: &enc.ciphertext,
    };
    let sender = derive_dek_handle(&prov, &enc.shared_secret.ikm(), &ctx, "AES-256-CTR").unwrap();
    let receiver = derive_dek_handle(&prov, &z.ikm(), &ctx, "AES-256-CTR").unwrap();
    assert_eq!(export(&sender), export(&receiver));

    // The stored form round-trips: ML-KEM decapsulation key || X25519 scalar.
    let stored = hybrid::export(&prov, &prov, &kp.handle).unwrap();
    assert_eq!(stored.len(), 2400 + 32);
    let reloaded = hybrid::import(&prov, &prov, &stored).unwrap();
    let z2 = hybrid::decapsulate(&prov, &prov, &reloaded, &enc.ciphertext).unwrap();
    assert_eq!(
        export(&derive_dek_handle(&prov, &z2.ikm(), &ctx, "AES-256-CTR").unwrap()),
        export(&sender)
    );

    // Tampering with the X25519 part changes the derived key.
    let mut bad = enc.ciphertext.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let z_bad = hybrid::decapsulate(&prov, &prov, &kp.handle, &bad).unwrap();
    let ctx_bad = KemDekContext {
        kem_ciphertext: &bad,
        ..ctx
    };
    assert_ne!(
        export(&derive_dek_handle(&prov, &z_bad.ikm(), &ctx_bad, "AES-256-CTR").unwrap()),
        export(&sender)
    );
}

#[test]
fn ml_dsa_round_trip_sizes_and_context() {
    for (alg, pk_len, sig_len) in [("ML-DSA-65", 1952, 3309), ("ML-DSA-87", 2592, 4627)] {
        let kp = p().generate_key(alg).unwrap();
        assert_eq!(kp.public.len(), pk_len, "{alg} public key");
        assert_eq!(export(&kp.handle).len(), 32, "{alg} seed");
        let msg = b"DB_FIELD:v1 canonical input";
        let sig = p().sign(alg, &kp.handle, msg, &[]).unwrap();
        assert_eq!(sig.len(), sig_len, "{alg} signature");
        assert!(p().verify(alg, &kp.public, msg, &sig, &[]).unwrap());
        assert!(!p().verify(alg, &kp.public, b"tampered", &sig, &[]).unwrap());
        // A signature made with a context only verifies with the same context. The FIPS module
        // rejects non-empty contexts.
        if !p().supports_signature_context(alg) {
            assert!(p().sign(alg, &kp.handle, msg, b"label").is_err());
            continue;
        }
        let with_ctx = p().sign(alg, &kp.handle, msg, b"label").unwrap();
        assert!(
            p().verify(alg, &kp.public, msg, &with_ctx, b"label")
                .unwrap()
        );
        assert!(!p().verify(alg, &kp.public, msg, &with_ctx, &[]).unwrap());
    }
}

#[cfg(not(feature = "fips"))]
#[test]
fn composite_mldsa65_ed25519_round_trip_and_non_separability() {
    let prov = p();
    let kp = composite::generate(composite::MLDSA65_ED25519_SHA512, &prov, &prov).unwrap();
    assert_eq!(kp.public.len(), 1952 + 32);
    let msg = b"WIRE:v1 canonical input";
    let sig = composite::sign(
        composite::MLDSA65_ED25519_SHA512,
        &prov,
        &prov,
        &kp.handle,
        msg,
        &[],
    )
    .unwrap();
    assert_eq!(sig.len(), 3309 + 64);
    assert!(
        composite::verify(
            composite::MLDSA65_ED25519_SHA512,
            &prov,
            &prov,
            &kp.public,
            msg,
            &sig,
            &[]
        )
        .unwrap()
    );
    assert!(
        !composite::verify(
            composite::MLDSA65_ED25519_SHA512,
            &prov,
            &prov,
            &kp.public,
            b"tampered",
            &sig,
            &[]
        )
        .unwrap()
    );

    // Stripping the classical component fails.
    assert!(
        !composite::verify(
            composite::MLDSA65_ED25519_SHA512,
            &prov,
            &prov,
            &kp.public,
            msg,
            &sig[..3309],
            &[]
        )
        .unwrap()
    );

    // An ML-DSA signature over M' without the composite Label as context does not verify:
    // the ML-DSA component cannot be lifted out and reused as a standalone signature.
    let stored =
        composite::export(composite::MLDSA65_ED25519_SHA512, &prov, &prov, &kp.handle).unwrap();
    let mldsa_only = prov.import_key("ML-DSA-65", &stored[..32]).unwrap();
    let m_prime = composite::message_representative(
        composite::MLDSA65_ED25519_SHA512,
        &prov,
        &prov,
        msg,
        &[],
    )
    .unwrap();
    let mut forged = prov.sign("ML-DSA-65", &mldsa_only, &m_prime, &[]).unwrap();
    forged.extend_from_slice(&sig[3309..]);
    assert!(
        !composite::verify(
            composite::MLDSA65_ED25519_SHA512,
            &prov,
            &prov,
            &kp.public,
            msg,
            &forged,
            &[]
        )
        .unwrap()
    );

    // The stored form round-trips.
    let reloaded =
        composite::import(composite::MLDSA65_ED25519_SHA512, &prov, &prov, &stored).unwrap();
    let sig2 = composite::sign(
        composite::MLDSA65_ED25519_SHA512,
        &prov,
        &prov,
        &reloaded,
        msg,
        &[],
    )
    .unwrap();
    assert!(
        composite::verify(
            composite::MLDSA65_ED25519_SHA512,
            &prov,
            &prov,
            &kp.public,
            msg,
            &sig2,
            &[]
        )
        .unwrap()
    );
}

#[test]
fn unsupported_algorithms_are_reported() {
    for alg in [
        "SLH-DSA-SHA2-128s",
        "KMAC256",
        "XCHACHA20",
        "Ed448",
        "HQC-KEM",
    ] {
        assert!(!p().supports(alg), "{alg}");
    }
    assert!(matches!(
        p().hash("SHA3-256"),
        Err(ProviderError::Unsupported(_))
    ));
}

// ----------------------------------------------------------------------------- provider chain

#[test]
fn startup_capability_check_against_the_nist_fips_profile() {
    let pack = spec("policy-packs/core/2026.12.4/pack.json");
    let enabled: Vec<String> = pack["algorithm_setting_sets"]["nist_default"]["enabled"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();
    let enabled_refs: Vec<&str> = enabled.iter().map(String::as_str).collect();

    let chain = ProviderChain::new(vec![Arc::new(p())], false);
    let report = chain.check(&enabled_refs);
    let unresolved: BTreeSet<&str> = report.unresolved.iter().map(|(a, _)| a.as_str()).collect();
    // aws-lc-rs alone cannot serve these; the chain needs a second backend (e.g., RustCrypto).
    // SLH-DSA-SHA2-128s (Category 1) is disabled by default from pack 2026.12.4.
    assert!(!enabled_refs.contains(&"SLH-DSA-SHA2-128s"));
    let mut expected: BTreeSet<&str> = [
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-256s",
        "KMAC256",
        "MLDSA87-Ed448-SHAKE256",
    ]
    .into_iter()
    .collect();
    // In FIPS mode, ML-DSA context strings (required by composites) are unavailable.
    if cfg!(feature = "fips") {
        expected.insert("MLDSA65-Ed25519-SHA512");
    }
    assert_eq!(unresolved, expected);
    assert!(!report.is_complete());
    // The ECDSA P-384 composite is opt-in from pack 2026.12.3.
    assert!(!enabled_refs.contains(&"MLDSA87-ECDSA-P384-SHA512"));

    let find = |a: &str| {
        report
            .resolved
            .iter()
            .find(|(n, _)| n == a)
            .map(|(_, r)| r.clone())
    };
    assert_eq!(find("AES-256-CTR"), Some(Resolution::Direct(0)));
    assert_eq!(
        find("X25519MLKEM768"),
        Some(Resolution::Composed {
            pq: 0,
            classical: 0
        })
    );
    #[cfg(not(feature = "fips"))]
    assert_eq!(
        find("MLDSA65-Ed25519-SHA512"),
        Some(Resolution::Composed {
            pq: 0,
            classical: 0
        })
    );

    // A profile limited to what aws-lc-rs serves passes the check.
    let served: Vec<&str> = enabled_refs
        .iter()
        .copied()
        .filter(|a| !expected.contains(a))
        .collect();
    assert!(chain.check(&served).is_complete());
}

#[cfg(not(feature = "fips"))]
#[test]
fn validated_module_required_but_not_available() {
    let prov = p();
    assert!(!prov.info().validated_module);
    let chain = ProviderChain::new(vec![Arc::new(prov)], true);
    assert_eq!(
        chain.resolve("ML-KEM-768"),
        Err(ProviderError::NotValidated("ML-KEM-768".into()))
    );
    assert_eq!(
        chain.resolve("SLH-DSA-SHA2-128s"),
        Err(ProviderError::Unsupported("SLH-DSA-SHA2-128s".into()))
    );
}

#[cfg(feature = "fips")]
#[test]
fn validated_module_in_fips_mode() {
    let prov = p();
    assert!(prov.info().validated_module);
    let chain = ProviderChain::new(vec![Arc::new(prov)], true);
    assert_eq!(chain.resolve("ML-KEM-768"), Ok(Resolution::Direct(0)));
    assert_eq!(chain.resolve("AES-256-CTR"), Ok(Resolution::Direct(0)));
    // ML-DSA is not claimed as validated until its inclusion in the certificate is confirmed.
    assert_eq!(
        chain.resolve("ML-DSA-65"),
        Err(ProviderError::NotValidated("ML-DSA-65".into()))
    );
    // The hybrid's PQ component is validated; the classical component may sit outside the boundary.
    assert_eq!(
        chain.resolve("X25519MLKEM768"),
        Ok(Resolution::Composed {
            pq: 0,
            classical: 0
        })
    );
}
