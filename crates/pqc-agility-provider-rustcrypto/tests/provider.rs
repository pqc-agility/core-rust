//! Tests for the RustCrypto provider: published known-answer tests, the specification's
//! conformance vectors, round trips with registry sizes, and the provider chain with aws-lc-rs.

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
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek_handle};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle, ProviderError, SECRET};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::{RustCryptoProvider, kmac256};
use serde_json::Value;

fn rc() -> RustCryptoProvider {
    RustCryptoProvider::new()
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}

fn key(alg: &str, hex_key: &str) -> KeyHandle {
    rc().import_key(alg, &h(hex_key)).unwrap()
}

fn export(k: &KeyHandle) -> Vec<u8> {
    rc().export_key(k).unwrap().to_vec()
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
    assert_eq!(rc().encrypt("AES-256-CTR", &k, &iv, &pt).unwrap(), ct);
    assert_eq!(*rc().decrypt("AES-256-CTR", &k, &iv, &ct).unwrap(), pt);
}

#[test]
fn xchacha20_round_trip_and_nonce_length() {
    let k = rc().generate_key("XCHACHA20").unwrap().handle;
    let nonce = rc().random_bytes(24).unwrap();
    let pt = b"stream cipher, two-step design".to_vec();
    let ct = rc().encrypt("XCHACHA20", &k, &nonce, &pt).unwrap();
    assert_ne!(ct, pt);
    assert_eq!(*rc().decrypt("XCHACHA20", &k, &nonce, &ct).unwrap(), pt);
    assert!(rc().encrypt("XCHACHA20", &k, &nonce[..16], &pt).is_err());
}

#[test]
fn hmac_rfc4231_test_case_6() {
    let k = key("HMAC-SHA512", &"aa".repeat(131));
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let t = h(
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    );
    assert_eq!(rc().mac("HMAC-SHA512", &k, data).unwrap(), t);
    assert!(rc().mac_verify("HMAC-SHA512", &k, data, &t).unwrap());
    assert!(!rc().mac_verify("HMAC-SHA512", &k, data, &t[..63]).unwrap());
}

#[test]
fn kmac256_sp800_185_samples() {
    let k = h("404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F");
    let data_200: Vec<u8> = (0u8..=0xC7).collect();
    // Sample #4
    assert_eq!(
        kmac256(&k, &h("00010203"), 64, b"My Tagged Application").unwrap(),
        h(
            "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
        )
    );
    // Sample #5 (empty customization, as used by this specification)
    let s5 = h(
        "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69",
    );
    assert_eq!(kmac256(&k, &data_200, 64, b"").unwrap(), s5);
    // Sample #6
    assert_eq!(
        kmac256(&k, &data_200, 64, b"My Tagged Application").unwrap(),
        h(
            "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"
        )
    );
    // Through the provider: KMAC256 with a 32-byte key, 64-byte output, empty customization.
    let kh = key(
        "KMAC256",
        "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F",
    );
    assert_eq!(rc().mac("KMAC256", &kh, &data_200).unwrap(), s5);
}

#[test]
fn sha2_and_shake256() {
    assert_eq!(
        rc().digest("SHA-256", b"abc").unwrap(),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        rc().digest("SHAKE256-512", b"").unwrap(),
        h(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        )
    );
    let mut inc = rc().hash("SHA-512").unwrap();
    inc.update(b"a");
    inc.update(b"bc");
    assert_eq!(inc.finish(), rc().digest("SHA-512", b"abc").unwrap());
}

#[test]
fn hkdf_rfc5869_test_case_1() {
    let ikm = rc().import_key(SECRET, &[0x0b; 22]).unwrap();
    let okm = rc()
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
}

#[test]
fn aes_key_wrap_rfc3394_4_6() {
    let kek = key(
        "AES-256-KW",
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    );
    let dk = key(
        "AES-256-CTR",
        "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
    );
    let wrapped =
        h("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    assert_eq!(rc().wrap_key("AES-256-KW", &kek, &dk).unwrap(), wrapped);
    let back = rc()
        .unwrap_key("AES-256-KW", &kek, &wrapped, "AES-256-CTR")
        .unwrap();
    assert_eq!(export(&back), export(&dk));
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
    assert_eq!(rc().sign("Ed25519", &sk, b"", &[]).unwrap(), sig);
    assert!(rc().verify("Ed25519", &public, b"", &sig, &[]).unwrap());
}

#[test]
fn ed448_rfc8032_blank_message() {
    let sk = key(
        "Ed448",
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
    );
    let public = h(
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
    );
    let sig = h(
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
    );
    assert_eq!(rc().sign("Ed448", &sk, b"", &[]).unwrap(), sig);
    assert!(rc().verify("Ed448", &public, b"", &sig, &[]).unwrap());
    assert!(!rc().verify("Ed448", &public, b"x", &sig, &[]).unwrap());
}

#[test]
fn ecdsa_p384_interoperates_with_aws_lc() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};

    let g = rc().generate_key("ECDSA-P384").unwrap();
    assert_eq!(g.public.len(), 97);
    assert_eq!(g.public[0], 0x04, "uncompressed SEC1 point");
    let msg = b"composite message representative";
    let der = rc().sign("ECDSA-P384", &g.handle, msg, &[]).unwrap();
    assert!(der.len() <= 104);
    // RustCrypto signature verified by aws-lc-rs (ECDSA P-384, SHA-384, DER).
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, &g.public)
        .verify(msg, &der)
        .expect("aws-lc-rs verifies the RustCrypto signature");
    // aws-lc-rs signature with the same private key verified by RustCrypto.
    // The stored form is the RFC 10073 DER ECPrivateKey; the scalar sits at bytes 7..55.
    let der = export(&g.handle);
    assert_eq!(der.len(), 64);
    assert_eq!(der[..7], [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
    let scalar = &der[7..55];
    let kp = EcdsaKeyPair::from_private_key_and_public_key(
        &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        scalar,
        &g.public,
    )
    .unwrap();
    assert_eq!(kp.public_key().as_ref(), g.public.as_slice());
    let theirs = kp.sign(&SystemRandom::new(), msg).unwrap();
    assert!(
        rc().verify("ECDSA-P384", &g.public, msg, theirs.as_ref(), &[])
            .unwrap()
    );
    assert!(
        !rc()
            .verify("ECDSA-P384", &g.public, b"other", theirs.as_ref(), &[])
            .unwrap()
    );
}

// ----------------------------------------------------------------------------- post-quantum round trips

#[test]
fn slh_dsa_round_trips_with_registry_sizes() {
    for (alg, pk_len, sk_len, sig_len) in [
        ("SLH-DSA-SHA2-128s", 32, 64, 7856),
        ("SLH-DSA-SHA2-192s", 48, 96, 16224),
        ("SLH-DSA-SHA2-256s", 64, 128, 29792),
    ] {
        let g = rc().generate_key(alg).unwrap();
        assert_eq!(
            (g.public.len(), export(&g.handle).len()),
            (pk_len, sk_len),
            "{alg}"
        );
        let msg = b"FILE:v1 footer";
        let sig = rc().sign(alg, &g.handle, msg, &[]).unwrap();
        assert_eq!(sig.len(), sig_len, "{alg}");
        assert!(rc().verify(alg, &g.public, msg, &sig, &[]).unwrap());
        assert!(!rc().verify(alg, &g.public, b"tampered", &sig, &[]).unwrap());
        assert!(!rc().verify(alg, &g.public, msg, &sig, b"ctx").unwrap());
        // The stored form round-trips.
        let again = rc().import_key(alg, &export(&g.handle)).unwrap();
        assert_eq!(again.fingerprint(), g.handle.fingerprint());
    }
}

#[test]
fn ml_kem_and_ml_dsa_round_trips() {
    for (alg, pk, ct) in [("ML-KEM-768", 1184, 1088), ("ML-KEM-1024", 1568, 1568)] {
        let g = rc().generate_key(alg).unwrap();
        assert_eq!(g.public.len(), pk);
        let e = rc().kem_encapsulate(alg, &g.public).unwrap();
        assert_eq!(e.ciphertext.len(), ct);
        let z = rc().kem_decapsulate(alg, &g.handle, &e.ciphertext).unwrap();
        assert_eq!(export(&z), export(&e.shared_secret));
        let mut stored = export(&g.handle);
        stored[384 * (pk / 384)] ^= 1;
        assert!(rc().import_key(alg, &stored).is_err(), "{alg} hash check");
    }
    for (alg, pk, sig_len) in [("ML-DSA-65", 1952, 3309), ("ML-DSA-87", 2592, 4627)] {
        let g = rc().generate_key(alg).unwrap();
        assert_eq!((g.public.len(), export(&g.handle).len()), (pk, 32));
        let sig = rc().sign(alg, &g.handle, b"m", b"ctx").unwrap();
        assert_eq!(sig.len(), sig_len);
        assert!(rc().verify(alg, &g.public, b"m", &sig, b"ctx").unwrap());
        assert!(!rc().verify(alg, &g.public, b"m", &sig, &[]).unwrap());
    }
}

#[test]
fn conformance_vectors() {
    let doc = spec("conformance/vectors/canonical-v1.json");
    let vectors = doc["vectors"].as_array().unwrap();
    let by_id = |id: &str| vectors.iter().find(|v| v["id"] == id).unwrap().clone();
    let k = key("HMAC-SHA512", doc["keys"]["ds_key"].as_str().unwrap());
    // Subject key commitment (Mode C): 32 zero bytes under the subject key and derived nonce.
    let sc = by_id("subject-key-commit-001");
    let sk = key("AES-256-CTR", sc["subject_key_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(
            rc().encrypt(
                "AES-256-CTR",
                &sk,
                &h(sc["expected"]["nonce_hex"].as_str().unwrap()),
                &[0u8; 32]
            )
            .unwrap()
        ),
        sc["expected"]["commitment_hex"].as_str().unwrap()
    );
    let db = by_id("db-field-001");
    let input = h(db["expected"]["canonical_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(rc().mac("HMAC-SHA512", &k, &input).unwrap()),
        db["expected"]["mac_hex"].as_str().unwrap()
    );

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
    let ikm = rc()
        .import_key(SECRET, &h(kd["ikm_hex"].as_str().unwrap()))
        .unwrap();
    let dek = derive_dek_handle(&rc(), &[&ikm], &ctx, "AES-256-CTR").unwrap();
    assert_eq!(
        hex::encode(export(&dek)),
        kd["expected"]["okm_hex"].as_str().unwrap()
    );
}

// ----------------------------------------------------------------------------- provider chain

#[test]
fn two_provider_chain_serves_the_full_nist_profile() {
    let pack = spec("policy-packs/core/2026.12.4/pack.json");
    let enabled: Vec<String> = pack["algorithm_setting_sets"]["nist_default"]["enabled"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();
    let enabled: Vec<&str> = enabled.iter().map(String::as_str).collect();

    let aws = AwsLcProvider::new().unwrap();
    let chain = ProviderChain::new(vec![Arc::new(aws), Arc::new(rc())], false);
    let report = chain.check(&enabled);
    assert!(report.is_complete(), "unresolved: {:?}", report.unresolved);

    let find = |a: &str| {
        report
            .resolved
            .iter()
            .find(|(n, _)| n == a)
            .map(|(_, r)| r.clone())
    };
    // aws-lc-rs is first in the chain, so it serves what it supports...
    assert_eq!(find("ML-KEM-768"), Some(Resolution::Direct(0)));
    // ...and RustCrypto serves the rest.
    if enabled.contains(&"SLH-DSA-SHA2-128s") {
        assert_eq!(find("SLH-DSA-SHA2-128s"), Some(Resolution::Direct(1)));
    }
    // The ECDSA P-384 composite is opt-in (pack 2026.12.3): not enabled by default, but a
    // deployment that enables it gets ML-DSA from aws-lc-rs and ECDSA from RustCrypto.
    assert!(!enabled.contains(&"MLDSA87-ECDSA-P384-SHA512"));
    assert_eq!(
        chain.resolve("MLDSA87-ECDSA-P384-SHA512"),
        Ok(Resolution::Composed {
            pq: 0,
            classical: 1
        })
    );
    let names: BTreeSet<&str> = report.resolved.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.len(), enabled.len());
}

#[test]
fn rustcrypto_cannot_satisfy_a_validated_module_requirement() {
    let chain = ProviderChain::new(vec![Arc::new(rc())], true);
    assert_eq!(
        chain.resolve("ML-KEM-768"),
        Err(ProviderError::NotValidated("ML-KEM-768".into()))
    );
    assert!(!rc().info().validated_module);
}

#[test]
fn all_composites_round_trip_within_rustcrypto() {
    let p = rc();
    for c in composite::COMBINATIONS {
        let g = composite::generate(c.name, &p, &p).unwrap();
        let sig = composite::sign(c.name, &p, &p, &g.handle, b"m", &[]).unwrap();
        assert!(
            composite::verify(c.name, &p, &p, &g.public, b"m", &sig, &[]).unwrap(),
            "{}",
            c.name
        );
        assert!(
            !composite::verify(c.name, &p, &p, &g.public, b"x", &sig, &[]).unwrap(),
            "{}",
            c.name
        );
        let stored = composite::export(c.name, &p, &p, &g.handle).unwrap();
        let again = composite::import(c.name, &p, &p, &stored).unwrap();
        let sig2 = composite::sign(c.name, &p, &p, &again, b"m", &[]).unwrap();
        assert!(
            composite::verify(c.name, &p, &p, &g.public, b"m", &sig2, &[]).unwrap(),
            "{}",
            c.name
        );
    }
}
