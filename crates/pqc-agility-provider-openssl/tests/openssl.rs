//! Tests for the OpenSSL provider: published known-answer tests, the specification's conformance
//! vectors, NIST ACVP and RFC 10073 vectors, interoperability with the RustCrypto provider, and the
//! provider chain. Requires OpenSSL 3.5+ (`OPENSSL_DIR`; see `ci/build-openssl-fips.sh`).
//!
//! Run once with the default OpenSSL configuration and once with `OPENSSL_CONF` pointing at a
//! configuration that enforces the FIPS provider and `PQCA_EXPECT_FIPS=1`; the tests adapt to the
//! algorithms OpenSSL offers and the FIPS-specific tests run only in the second mode.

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

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::composite;
use pqc_agility_core::hybrid;
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek_handle};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle, SECRET};
use pqc_agility_provider_openssl::OpenSslProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use serde_json::Value;

fn os() -> OpenSslProvider {
    OpenSslProvider::new().expect("OpenSSL 3.5+")
}

fn expect_fips() -> bool {
    std::env::var("PQCA_EXPECT_FIPS").is_ok_and(|v| v == "1")
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}

fn hv(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap()
}

fn spec(path: &str) -> Value {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    serde_json::from_str(&std::fs::read_to_string(dir.join(path)).expect("spec submodule")).unwrap()
}

fn key(p: &dyn CryptoProvider, alg: &str, hex_key: &str) -> KeyHandle {
    p.import_key(alg, &h(hex_key)).unwrap()
}

fn export(p: &dyn CryptoProvider, k: &KeyHandle) -> Vec<u8> {
    p.export_key(k).unwrap().to_vec()
}

fn sha256_hex(p: &dyn CryptoProvider, data: &[u8]) -> String {
    hex::encode(p.digest("SHA-256", data).unwrap())
}

// ----------------------------------------------------------------------------- mode

#[test]
fn reports_fips_mode_as_configured() {
    let p = os();
    assert_eq!(
        p.fips_active(),
        expect_fips(),
        "FIPS provider state does not match PQCA_EXPECT_FIPS"
    );
    assert_eq!(p.info().validated_module, expect_fips());
    if expect_fips() {
        assert!(OpenSslProvider::new_fips().is_ok());
        for alg in [
            "ML-KEM-768",
            "ML-DSA-65",
            "SLH-DSA-SHA2-128s",
            "AES-256-CTR",
            "HMAC-SHA512",
            "KMAC256",
            "HKDF-SHA-256",
        ] {
            assert!(
                p.supports(alg),
                "{alg} should be offered by the FIPS provider"
            );
            assert!(p.is_validated(alg), "{alg} should be reported as validated");
        }
        // ML-DSA context strings are accepted by the OpenSSL FIPS provider (needed by composites).
        assert!(p.supports_signature_context("ML-DSA-65"));
    } else {
        assert!(OpenSslProvider::new_fips().is_err());
        assert!(!p.is_validated("ML-KEM-768"));
    }
    assert!(!p.supports("XCHACHA20"));
}

// ----------------------------------------------------------------------------- known-answer tests

#[test]
fn symmetric_known_answers() {
    let p = os();
    let k = key(
        &p,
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
    assert_eq!(p.encrypt("AES-256-CTR", &k, &iv, &pt).unwrap(), ct);
    assert_eq!(*p.decrypt("AES-256-CTR", &k, &iv, &ct).unwrap(), pt);

    let hk = key(&p, "HMAC-SHA512", &"aa".repeat(131));
    let tag = h(
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    );
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(p.mac("HMAC-SHA512", &hk, data).unwrap(), tag);
    assert!(p.mac_verify("HMAC-SHA512", &hk, data, &tag).unwrap());

    // NIST SP 800-185 KMAC sample #5 (empty customization, 64-byte output).
    let kk = key(
        &p,
        "KMAC256",
        "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F",
    );
    let data_200: Vec<u8> = (0u8..=0xC7).collect();
    assert_eq!(
        p.mac("KMAC256", &kk, &data_200).unwrap(),
        h(
            "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"
        )
    );

    assert_eq!(
        p.digest("SHA-256", b"abc").unwrap(),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        p.digest("SHAKE256-512", b"").unwrap(),
        h(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        )
    );
    let mut inc = p.hash("SHA-512").unwrap();
    inc.update(b"a");
    inc.update(b"bc");
    assert_eq!(inc.finish(), p.digest("SHA-512", b"abc").unwrap());

    // RFC 5869 test case 1.
    let ikm = p.import_key(SECRET, &[0x0b; 22]).unwrap();
    let okm = p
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
        export(&p, &okm),
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );

    // RFC 3394 Section 4.6.
    let kek = key(
        &p,
        "AES-256-KW",
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    );
    let dk = key(
        &p,
        "AES-256-CTR",
        "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
    );
    let wrapped =
        h("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    assert_eq!(p.wrap_key("AES-256-KW", &kek, &dk).unwrap(), wrapped);
    let back = p
        .unwrap_key("AES-256-KW", &kek, &wrapped, "AES-256-CTR")
        .unwrap();
    assert_eq!(export(&p, &back), export(&p, &dk));
    let mut bad = wrapped.clone();
    bad[5] ^= 1;
    assert!(
        p.unwrap_key("AES-256-KW", &kek, &bad, "AES-256-CTR")
            .is_err()
    );
}

#[test]
fn eddsa_known_answers() {
    let p = os();
    for (alg, sk, pk, sig) in [
        (
            "Ed25519",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "Ed448",
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
    ] {
        if !p.supports(alg) {
            assert!(expect_fips(), "{alg} unavailable outside FIPS mode");
            continue;
        }
        let k = key(&p, alg, sk);
        assert_eq!(p.sign(alg, &k, b"", &[]).unwrap(), h(sig), "{alg}");
        assert!(p.verify(alg, &h(pk), b"", &h(sig), &[]).unwrap(), "{alg}");
        assert!(!p.verify(alg, &h(pk), b"x", &h(sig), &[]).unwrap(), "{alg}");
    }
}

#[test]
fn conformance_vectors() {
    let p = os();
    let doc = spec("conformance/vectors/canonical-v1.json");
    let vectors = doc["vectors"].as_array().unwrap();
    let by_id = |id: &str| vectors.iter().find(|v| v["id"] == id).unwrap().clone();
    let k = key(&p, "HMAC-SHA512", doc["keys"]["ds_key"].as_str().unwrap());
    // Subject key commitment (Mode C): 32 zero bytes under the subject key and derived nonce.
    let sc = by_id("subject-key-commit-001");
    let sk = key(&p, "AES-256-CTR", sc["subject_key_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(
            p.encrypt(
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
    let input = hv(&db["expected"]["canonical_hex"]);
    assert_eq!(
        hex::encode(p.mac("HMAC-SHA512", &k, &input).unwrap()),
        db["expected"]["mac_hex"].as_str().unwrap()
    );

    // KEM_DEK:v1: the HKDF info includes the 1,088-byte KEM ciphertext.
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
    let ikm = p.import_key(SECRET, &hv(&kd["ikm_hex"])).unwrap();
    let dek = derive_dek_handle(&p, &[&ikm], &ctx, "AES-256-CTR").unwrap();
    assert_eq!(
        hex::encode(export(&p, &dek)),
        kd["expected"]["okm_hex"].as_str().unwrap()
    );
}

// ----------------------------------------------------------------------------- ACVP

fn acvp(name: &str) -> Vec<Value> {
    spec(&format!("conformance/vectors/external/acvp/{name}.json"))["testGroups"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn acvp_ml_kem() {
    let p = os();
    let mut n = 0;
    for g in acvp("ml-kem-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let k = p.import_key(alg, &hv(&t["dk"])).unwrap();
            assert_eq!(
                k.fingerprint(),
                Some(sha256_hex(&p, &hv(&t["ek"])).as_str()),
                "{alg} {}",
                t["tcId"]
            );
            assert_eq!(export(&p, &k), hv(&t["dk"]));
            n += 1;
        }
    }
    for g in acvp("ml-kem-encapdecap") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let id = &t["tcId"];
            match g["function"].as_str().unwrap() {
                "encapsulation" | "decapsulation" => {
                    let k = p.import_key(alg, &hv(&t["dk"])).unwrap();
                    let z = p.kem_decapsulate(alg, &k, &hv(&t["c"])).unwrap();
                    assert_eq!(export(&p, &z), hv(&t["k"]), "{alg} {id}");
                }
                "decapsulationKeyCheck" => {
                    assert_eq!(
                        p.import_key(alg, &hv(&t["dk"])).is_ok(),
                        t["testPassed"].as_bool().unwrap(),
                        "{alg} {id}"
                    );
                }
                "encapsulationKeyCheck" => {
                    assert_eq!(
                        p.kem_encapsulate(alg, &hv(&t["ek"])).is_ok(),
                        t["testPassed"].as_bool().unwrap(),
                        "{alg} {id}"
                    );
                }
                other => panic!("unexpected function {other}"),
            }
            n += 1;
        }
    }
    assert_eq!(n, 160);
}

#[test]
fn acvp_ml_dsa_and_slh_dsa() {
    let p = os();
    let mut n = 0;
    for g in acvp("ml-dsa-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let k = p.import_key(alg, &hv(&t["seed"])).unwrap();
            assert_eq!(
                k.fingerprint(),
                Some(sha256_hex(&p, &hv(&t["pk"])).as_str()),
                "{alg} {}",
                t["tcId"]
            );
            assert_eq!(export(&p, &k), hv(&t["seed"]));
            n += 1;
        }
    }
    for g in acvp("slh-dsa-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let k = p.import_key(alg, &hv(&t["sk"])).unwrap();
            assert_eq!(
                k.fingerprint(),
                Some(sha256_hex(&p, &hv(&t["pk"])).as_str()),
                "{alg} {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    for name in ["ml-dsa-sigver", "slh-dsa-sigver"] {
        for g in acvp(name) {
            let alg = g["parameterSet"].as_str().unwrap();
            for t in g["tests"].as_array().unwrap() {
                let ok = p
                    .verify(
                        alg,
                        &hv(&t["pk"]),
                        &hv(&t["message"]),
                        &hv(&t["signature"]),
                        &hv(&t["context"]),
                    )
                    .unwrap();
                assert_eq!(
                    ok,
                    t["testPassed"].as_bool().unwrap(),
                    "{alg} {} ({})",
                    t["tcId"],
                    t["reason"]
                );
                n += 1;
            }
        }
    }
    assert_eq!(n, 152);
}

#[test]
fn slh_dsa_generated_by_openssl() {
    let p = os();
    let g = p.generate_key("SLH-DSA-SHA2-128s").unwrap();
    assert_eq!((g.public.len(), export(&p, &g.handle).len()), (32, 64));
    let sig = p
        .sign("SLH-DSA-SHA2-128s", &g.handle, b"FILE:v1 footer", b"ctx")
        .unwrap();
    assert_eq!(sig.len(), 7856);
    assert!(
        p.verify(
            "SLH-DSA-SHA2-128s",
            &g.public,
            b"FILE:v1 footer",
            &sig,
            b"ctx"
        )
        .unwrap()
    );
    assert!(
        !p.verify("SLH-DSA-SHA2-128s", &g.public, b"FILE:v1 footer", &sig, &[])
            .unwrap()
    );
    let again = p
        .import_key("SLH-DSA-SHA2-128s", &export(&p, &g.handle))
        .unwrap();
    assert_eq!(again.fingerprint(), g.handle.fingerprint());
}

// ----------------------------------------------------------------------------- RFC 10073

#[test]
fn rfc10073_composites() {
    let p = os();
    let rc = RustCryptoProvider::new();
    let doc = spec("conformance/vectors/external/rfc10073/composite-sigs.json");
    let b = |v: &Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
    let (m, ctx) = (b(&doc["m"]), b(&doc["ctx"]));
    for c in composite::COMBINATIONS {
        let tc = format!("id-{}", c.name);
        let t = doc["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"] == tc.as_str())
            .unwrap();
        let (pk, sk, s, s_ctx) = (b(&t["pk"]), b(&t["sk"]), b(&t["s"]), b(&t["sWithContext"]));
        // ML-DSA from OpenSSL; the classical component from OpenSSL when it offers it, else RustCrypto.
        let classical: &dyn CryptoProvider = if p.supports(c.classical) { &p } else { &rc };
        assert!(
            composite::verify(c.name, &p, classical, &pk, &m, &s, &[]).unwrap(),
            "{}",
            c.name
        );
        assert!(
            composite::verify(c.name, &p, classical, &pk, &m, &s_ctx, &ctx).unwrap(),
            "{}",
            c.name
        );
        assert!(
            !composite::verify(c.name, &p, classical, &pk, &m, &s, &ctx).unwrap(),
            "{}",
            c.name
        );
        let k = composite::import(c.name, &p, classical, &sk).unwrap();
        assert_eq!(
            *composite::export(c.name, &p, classical, &k).unwrap(),
            sk,
            "{}",
            c.name
        );
        let sig = composite::sign(c.name, &p, classical, &k, &m, &[]).unwrap();
        assert!(
            composite::verify(c.name, &rc, &rc, &pk, &m, &sig, &[]).unwrap(),
            "{}: RustCrypto verifies OpenSSL",
            c.name
        );
    }
}

// ----------------------------------------------------------------------------- interoperability

#[test]
fn interoperates_with_rustcrypto() {
    let (p, rc) = (os(), RustCryptoProvider::new());
    let pairs: [(&dyn CryptoProvider, &dyn CryptoProvider); 2] = [(&p, &rc), (&rc, &p)];
    for alg in ["ML-KEM-768", "ML-KEM-1024"] {
        for (a, b) in pairs {
            let g = a.generate_key(alg).unwrap();
            let moved = b
                .import_key(alg, &a.export_key(&g.handle).unwrap())
                .unwrap();
            assert_eq!(moved.fingerprint(), g.handle.fingerprint(), "{alg}");
            let e = b.kem_encapsulate(alg, &g.public).unwrap();
            let z = a.kem_decapsulate(alg, &g.handle, &e.ciphertext).unwrap();
            assert_eq!(export(a, &z), export(b, &e.shared_secret), "{alg}");
        }
    }
    for alg in ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"] {
        for (a, b) in pairs {
            let g = a.generate_key(alg).unwrap();
            let moved = b
                .import_key(alg, &a.export_key(&g.handle).unwrap())
                .unwrap();
            assert_eq!(moved.fingerprint(), g.handle.fingerprint(), "{alg}");
            for ctx in [&b""[..], b"label"] {
                let sig = a.sign(alg, &g.handle, b"m", ctx).unwrap();
                assert!(b.verify(alg, &g.public, b"m", &sig, ctx).unwrap(), "{alg}");
            }
        }
    }
    for alg in ["Ed25519", "Ed448", "ECDSA-P384", "X25519"] {
        if !p.supports(alg) {
            continue;
        }
        for (a, b) in pairs {
            let g = a.generate_key(alg).unwrap();
            let moved = b
                .import_key(alg, &a.export_key(&g.handle).unwrap())
                .unwrap();
            assert_eq!(moved.fingerprint(), g.handle.fingerprint(), "{alg}");
            if alg == "X25519" {
                let e = b.kem_encapsulate(alg, &g.public).unwrap();
                let z = a.kem_decapsulate(alg, &g.handle, &e.ciphertext).unwrap();
                assert_eq!(export(a, &z), export(b, &e.shared_secret));
            } else {
                let sig = a.sign(alg, &g.handle, b"m", &[]).unwrap();
                assert!(b.verify(alg, &g.public, b"m", &sig, &[]).unwrap(), "{alg}");
            }
        }
    }
    for alg in ["AES-256-CTR", "HMAC-SHA512", "KMAC256"] {
        let g = rc.generate_key(alg).unwrap();
        let moved = p
            .import_key(alg, &rc.export_key(&g.handle).unwrap())
            .unwrap();
        if alg == "AES-256-CTR" {
            let iv = rc.random_bytes(16).unwrap();
            assert_eq!(
                rc.encrypt(alg, &g.handle, &iv, b"data").unwrap(),
                p.encrypt(alg, &moved, &iv, b"data").unwrap()
            );
        } else {
            assert_eq!(
                rc.mac(alg, &g.handle, b"data").unwrap(),
                p.mac(alg, &moved, b"data").unwrap(),
                "{alg}"
            );
        }
    }

    // Hybrid KEM with ML-KEM from OpenSSL and X25519 from whichever provider offers it.
    let classical: &dyn CryptoProvider = if p.supports("X25519") { &p } else { &rc };
    let g = hybrid::generate(&p, classical).unwrap();
    let e = hybrid::encapsulate(&rc, &rc, &g.public).unwrap();
    let z = hybrid::decapsulate(&p, classical, &g.handle, &e.ciphertext).unwrap();
    let ctx = KemDekContext {
        org_id: None,
        key_label: "ingest",
        key_version: 1,
        kem_algorithm: hybrid::X25519_MLKEM768,
        recipient_public_key: &g.public,
        kem_ciphertext: &e.ciphertext,
    };
    let a = derive_dek_handle(&rc, &e.shared_secret.ikm(), &ctx, "AES-256-CTR").unwrap();
    let b = derive_dek_handle(&p, &z.ikm(), &ctx, "AES-256-CTR").unwrap();
    assert_eq!(export(&rc, &a), export(&p, &b));
}

// ----------------------------------------------------------------------------- provider chain

fn nist_default() -> Vec<String> {
    spec("policy-packs/core/2026.12.4/pack.json")["algorithm_setting_sets"]["nist_default"]["enabled"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn chain_serves_the_nist_profile() {
    let enabled = nist_default();
    let enabled: Vec<&str> = enabled.iter().map(String::as_str).collect();
    if expect_fips() {
        // FIPS: the validated module serves every post-quantum and symmetric algorithm; RustCrypto
        // may serve only classical components of hybrids and composites.
        let chain = ProviderChain::new(
            vec![Arc::new(os()), Arc::new(RustCryptoProvider::new())],
            true,
        );
        let report = chain.check(&enabled);
        assert!(
            report.is_complete(),
            "unresolved in FIPS mode: {:?}",
            report.unresolved
        );
        for (alg, r) in &report.resolved {
            match r {
                Resolution::Direct(i) => {
                    assert_eq!(*i, 0, "{alg} must come from the validated module")
                }
                Resolution::Composed { pq, .. } => {
                    assert_eq!(*pq, 0, "{alg}: post-quantum part must be validated")
                }
            }
        }
    } else {
        // Default configuration: OpenSSL alone serves the whole profile.
        let chain = ProviderChain::new(vec![Arc::new(os())], false);
        let report = chain.check(&enabled);
        let unresolved: BTreeSet<&str> =
            report.unresolved.iter().map(|(a, _)| a.as_str()).collect();
        assert!(unresolved.is_empty(), "unresolved: {unresolved:?}");
    }
}
