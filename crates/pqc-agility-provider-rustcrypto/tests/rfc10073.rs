//! RFC 10073 (Composite ML-DSA) published test vectors, from the specification's
//! `conformance/vectors/external/rfc10073/composite-sigs.json`.
//!
//! The published signatures are randomized, so the vectors are checked by verification: every
//! signature must verify, with and without the context string, with ML-DSA from either backend.
//! Published private keys must import, produce signatures that verify under the published
//! public keys, and export back to the published bytes.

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

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pqc_agility_core::composite;
use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use serde_json::Value;

const COMPOSITES: [(&str, &str); 3] = [
    (
        "id-MLDSA65-Ed25519-SHA512",
        composite::MLDSA65_ED25519_SHA512,
    ),
    (
        "id-MLDSA87-ECDSA-P384-SHA512",
        composite::MLDSA87_ECDSA_P384_SHA512,
    ),
    (
        "id-MLDSA87-Ed448-SHAKE256",
        composite::MLDSA87_ED448_SHAKE256,
    ),
];

const PURE: [(&str, &str); 2] = [("id-ML-DSA-65", "ML-DSA-65"), ("id-ML-DSA-87", "ML-DSA-87")];

struct Vectors {
    m: Vec<u8>,
    ctx: Vec<u8>,
    tests: Vec<Value>,
}

struct Case {
    pk: Vec<u8>,
    sk: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
}

fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

fn vectors() -> Vectors {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    let path = dir.join("conformance/vectors/external/rfc10073/composite-sigs.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    Vectors {
        m: b64(&doc["m"]),
        ctx: b64(&doc["ctx"]),
        tests: doc["tests"].as_array().unwrap().clone(),
    }
}

fn case(v: &Vectors, tc_id: &str) -> Case {
    let t = v.tests.iter().find(|t| t["tcId"] == tc_id).unwrap();
    Case {
        pk: b64(&t["pk"]),
        sk: b64(&t["sk"]),
        s: b64(&t["s"]),
        s_ctx: b64(&t["sWithContext"]),
    }
}

#[test]
fn published_composite_signatures_verify() {
    let v = vectors();
    let (aws, rc) = (AwsLcProvider::new().unwrap(), RustCryptoProvider::new());
    let compositions: [(&str, &dyn CryptoProvider, &dyn CryptoProvider); 2] = [
        ("rustcrypto", &rc, &rc),
        ("aws-lc-rs + rustcrypto", &aws, &rc),
    ];
    for (tc_id, alg) in COMPOSITES {
        let c = case(&v, tc_id);
        for (label, pq, classical) in compositions {
            let verify = |sig: &[u8], msg: &[u8], ctx: &[u8]| {
                composite::verify(alg, pq, classical, &c.pk, msg, sig, ctx).unwrap()
            };
            assert!(verify(&c.s, &v.m, &[]), "{tc_id} ({label}): s");
            assert!(
                verify(&c.s_ctx, &v.m, &v.ctx),
                "{tc_id} ({label}): sWithContext"
            );
            // The context is bound into the signature.
            assert!(!verify(&c.s, &v.m, &v.ctx), "{tc_id} ({label}): s with ctx");
            assert!(
                !verify(&c.s_ctx, &v.m, &[]),
                "{tc_id} ({label}): sWithContext without ctx"
            );
            // Any change to the message or to either component signature fails.
            assert!(
                !verify(&c.s, b"other message", &[]),
                "{tc_id} ({label}): message"
            );
            let mut bad = c.s.clone();
            bad[0] ^= 1;
            assert!(
                !verify(&bad, &v.m, &[]),
                "{tc_id} ({label}): ML-DSA component"
            );
            let mut bad = c.s.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(
                !verify(&bad, &v.m, &[]),
                "{tc_id} ({label}): classical component"
            );
        }
    }
}

#[test]
fn published_composite_private_keys_round_trip() {
    let v = vectors();
    let (aws, rc) = (AwsLcProvider::new().unwrap(), RustCryptoProvider::new());
    for (tc_id, alg) in COMPOSITES {
        let c = case(&v, tc_id);
        let key = composite::import(alg, &rc, &rc, &c.sk).unwrap();
        // The stored form is exactly the RFC 10073 private key encoding.
        assert_eq!(
            *composite::export(alg, &rc, &rc, &key).unwrap(),
            c.sk,
            "{tc_id}: export"
        );
        // Signatures from the imported key verify under the published public key.
        let sig = composite::sign(alg, &rc, &rc, &key, &v.m, &v.ctx).unwrap();
        assert!(
            composite::verify(alg, &aws, &rc, &c.pk, &v.m, &sig, &v.ctx).unwrap(),
            "{tc_id}: sign"
        );
        // The same key loads with ML-DSA in aws-lc-rs.
        let mixed = composite::import(alg, &aws, &rc, &c.sk).unwrap();
        let sig = composite::sign(alg, &aws, &rc, &mixed, &v.m, &[]).unwrap();
        assert!(
            composite::verify(alg, &rc, &rc, &c.pk, &v.m, &sig, &[]).unwrap(),
            "{tc_id}: mixed sign"
        );
    }
}

#[test]
fn published_ml_dsa_vectors() {
    let v = vectors();
    let (aws, rc) = (AwsLcProvider::new().unwrap(), RustCryptoProvider::new());
    let providers: [&dyn CryptoProvider; 2] = [&aws, &rc];
    for (tc_id, alg) in PURE {
        let c = case(&v, tc_id);
        for p in providers {
            let name = p.info().name;
            assert!(
                p.verify(alg, &c.pk, &v.m, &c.s, &[]).unwrap(),
                "{tc_id} ({name}): s"
            );
            assert!(
                p.verify(alg, &c.pk, &v.m, &c.s_ctx, &v.ctx).unwrap(),
                "{tc_id} ({name}): sWithContext"
            );
            assert!(
                !p.verify(alg, &c.pk, &v.m, &c.s, &v.ctx).unwrap(),
                "{tc_id} ({name}): s with ctx"
            );
            // The published seed yields the published public key.
            let key = p.import_key(alg, &c.sk).unwrap();
            let expected: String = p
                .digest("SHA-256", &c.pk)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                key.fingerprint(),
                Some(expected.as_str()),
                "{tc_id} ({name}): public key"
            );
            assert_eq!(
                *p.export_key(&key).unwrap(),
                c.sk,
                "{tc_id} ({name}): export"
            );
        }
    }
}
