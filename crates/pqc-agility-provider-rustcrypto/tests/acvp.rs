//! NIST ACVP vectors (FIPS 203, 204, 205) from the specification's
//! `conformance/vectors/external/acvp/`, trimmed to the registry's parameter sets and to the
//! external/pure signature interface.
//!
//! Two levels are tested:
//! * **Through the provider port, on both backends:** stored-key import (the FIPS 203 hash check,
//!   public keys from seeds), decapsulation including implicit rejection, encapsulation-key
//!   checks, and signature verification.
//! * **Directly against the RustCrypto libraries:** key generation from seeds, deterministic
//!   encapsulation, and deterministic or given-randomness signing. These modes are deliberately
//!   not part of the provider port, whose signing is always hedged with fresh randomness.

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

use pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use serde_json::Value;

fn load(name: &str) -> Vec<Value> {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    let path = dir.join(format!("conformance/vectors/external/acvp/{name}.json"));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["testGroups"].as_array().unwrap().clone()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap()
}

fn tests(g: &Value) -> &Vec<Value> {
    g["tests"].as_array().unwrap()
}

fn sha256_hex(p: &dyn CryptoProvider, data: &[u8]) -> String {
    hex::encode(p.digest("SHA-256", data).unwrap())
}

fn providers() -> (AwsLcProvider, RustCryptoProvider) {
    (AwsLcProvider::new().unwrap(), RustCryptoProvider::new())
}

// ----------------------------------------------------------------------------- ML-KEM (FIPS 203)

#[test]
fn ml_kem_keygen_from_seeds() {
    let (aws, rc) = providers();
    let both: [&dyn CryptoProvider; 2] = [&aws, &rc];
    let mut n = 0;
    for g in load("ml-kem-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in tests(&g) {
            let (ek, dk) = (h(&t["ek"]), h(&t["dk"]));
            let mut seed = h(&t["d"]);
            seed.extend_from_slice(&h(&t["z"]));
            let (lib_ek, lib_dk) = match alg {
                "ML-KEM-768" => mlkem768_keygen(&seed),
                _ => mlkem1024_keygen(&seed),
            };
            assert_eq!(
                (lib_ek, lib_dk),
                (ek.clone(), dk.clone()),
                "{alg} tcId {}",
                t["tcId"]
            );
            // The stored decapsulation key loads on both backends and yields the same public key.
            for p in both {
                let key = p.import_key(alg, &dk).unwrap();
                assert_eq!(
                    key.fingerprint(),
                    Some(sha256_hex(p, &ek).as_str()),
                    "{alg} {}",
                    p.info().name
                );
                assert_eq!(*p.export_key(&key).unwrap(), dk);
            }
            n += 1;
        }
    }
    assert_eq!(n, 50);
}

/// Per-parameter-set helpers (`ml-kem` keeps its parameter trait private).
macro_rules! mlkem_helpers {
    ($keygen:ident, $encaps:ident, $params:ty) => {
        /// Key generation from `d || z` (library level): returns `(ek, expanded dk)`.
        #[allow(deprecated)]
        fn $keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
            use ml_kem::ExpandedKeyEncoding;
            use ml_kem::kem::KeyExport;
            let seed: ml_kem::Seed = seed.try_into().unwrap();
            let dk = ml_kem::DecapsulationKey::<$params>::from_seed(seed);
            (
                dk.encapsulation_key().to_bytes().to_vec(),
                dk.to_expanded_bytes().to_vec(),
            )
        }

        /// Deterministic encapsulation with a given `m` (library level): returns `(c, k)`.
        fn $encaps(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
            use ml_kem::kem::TryKeyInit;
            let ek = ml_kem::EncapsulationKey::<$params>::new_from_slice(ek).unwrap();
            let m: ml_kem::B32 = m.try_into().unwrap();
            let (c, k) = ek.encapsulate_deterministic(&m);
            (c.to_vec(), k.to_vec())
        }
    };
}

mlkem_helpers!(mlkem768_keygen, mlkem768_encaps, ml_kem::MlKem768);
mlkem_helpers!(mlkem1024_keygen, mlkem1024_encaps, ml_kem::MlKem1024);

#[test]
fn ml_kem_encapsulation_decapsulation_and_key_checks() {
    let (aws, rc) = providers();
    let both: [&dyn CryptoProvider; 2] = [&aws, &rc];
    let mut counts = [0usize; 4];
    for g in load("ml-kem-encapdecap") {
        let alg = g["parameterSet"].as_str().unwrap();
        let function = g["function"].as_str().unwrap();
        for t in tests(&g) {
            let id = &t["tcId"];
            match function {
                "encapsulation" => {
                    // Deterministic encapsulation with the given m (library level).
                    let (c, k) = match alg {
                        "ML-KEM-768" => mlkem768_encaps(&h(&t["ek"]), &h(&t["m"])),
                        _ => mlkem1024_encaps(&h(&t["ek"]), &h(&t["m"])),
                    };
                    assert_eq!((c, k), (h(&t["c"]), h(&t["k"])), "{alg} tcId {id}");
                    // And the given dk decapsulates c to k on both backends.
                    for p in both {
                        let key = p.import_key(alg, &h(&t["dk"])).unwrap();
                        let z = p.kem_decapsulate(alg, &key, &h(&t["c"])).unwrap();
                        assert_eq!(
                            *p.export_key(&z).unwrap(),
                            h(&t["k"]),
                            "{alg} tcId {id} {}",
                            p.info().name
                        );
                    }
                    counts[0] += 1;
                }
                "decapsulation" => {
                    // Valid and invalid ciphertexts: k is the shared key or the implicit-rejection key.
                    for p in both {
                        let key = p.import_key(alg, &h(&t["dk"])).unwrap();
                        let z = p.kem_decapsulate(alg, &key, &h(&t["c"])).unwrap();
                        assert_eq!(
                            *p.export_key(&z).unwrap(),
                            h(&t["k"]),
                            "{alg} tcId {id} {}",
                            p.info().name
                        );
                    }
                    counts[1] += 1;
                }
                "decapsulationKeyCheck" => {
                    let expected = t["testPassed"].as_bool().unwrap();
                    for p in both {
                        assert_eq!(
                            p.import_key(alg, &h(&t["dk"])).is_ok(),
                            expected,
                            "{alg} tcId {id} {}",
                            p.info().name
                        );
                    }
                    counts[2] += 1;
                }
                "encapsulationKeyCheck" => {
                    let expected = t["testPassed"].as_bool().unwrap();
                    for p in both {
                        assert_eq!(
                            p.kem_encapsulate(alg, &h(&t["ek"])).is_ok(),
                            expected,
                            "{alg} tcId {id} {}",
                            p.info().name
                        );
                    }
                    counts[3] += 1;
                }
                other => panic!("unexpected function {other}"),
            }
        }
    }
    assert_eq!(counts, [50, 20, 20, 20]);
}

// ----------------------------------------------------------------------------- ML-DSA (FIPS 204)

#[test]
fn ml_dsa_keygen_from_seeds() {
    let (aws, rc) = providers();
    let both: [&dyn CryptoProvider; 2] = [&aws, &rc];
    let mut n = 0;
    for g in load("ml-dsa-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in tests(&g) {
            let (seed, pk) = (h(&t["seed"]), h(&t["pk"]));
            for p in both {
                let key = p.import_key(alg, &seed).unwrap();
                assert_eq!(
                    key.fingerprint(),
                    Some(sha256_hex(p, &pk).as_str()),
                    "{alg} tcId {} {}",
                    t["tcId"],
                    p.info().name
                );
            }
            let sk = match alg {
                "ML-DSA-65" => rc_mldsa_expanded::<ml_dsa::MlDsa65>(&seed),
                _ => rc_mldsa_expanded::<ml_dsa::MlDsa87>(&seed),
            };
            assert_eq!(sk, h(&t["sk"]), "{alg} tcId {} expanded sk", t["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 50);
}

#[allow(deprecated)]
fn rc_mldsa_expanded<P: ml_dsa::MlDsaParams>(seed: &[u8]) -> Vec<u8> {
    let seed: ml_dsa::Seed = seed.try_into().unwrap();
    ml_dsa::SigningKey::<P>::from_seed(&seed)
        .expanded_key()
        .to_expanded()
        .to_vec()
}

#[test]
fn ml_dsa_signature_generation() {
    let mut n = 0;
    for g in load("ml-dsa-siggen") {
        let alg = g["parameterSet"].as_str().unwrap();
        let deterministic = g["deterministic"].as_bool().unwrap();
        for t in tests(&g) {
            let rnd = if deterministic {
                vec![0u8; 32]
            } else {
                h(&t["rnd"])
            };
            let sig = match alg {
                "ML-DSA-65" => rc_mldsa_sign::<ml_dsa::MlDsa65>(
                    &h(&t["sk"]),
                    &h(&t["message"]),
                    &h(&t["context"]),
                    &rnd,
                ),
                _ => rc_mldsa_sign::<ml_dsa::MlDsa87>(
                    &h(&t["sk"]),
                    &h(&t["message"]),
                    &h(&t["context"]),
                    &rnd,
                ),
            };
            assert_eq!(
                sig,
                h(&t["signature"]),
                "{alg} tcId {} deterministic={deterministic}",
                t["tcId"]
            );
            n += 1;
        }
    }
    assert_eq!(n, 60);
}

/// External ML-DSA.Sign with a given `rnd` (all zero for the deterministic variant):
/// `M' = 0 || len(ctx) || ctx || M` (FIPS 204, Algorithm 2).
#[allow(deprecated)]
fn rc_mldsa_sign<P: ml_dsa::MlDsaParams>(sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8]) -> Vec<u8> {
    let enc: ml_dsa::ExpandedSigningKeyBytes<P> = sk.try_into().unwrap();
    let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&enc);
    let rnd: ml_dsa::B32 = rnd.try_into().unwrap();
    let header = [0u8, u8::try_from(ctx.len()).unwrap()];
    key.sign_internal(&[&header, ctx, msg], &rnd)
        .encode()
        .to_vec()
}

#[test]
fn ml_dsa_signature_verification() {
    let (aws, rc) = providers();
    let both: [&dyn CryptoProvider; 2] = [&aws, &rc];
    let (mut valid, mut invalid) = (0, 0);
    for g in load("ml-dsa-sigver") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in tests(&g) {
            let expected = t["testPassed"].as_bool().unwrap();
            for p in both {
                let ok = p
                    .verify(
                        alg,
                        &h(&t["pk"]),
                        &h(&t["message"]),
                        &h(&t["signature"]),
                        &h(&t["context"]),
                    )
                    .unwrap();
                assert_eq!(
                    ok,
                    expected,
                    "{alg} tcId {} {} ({})",
                    t["tcId"],
                    p.info().name,
                    t["reason"]
                );
            }
            if expected { valid += 1 } else { invalid += 1 }
        }
    }
    assert_eq!(valid + invalid, 30);
    assert!(valid > 0 && invalid > 0);
}

// ----------------------------------------------------------------------------- SLH-DSA (FIPS 205)

#[test]
fn slh_dsa_keygen_from_seeds() {
    let rc = RustCryptoProvider::new();
    let mut n = 0;
    for g in load("slh-dsa-keygen") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in tests(&g) {
            let (sk, pk) = (h(&t["sk"]), h(&t["pk"]));
            let (s, f, p) = (h(&t["skSeed"]), h(&t["skPrf"]), h(&t["pkSeed"]));
            let lib_sk = match alg {
                "SLH-DSA-SHA2-128s" => {
                    slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&s, &f, &p)
                        .to_vec()
                }
                "SLH-DSA-SHA2-192s" => {
                    slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::slh_keygen_internal(&s, &f, &p)
                        .to_vec()
                }
                _ => slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(&s, &f, &p)
                    .to_vec(),
            };
            assert_eq!(lib_sk, sk, "{alg} tcId {}", t["tcId"]);
            let key = rc.import_key(alg, &sk).unwrap();
            assert_eq!(
                key.fingerprint(),
                Some(sha256_hex(&rc, &pk).as_str()),
                "{alg} tcId {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    assert_eq!(n, 30);
}

#[test]
fn slh_dsa_signature_verification() {
    let rc = RustCryptoProvider::new();
    let (mut valid, mut invalid) = (0, 0);
    for g in load("slh-dsa-sigver") {
        let alg = g["parameterSet"].as_str().unwrap();
        for t in tests(&g) {
            let expected = t["testPassed"].as_bool().unwrap();
            let ok = rc
                .verify(
                    alg,
                    &h(&t["pk"]),
                    &h(&t["message"]),
                    &h(&t["signature"]),
                    &h(&t["context"]),
                )
                .unwrap();
            assert_eq!(ok, expected, "{alg} tcId {} ({})", t["tcId"], t["reason"]);
            if expected { valid += 1 } else { invalid += 1 }
        }
    }
    assert_eq!(valid + invalid, 42);
    assert!(valid > 0 && invalid > 0);
}
