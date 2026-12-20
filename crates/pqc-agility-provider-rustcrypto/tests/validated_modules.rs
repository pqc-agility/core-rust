//! Provider inventory observations and validated-module findings (Blueprint Section 6.2).

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::Arc;

use pqc_agility_core::chain::{ProviderChain, ProviderObservation, ServedAlgorithm, ServedRole};
use pqc_agility_core::composite::MLDSA65_ED25519_SHA512;
use pqc_agility_core::hybrid::X25519_MLKEM768;
use pqc_agility_core::policy::{FindingType, KeyVersionUse, PolicySnapshot, ProviderUse, Severity};
use pqc_agility_core::provider::Backend;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

fn snapshot() -> PolicySnapshot {
    let dir = std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"));
    let pack = dir.join("policy-packs/core/2026.12.3/pack.json");
    PolicySnapshot::from_pack_json(&std::fs::read_to_string(pack).unwrap()).unwrap()
}

fn served(algorithm: &str, role: ServedRole, validated: bool) -> ServedAlgorithm {
    ServedAlgorithm {
        algorithm: algorithm.into(),
        role,
        validated,
    }
}

fn key(label: &str, algorithms: &[&str]) -> KeyVersionUse {
    KeyVersionUse {
        org_id: None,
        key_label: label.into(),
        key_version: 1,
        algorithms: algorithms.iter().map(|a| (*a).to_owned()).collect(),
    }
}

#[test]
fn observations_from_the_capability_check() {
    let chain = ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    );
    assert!(!chain.requires_validated_module());
    let report = chain.check(&[
        "AES-256-CTR",
        "ML-KEM-768",
        X25519_MLKEM768,
        MLDSA65_ED25519_SHA512,
    ]);
    assert!(report.is_complete(), "{:?}", report.unresolved);
    let observed = chain.observe(&report);
    let all: Vec<(&str, &str, ServedRole)> = observed
        .iter()
        .flat_map(|o| {
            o.algorithms
                .iter()
                .map(move |a| (o.provider_name.as_str(), a.algorithm.as_str(), a.role))
        })
        .collect();
    // Each composed algorithm appears once per component.
    for alg in [X25519_MLKEM768, MLDSA65_ED25519_SHA512] {
        let roles: Vec<ServedRole> = all
            .iter()
            .filter(|(_, a, _)| *a == alg)
            .map(|(_, _, r)| *r)
            .collect();
        assert!(roles.contains(&ServedRole::PqComponent), "{alg}");
        assert!(roles.contains(&ServedRole::ClassicalComponent), "{alg}");
    }
    assert!(
        all.iter()
            .any(|(_, a, r)| *a == "AES-256-CTR" && *r == ServedRole::Direct)
    );
    // Not a FIPS build: nothing is validated.
    assert!(
        observed
            .iter()
            .all(|o| !o.validated_module && o.algorithms.iter().all(|a| !a.validated))
    );
    // The inventory form round-trips.
    for o in &observed {
        assert_eq!(
            ProviderObservation::parse_algorithms_json(&o.algorithms_json()).unwrap(),
            o.algorithms
        );
    }
    assert!(
        ProviderObservation::parse_algorithms_json(
            r#"[{"algorithm":"X","role":"other","validated":true}]"#
        )
        .is_none()
    );
}

#[test]
fn validated_module_findings() {
    let s = snapshot();
    let fips = s.profile("NIST_FIPS").unwrap();
    let rbi = s.profile("RBI").unwrap();
    assert!(fips.require_validated_module && !rbi.require_validated_module);
    let keys = [
        key("customer-pii", &["AES-256-CTR", "ML-DSA-65"]),
        key("legacy", &["Ed25519"]),
    ];

    // A node serving everything from a provider outside a validated module.
    let unvalidated = ProviderUse {
        service_name: "crm".into(),
        node_id: "pod-1".into(),
        observation: ProviderObservation {
            provider_name: "aws-lc-rs".into(),
            provider_version: "1.15".into(),
            backend: Backend::Core,
            validated_module: false,
            cmvp_certificate: None,
            algorithms: vec![
                served("AES-256-CTR", ServedRole::Direct, false),
                served("ML-DSA-65", ServedRole::Direct, false),
                served(X25519_MLKEM768, ServedRole::PqComponent, false),
                served(X25519_MLKEM768, ServedRole::ClassicalComponent, false),
            ],
        },
    };
    let f = s.evaluate_modules(&[fips, rbi], std::slice::from_ref(&unvalidated), &keys);
    assert!(
        f.iter()
            .all(|x| x.finding_type == FindingType::ValidatedModuleRequired
                && x.severity == Severity::Violation
                && x.profile == "NIST_FIPS"),
        "only the profile that requires a validated module"
    );
    let deployment: Vec<_> = f.iter().filter(|x| x.key_label.is_none()).collect();
    assert_eq!(deployment.len(), 1);
    assert!(deployment[0].description.contains(
        "service crm serves AES-256-CTR, ML-DSA-65, X25519MLKEM768 through aws-lc-rs 1.15"
    ));
    // Every key algorithm lacks a validated module.
    assert_eq!(f.iter().filter(|x| x.key_label.is_some()).count(), 3);

    // A second node: a validated module for the approved algorithms; the classical component of
    // the hybrid runs outside it, which is permitted.
    let fips_node = ProviderUse {
        service_name: "crm".into(),
        node_id: "pod-2".into(),
        observation: ProviderObservation {
            provider_name: "OpenSSL FIPS Provider".into(),
            provider_version: "3.5.9".into(),
            backend: Backend::Core,
            validated_module: true,
            cmvp_certificate: Some("5586".into()),
            algorithms: vec![
                served("AES-256-CTR", ServedRole::Direct, true),
                served("ML-DSA-65", ServedRole::Direct, true),
                served(X25519_MLKEM768, ServedRole::PqComponent, true),
            ],
        },
    };
    let classical = ProviderUse {
        service_name: "crm".into(),
        node_id: "pod-2".into(),
        observation: ProviderObservation {
            provider_name: "rustcrypto".into(),
            provider_version: "0.1".into(),
            backend: Backend::Core,
            validated_module: false,
            cmvp_certificate: None,
            algorithms: vec![served(
                X25519_MLKEM768,
                ServedRole::ClassicalComponent,
                false,
            )],
        },
    };
    let f = s.evaluate_modules(&[fips], &[fips_node, classical], &keys);
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].key_label.as_deref(), Some("legacy"));
    assert_eq!(f[0].algorithm.as_deref(), Some("Ed25519"));

    // Without observations there is no evidence for key findings.
    assert!(s.evaluate_modules(&[fips], &[], &keys).is_empty());
}
