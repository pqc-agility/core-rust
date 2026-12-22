//! The live CBOM: which algorithms protect which data, exported as CycloneDX 1.6.
//!
//! A cryptography bill of materials (CBOM) lists the cryptographic assets in use. Source-code
//! scanners find the algorithms a program could call; the live CBOM is exported from the key
//! metadata itself, so it lists what is actually configured: each key version, its algorithms,
//! and its status. Feed it to an inventory tool, or compare exports over time during a migration.
//!
//! By default the export groups keys by purpose and leaves out tenant identifiers; set
//! `include_tenants` to list them.
//!
//! Run: `crates/pqc-agility-examples/run.sh cbom` (see the README).

use std::error::Error;

use pqc_agility::{ActorContext, AssignmentSubject, CbomOptions, KeyVersionRequest, Provisioning};
use uuid::Uuid;

fn main() -> Result<(), Box<dyn Error>> {
    let config: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(config_file())?)?;
    let org = Uuid::now_v7().to_string();
    let actor = ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some("CHG-1006".into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Two purposes: a shared key for search and a public-key envelope for intake.
    Provisioning::from_config(&with_database(&config, "PQCA_POL"))?.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor,
    )?;
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV"))?;
    for (label, kem, signature) in [
        ("inventory-pii", None, "HMAC-SHA512"),
        ("inventory-intake", Some("X25519MLKEM768"), "ML-DSA-65"),
    ] {
        provisioning.add_key_version(
            &KeyVersionRequest {
                org_id: Some(org.clone()),
                key_label: label.into(),
                encryption_algorithm: "AES-256-CTR".into(),
                kem_algorithm: kem.map(Into::into),
                ds_algorithm: signature.into(),
                blind_index_algorithm: Some("HMAC-SHA512".into()),
                subject_kek: false,
            },
            &actor,
        )?;
    }

    // ---- Export: CycloneDX 1.6 JSON text.
    let cbom = provisioning.export_cbom(CbomOptions::default())?;
    let document: serde_json::Value = serde_json::from_str(&cbom)?;
    println!(
        "{} {}, {} bytes",
        document["bomFormat"].as_str().unwrap_or("?"),
        document["specVersion"].as_str().unwrap_or("?"),
        cbom.len()
    );
    // The algorithms in the export (this database may hold keys from other examples too).
    let mut algorithms: Vec<&str> = document["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["cryptoProperties"]["assetType"] == "algorithm")
        .filter_map(|c| c["name"].as_str())
        .collect();
    algorithms.sort_unstable();
    algorithms.dedup();
    println!("algorithms: {}", algorithms.join(", "));
    std::fs::write(std::env::temp_dir().join("live-cbom.json"), &cbom)?;
    Ok(())
}

/// The configuration file: `PQCA_CONFIG`, or the development example in this crate.
fn config_file() -> String {
    std::env::var("PQCA_CONFIG").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/config/development.json").to_owned()
    })
}

/// The same configuration, connecting under another environment prefix (another database user).
/// In a deployment, each service has its own configuration file.
fn with_database(config: &serde_json::Value, prefix: &str) -> String {
    let mut c = config.clone();
    c["database"]["env_prefix"] = prefix.into();
    c.to_string()
}
