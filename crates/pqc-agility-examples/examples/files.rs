//! Files: protect a document to disk, open it whole, read a range, and detect a changed byte.
//!
//! A protected file (`FILE:v1`) is split into chunks (1 MiB by default), each encrypted with
//! AES-256-CTR; the file is signed once over the list of chunk hashes. Protecting holds at most
//! two chunks in memory, so files of any size stream through. Opening verifies the file signature
//! before anything else; a range read fetches and verifies only the chunks it covers, which suits
//! object storage (`pqc-agility-objectstore-s3` reads ranges from S3-compatible storage).
//!
//! Run: `crates/pqc-agility-examples/run.sh files` (see the README).

use std::error::Error;
use std::fs::File;
use std::io::{BufReader, BufWriter, Seek, SeekFrom, Write};

use pqc_agility::pqc_agility_core::engine::{FileVerification, SeekableReader};
use pqc_agility::{
    ActorContext, AssignmentSubject, Engine, FromConfig, KeyVersionRequest, Provisioning,
};
use uuid::Uuid;

fn main() -> Result<(), Box<dyn Error>> {
    let config: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(config_file())?)?;
    let org = Uuid::now_v7().to_string();
    let actor = ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some("CHG-1004".into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Setup (once): a key label for documents; files need no field policy.
    Provisioning::from_config(&with_database(&config, "PQCA_POL"))?.assign_profile(
        &AssignmentSubject::Tenant(org.clone()),
        "NIST_FIPS",
        "2026-01-01",
        &actor,
    )?;
    Provisioning::from_config(&with_database(&config, "PQCA_PROV"))?.add_key_version(
        &KeyVersionRequest {
            org_id: Some(org.clone()),
            key_label: "documents".into(),
            encryption_algorithm: "AES-256-CTR".into(),
            kem_algorithm: None,
            ds_algorithm: "ML-DSA-65".into(),
            blind_index_algorithm: None,
            subject_kek: false,
        },
        &actor,
    )?;

    // ---- Protect a 3 MB document to disk
    let engine = Engine::from_config(&config.to_string())?;
    let dir = std::env::temp_dir().join(format!("pqca-files-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let document: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let protected_path = dir.join("contract.pqca");
    let protection = engine.protect_file(
        &document[..],
        BufWriter::new(File::create(&protected_path)?),
        "documents",
        Some(&org),
        None, // 1 MiB chunks
    )?;
    println!(
        "protected {} bytes as {} chunks ({} bytes on disk), file {}",
        protection.plaintext_length,
        protection.chunk_count,
        protection.object_length,
        protection.file_id
    );

    // ---- Open the whole file: every chunk verifies before any plaintext is written.
    let reader = SeekableReader::new(BufReader::new(File::open(&protected_path)?));
    let mut opened = Vec::new();
    engine.open_file(
        &reader,
        &mut opened,
        "documents",
        FileVerification::WholeFile,
    )?;
    println!("opened whole file: same bytes: {}", opened == document);

    // ---- Read 100 bytes from the middle: only the chunk that holds them is read and verified.
    let mut range = Vec::new();
    engine.open_file_range(&reader, 1_500_000, 100, &mut range, "documents")?;
    println!(
        "read bytes 1,500,000 to 1,500,099: same bytes: {}",
        range == document[1_500_000..1_500_100]
    );

    // ---- Change one byte on disk: the file no longer opens.
    {
        let mut file = File::options().write(true).open(&protected_path)?;
        file.seek(SeekFrom::Start(2_000_000))?;
        file.write_all(&[0xFF])?;
    }
    let reader = SeekableReader::new(BufReader::new(File::open(&protected_path)?));
    match engine.open_file(
        &reader,
        std::io::sink(),
        "documents",
        FileVerification::WholeFile,
    ) {
        Err(e) => println!("one byte changed: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a changed file opened".into()),
    }
    std::fs::remove_dir_all(&dir)?;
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
