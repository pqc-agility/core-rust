//! Audit checkpoint signing with a Transit ML-DSA-65 key, against live dev servers.
//!
//! Set `PQCA_TEST_TRANSIT_ADDRS` and `PQCA_TEST_TRANSIT_TOKEN` as for `transit.rs`; without them
//! the tests are skipped. OpenBao 2.7.0 or later signs; a server without ML-DSA (HashiCorp Vault
//! community edition) must be refused with an error naming the requirement.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::collections::HashMap;
use std::sync::Arc;

use pqc_agility_core::audit::GENESIS;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::checkpoint::{
    CheckpointHead, CheckpointSigner, CheckpointWalk, sign_checkpoint, verify_checkpoint,
};
use pqc_agility_keywrap_transit::{
    StaticToken, TransitCheckpointSigner, TransitConfig, TransitError,
};
use pqc_agility_provider_aws_lc::AwsLcProvider;

fn servers() -> Option<(Vec<String>, String)> {
    let addrs = std::env::var("PQCA_TEST_TRANSIT_ADDRS").ok()?;
    let token = std::env::var("PQCA_TEST_TRANSIT_TOKEN").ok()?;
    Some((
        addrs.split(',').map(|s| s.trim().to_owned()).collect(),
        token,
    ))
}

/// An administrative POST with the root token; returns (status, body).
fn post(addr: &str, token: &str, path: &str, body: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post(&format!("{addr}/v1/{path}"))
        .header("X-Vault-Token", token)
        .send(body)
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.body_mut().read_to_string().unwrap_or_default())
}

fn config(addr: &str) -> TransitConfig {
    let mut c = TransitConfig::new(addr);
    c.allow_plain_http = true;
    c
}

fn chain() -> ProviderChain {
    ProviderChain::new(vec![Arc::new(AwsLcProvider::new().unwrap())], false)
}

fn head(id: &str, count: u64) -> CheckpointHead {
    CheckpointHead {
        checkpoint_id: id.into(),
        event_count: count,
        last_row_hash: if count == 0 { GENESIS } else { [7u8; 32] },
        last_audit_event_id: (count > 0).then(|| "0190f1a2-9000-7a02-8b03-0123456789ab".into()),
        created_epoch_ms: 1_766_016_060_000,
    }
}

#[test]
fn transit_signs_checkpoints_or_names_the_requirement() {
    let Some((addrs, token)) = servers() else {
        eprintln!("skipped: PQCA_TEST_TRANSIT_ADDRS not set");
        return;
    };
    let chain = chain();
    for addr in &addrs {
        let (s, body) = post(addr, &token, "sys/mounts/pqca-cp", r#"{"type":"transit"}"#);
        assert!(
            s < 300 || body.contains("path is already in use"),
            "{s} {body}"
        );
        let (s, _) = post(
            addr,
            &token,
            "pqca-cp/keys/checkpoints",
            r#"{"type":"mldsa-65"}"#,
        );
        let tok = Arc::new(StaticToken::new(&token));
        if s >= 300 {
            // No ML-DSA on this server: an existing key of another type is refused with the
            // requirement in the message.
            let (s, b) = post(
                addr,
                &token,
                "pqca-cp/keys/not-mldsa",
                r#"{"type":"ed25519"}"#,
            );
            assert!(s < 300, "{s} {b}");
            match TransitCheckpointSigner::new(&config(addr), tok, "pqca-cp/not-mldsa") {
                Err(TransitError::Config(m)) => {
                    assert!(
                        m.contains("OpenBao 2.7.0") && m.contains("Vault Enterprise"),
                        "{m}"
                    );
                }
                other => panic!("{addr}: expected a configuration error, got {other:?}"),
            }
            eprintln!("{addr}: no ML-DSA in Transit; refused with the requirement");
            continue;
        }
        let signer =
            TransitCheckpointSigner::new(&config(addr), tok, "pqca-cp/checkpoints").unwrap();
        assert!(signer.key_id().starts_with("pqca-cp/checkpoints:v"));
        let public_key = signer.public_key().unwrap();
        let trusted = HashMap::from([(signer.key_id().to_owned(), public_key)]);

        // Transit signs pure ML-DSA-65 with an empty context: the local provider verifies it.
        let empty =
            sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-000000000001", 0)).unwrap();
        let later =
            sign_checkpoint(&signer, head("0190f1a2-9100-7c01-8d02-000000000002", 1)).unwrap();
        verify_checkpoint(&chain, &empty, &trusted).unwrap();
        verify_checkpoint(&chain, &later, &trusted).unwrap();

        // Altered or untrusted checkpoints fail.
        let mut altered = later.clone();
        altered.event_count = 2;
        assert!(verify_checkpoint(&chain, &altered, &trusted).is_err());
        assert!(verify_checkpoint(&chain, &later, &HashMap::new()).is_err());

        // The walk: the chain after one event must end at the checkpoint's hash and event.
        let mut walk =
            CheckpointWalk::new(&chain, &[empty.clone(), later.clone()], &trusted).unwrap();
        walk.at(1, &[7u8; 32], Some("0190f1a2-9000-7a02-8b03-0123456789ab"))
            .unwrap();
        walk.finish(1).unwrap();
        let mut walk = CheckpointWalk::new(&chain, &[later], &trusted).unwrap();
        assert!(
            walk.at(1, &[8u8; 32], Some("0190f1a2-9000-7a02-8b03-0123456789ab"))
                .is_err()
        );
        eprintln!("{addr}: Transit ML-DSA-65 checkpoints sign and verify");
    }
}
