//! Messages between two organizations: a bank sends a payment instruction to a partner bank.
//!
//! The message travels as a `WIRE:v1` envelope: the payload is encrypted to the receiver's public
//! key (key encapsulation with X25519MLKEM768, a post-quantum hybrid) and signed with the sender's
//! ML-DSA-65 key. The receiver checks the signature, the endpoint the message was meant for, and
//! that it has not seen the message before (replay protection), then decrypts.
//!
//! Each organization publishes its public keys and registers the other as a counterparty with a
//! channel policy. Both organizations share one database here; in practice each runs its own and
//! exchanges public keys out of band.
//!
//! Run: `crates/pqc-agility-examples/run.sh messages` (see the README).

use std::error::Error;

use pqc_agility::pqc_agility_core::crypto_core::EncryptionMode;
use pqc_agility::pqc_agility_core::engine::{WireReceiveContext, WireSendRequest};
use pqc_agility::pqc_agility_core::wire::Channel;
use pqc_agility::{
    ActorContext, AssignmentSubject, Binding, CounterpartyKeyImport, Engine, FromConfig,
    KeyVersionRequest, Provisioning, WirePolicySpec,
};
use uuid::Uuid;

const ENDPOINT: &str = "POST /v1/payments";

fn main() -> Result<(), Box<dyn Error>> {
    let config: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(config_file())?)?;
    let (sender, receiver) = (Uuid::now_v7().to_string(), Uuid::now_v7().to_string());
    let actor = ActorContext {
        actor_id: Uuid::now_v7().to_string(),
        request_ref: Some("CHG-1005".into()),
        correlation_id: Uuid::now_v7().to_string(),
    };

    // ---- Setup (once): each organization's own keys
    let admin = Provisioning::from_config(&with_database(&config, "PQCA_POL"))?;
    for org in [&sender, &receiver] {
        admin.assign_profile(
            &AssignmentSubject::Tenant(org.clone()),
            "NIST_FIPS",
            "2026-01-01",
            &actor,
        )?;
    }
    let provisioning = Provisioning::from_config(&with_database(&config, "PQCA_PROV"))?;
    let key = |org: &str, label: &str, kem: Option<&str>| KeyVersionRequest {
        org_id: Some(org.into()),
        key_label: label.into(),
        encryption_algorithm: "AES-256-CTR".into(),
        kem_algorithm: kem.map(Into::into),
        ds_algorithm: "ML-DSA-65".into(),
        blind_index_algorithm: None,
        subject_kek: false,
    };
    // The sender signs with "payments-out"; the receiver decrypts with "payments-in".
    let signing = provisioning.add_key_version(&key(&sender, "payments-out", None), &actor)?;
    let receiving = provisioning.add_key_version(
        &key(&receiver, "payments-in", Some("X25519MLKEM768")),
        &actor,
    )?;

    // ---- Each organization publishes its public keys (sent to the other out of band).
    let engine = Engine::from_config(&config.to_string())?;
    let (sender_signature, receiver_encryption) = public_keys(&engine, &signing, &receiving)?;

    // ---- Each registers the other, imports its public keys, and sets the channel policy.
    let to_receiver =
        provisioning.register_counterparty(Some(&sender), &receiver, "Receiver Bank", &actor)?;
    provisioning.import_counterparty_keys(
        &CounterpartyKeyImport {
            counterparty_id: to_receiver.clone(),
            key_label: "payments-in".into(),
            key_version: receiving.key_version,
            encryption: Some(receiver_encryption),
            signature: None,
        },
        &actor,
    )?;
    let from_sender =
        provisioning.register_counterparty(Some(&receiver), &sender, "Sender Bank", &actor)?;
    provisioning.import_counterparty_keys(
        &CounterpartyKeyImport {
            counterparty_id: from_sender.clone(),
            key_label: "payments-out".into(),
            key_version: signing.key_version,
            encryption: None,
            signature: Some(sender_signature),
        },
        &actor,
    )?;
    for (org, counterparty, direction) in [
        (&sender, &to_receiver, "outbound"),
        (&receiver, &from_sender, "inbound"),
    ] {
        provisioning.upsert_wire_channel_policy(
            &WirePolicySpec {
                org_id: Some(org.clone()),
                counterparty_id: Some(counterparty.clone()),
                channel: "b2b".into(),
                direction: direction.into(),
                signer_key_label: "payments-out".into(),
                recipient_key_label: "payments-in".into(),
                replay_window_seconds: 300,
                enabled: true,
            },
            &actor,
        )?;
    }

    // ---- The sender seals a message for the receiver.
    let message_id = Uuid::now_v7().to_string();
    let envelope = engine.seal_wire(
        &WireSendRequest {
            channel: Channel::B2b,
            org_id: sender.clone(),
            counterparty_id: Some(to_receiver),
            internal_receiver_org_id: None,
            message_id: Some(message_id.clone()),
            endpoint: Some(ENDPOINT.into()),
            session_id: None,
            stream_id: None,
            sequence: None,
        },
        br#"{"amount":"10.00","currency":"EUR"}"#,
    )?;
    println!("envelope: {} bytes of JSON", envelope.len());

    // ---- The receiver opens it at the endpoint it was meant for.
    let at = |endpoint: &str| WireReceiveContext {
        channel: Channel::B2b,
        org_id: receiver.clone(),
        endpoint: Some(endpoint.into()),
    };
    let opened = engine.open_wire(&envelope, &at(ENDPOINT))?;
    println!(
        "from {}: {}",
        if opened.sender_org_id == sender {
            "the sender bank"
        } else {
            "someone else"
        },
        String::from_utf8_lossy(&opened.payload)
    );

    // The same message again is a replay; at another endpoint it is out of context.
    match engine.open_wire(&envelope, &at(ENDPOINT)) {
        Err(e) => println!("sent again: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a replayed message opened".into()),
    }
    match engine.open_wire(&envelope, &at("POST /v1/refunds")) {
        Err(e) => println!("at another endpoint: refused ({})", e.reason().as_str()),
        Ok(_) => return Err("a message opened at another endpoint".into()),
    }
    Ok(())
}

/// The sender's signature public key and the receiver's encryption public key, as a counterparty
/// imports them.
#[allow(clippy::type_complexity)]
fn public_keys(
    engine: &Engine,
    signing: &Binding,
    receiving: &Binding,
) -> Result<((String, Vec<u8>), (String, String, Vec<u8>)), Box<dyn Error>> {
    let sign = engine.resolve_keys(signing)?;
    let signature = (
        sign.authentication.algorithm.clone(),
        sign.authentication
            .public_key
            .clone()
            .ok_or("no signature public key")?,
    );
    let receive = engine.resolve_keys(receiving)?;
    let EncryptionMode::Kem {
        algorithm,
        public_key,
        ..
    } = &receive.encryption.mode
    else {
        return Err("payments-in has no key pair".into());
    };
    Ok((
        signature,
        (
            receive.encryption.cipher.clone(),
            algorithm.clone(),
            public_key.clone(),
        ),
    ))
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
