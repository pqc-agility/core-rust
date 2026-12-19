//! Wire envelopes through the engine: two organizations (Acme sends, Bank receives), each with its
//! own in-memory store holding its keys, the partner's registered public keys, channel policies,
//! and a replay store.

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

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, CryptoError, KeyStatus, Reason};
use pqc_agility_core::engine::{
    Clock, Counterparty, CounterpartyRepository, EncryptionKeyRecord, Engine,
    KeyMetadataRepository, SecretKeyStore, SignatureKeyRecord, StoreResult, WireChannelPolicy,
    WireDirection, WirePorts, WireReceiveContext, WireSendRequest,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::wire::Channel;
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use zeroize::Zeroizing;

const ACME: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const BANK: &str = "0190f1a2-7e00-7c44-9d55-0123456789ab";
const CP_BANK: &str = "0190f1a2-0000-7000-8000-00000000b001"; // Acme's record of Bank
const CP_ACME: &str = "0190f1a2-0000-7000-8000-00000000a001"; // Bank's record of Acme
const T0: u64 = 1_765_000_000_000;

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Party {
    engine: Engine,
    store: Arc<MemoryStore>,
    clock: Arc<ManualClock>,
    counts: Arc<Counted>,
}

/// Delegates to the store and counts secret loads and counterparty lookups.
struct Counted {
    store: Arc<MemoryStore>,
    secret_loads: AtomicU64,
    partner_calls: AtomicU64,
}

impl Counted {
    fn secret_loads(&self) -> u64 {
        self.secret_loads.load(Ordering::SeqCst)
    }
    fn partner_calls(&self) -> u64 {
        self.partner_calls.load(Ordering::SeqCst)
    }
    fn reset(&self) {
        self.secret_loads.store(0, Ordering::SeqCst);
        self.partner_calls.store(0, Ordering::SeqCst);
    }
    fn hit(&self) {
        self.partner_calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl SecretKeyStore for Counted {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        self.secret_loads.fetch_add(1, Ordering::SeqCst);
        self.store.load(reference)
    }
}

impl CounterpartyRepository for Counted {
    fn find_by_partner_org(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
    ) -> StoreResult<Option<Counterparty>> {
        self.hit();
        self.store.find_by_partner_org(org_id, partner_org_id)
    }
    fn find(&self, counterparty_id: &str) -> StoreResult<Option<Counterparty>> {
        self.hit();
        CounterpartyRepository::find(&*self.store, counterparty_id)
    }
    fn current_encryption_version(
        &self,
        counterparty_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<u32>> {
        self.hit();
        self.store
            .current_encryption_version(counterparty_id, key_label)
    }
    fn encryption_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<EncryptionKeyRecord>> {
        self.hit();
        CounterpartyRepository::encryption_key(
            &*self.store,
            counterparty_id,
            key_label,
            key_version,
        )
    }
    fn signature_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<SignatureKeyRecord>> {
        self.hit();
        CounterpartyRepository::signature_key(&*self.store, counterparty_id, key_label, key_version)
    }
}

fn party(chain: &Arc<ProviderChain>) -> Party {
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock(AtomicU64::new(T0)));
    let counts = Arc::new(Counted {
        store: store.clone(),
        secret_loads: AtomicU64::new(0),
        partner_calls: AtomicU64::new(0),
    });
    let engine = Engine::new(
        "gateway",
        chain.clone(),
        store.clone(),
        counts.clone(),
        store.clone(),
        clock.clone(),
        300,
    )
    .with_wire(WirePorts {
        counterparties: counts.clone(),
        policies: store.clone(),
        replay: store.clone(),
    });
    Party {
        engine,
        store,
        clock,
        counts,
    }
}

fn b(org: &str, label: &str, version: u32) -> Binding {
    Binding {
        org_id: Some(org.into()),
        key_label: label.into(),
        key_version: version,
    }
}

fn policy(direction: WireDirection, signer: &str, recipient: &str) -> WireChannelPolicy {
    WireChannelPolicy {
        direction,
        signer_key_label: signer.into(),
        recipient_key_label: recipient.into(),
        replay_window_seconds: 300,
        enabled: true,
    }
}

/// Acme and Bank with their own keys, each other's public keys, and policies for b2b and ws.
fn partners() -> (Party, Party) {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let (acme, bank) = (party(&chain), party(&chain));
    let spec = |ds: &str, kem: Option<&str>| KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: kem.map(Into::into),
        ds_algorithm: ds.into(),
        blind_index: None,
        subject_kek: false,
    };
    acme.store
        .provision(&chain, &b(ACME, "acme-sig", 1), &spec("ML-DSA-65", None))
        .unwrap();
    bank.store
        .provision(
            &chain,
            &b(BANK, "bank-inbound", 1),
            &spec("HMAC-SHA512", Some("ML-KEM-768")),
        )
        .unwrap();

    // Each side registers the other with only public keys.
    let bank_kem = KeyMetadataRepository::encryption_key(&*bank.store, &b(BANK, "bank-inbound", 1))
        .unwrap()
        .unwrap();
    acme.store.put_counterparty(Counterparty {
        counterparty_id: CP_BANK.into(),
        org_id: Some(ACME.into()),
        partner_org_id: BANK.into(),
        active: true,
    });
    acme.store.put_counterparty_encryption_key(
        CP_BANK,
        EncryptionKeyRecord {
            secret_key_ref: None,
            ..bank_kem
        },
    );
    let acme_sig = KeyMetadataRepository::signature_key(&*acme.store, &b(ACME, "acme-sig", 1))
        .unwrap()
        .unwrap();
    bank.store.put_counterparty(Counterparty {
        counterparty_id: CP_ACME.into(),
        org_id: Some(BANK.into()),
        partner_org_id: ACME.into(),
        active: true,
    });
    bank.store.put_counterparty_signature_key(
        CP_ACME,
        SignatureKeyRecord {
            signing_key_ref: None,
            ..acme_sig
        },
    );

    for channel in [Channel::B2b, Channel::Ws] {
        acme.store.put_wire_policy(
            Some(ACME),
            Some(CP_BANK),
            channel,
            policy(WireDirection::Outbound, "acme-sig", "bank-inbound"),
        );
        bank.store.put_wire_policy(
            Some(BANK),
            Some(CP_ACME),
            channel,
            policy(WireDirection::Inbound, "acme-sig", "bank-inbound"),
        );
    }
    (acme, bank)
}

fn b2b(message_id: &str) -> WireSendRequest {
    WireSendRequest {
        channel: Channel::B2b,
        org_id: ACME.into(),
        counterparty_id: Some(CP_BANK.into()),
        internal_receiver_org_id: None,
        message_id: Some(message_id.into()),
        endpoint: Some("POST /v1/payments".into()),
        session_id: None,
        stream_id: None,
        sequence: None,
    }
}

fn ws(sequence: u64) -> WireSendRequest {
    WireSendRequest {
        channel: Channel::Ws,
        message_id: None,
        endpoint: None,
        session_id: Some("sess-1".into()),
        sequence: Some(sequence),
        ..b2b("0190f1a2-7f00-7d66-ae77-000000000000")
    }
}

fn rx(channel: Channel, endpoint: Option<&str>) -> WireReceiveContext {
    WireReceiveContext {
        channel,
        org_id: BANK.into(),
        endpoint: endpoint.map(Into::into),
    }
}

fn reason<T: std::fmt::Debug>(r: Result<T, CryptoError>) -> Reason {
    r.expect_err("operation must fail").reason()
}

const M1: &str = "0190f1a2-7f00-7d66-ae77-000000000001";
const M2: &str = "0190f1a2-7f00-7d66-ae77-000000000002";

#[test]
fn b2b_round_trip_replay_and_endpoint() {
    let (acme, bank) = partners();
    let json = acme
        .engine
        .seal_wire(&b2b(M1), b"{\"amount\":\"10.00\"}")
        .unwrap();
    // Sent to the wrong API operation: rejected, and nothing recorded.
    assert_eq!(
        reason(
            bank.engine
                .open_wire(&json, &rx(Channel::B2b, Some("POST /v1/refunds")))
        ),
        Reason::ContextMismatch
    );
    let opened = bank
        .engine
        .open_wire(&json, &rx(Channel::B2b, Some("POST /v1/payments")))
        .unwrap();
    assert_eq!(*opened.payload, b"{\"amount\":\"10.00\"}");
    assert_eq!(
        (opened.sender_org_id.as_str(), opened.message_id.as_deref()),
        (ACME, Some(M1))
    );
    // The same message again is a replay.
    assert_eq!(
        reason(
            bank.engine
                .open_wire(&json, &rx(Channel::B2b, Some("POST /v1/payments")))
        ),
        Reason::ReplayDetected
    );
    // The sender holds only Bank's public key and cannot open what it sent.
    assert!(
        acme.engine
            .open_wire(
                &json,
                &WireReceiveContext {
                    org_id: ACME.into(),
                    ..rx(Channel::B2b, None)
                }
            )
            .is_err()
    );
}

#[test]
fn websocket_sequences() {
    let (acme, bank) = partners();
    let send = |seq| {
        acme.engine
            .seal_wire(&ws(seq), format!("frame {seq}").as_bytes())
            .unwrap()
    };
    let (f1, f2, f3) = (send(1), send(2), send(3));
    let open = |json: &str| bank.engine.open_wire(json, &rx(Channel::Ws, None));
    assert_eq!(*open(&f1).unwrap().payload, b"frame 1");
    assert_eq!(*open(&f2).unwrap().payload, b"frame 2");
    assert_eq!(
        reason(open(&f2)),
        Reason::SequenceNotIncreasing,
        "replayed frame"
    );
    assert_eq!(*open(&f3).unwrap().payload, b"frame 3");
    assert_eq!(
        reason(open(&f1)),
        Reason::SequenceNotIncreasing,
        "old frame"
    );
}

#[test]
fn partners_and_policies_are_enforced() {
    let (acme, bank) = partners();
    let json = acme.engine.seal_wire(&b2b(M1), b"x").unwrap();
    let at = rx(Channel::B2b, Some("POST /v1/payments"));

    // Received on another channel.
    assert_eq!(
        reason(
            bank.engine
                .open_wire(&json, &rx(Channel::Webhook, Some("POST /v1/payments")))
        ),
        Reason::ContextMismatch
    );
    // Bank's policy for Acme on b2b only allows sending: receiving is refused.
    bank.store.put_wire_policy(
        Some(BANK),
        Some(CP_ACME),
        Channel::B2b,
        policy(WireDirection::Outbound, "x", "bank-inbound"),
    );
    bank.engine.invalidate_counterparty(CP_ACME);
    assert_eq!(
        reason(bank.engine.open_wire(&json, &at)),
        Reason::PolicyNotFound
    );
    bank.store.put_wire_policy(
        Some(BANK),
        Some(CP_ACME),
        Channel::B2b,
        policy(WireDirection::Inbound, "x", "bank-inbound"),
    );
    // A suspended partner is refused.
    let mut cp = Counterparty {
        counterparty_id: CP_ACME.into(),
        org_id: Some(BANK.into()),
        partner_org_id: ACME.into(),
        active: false,
    };
    bank.store.put_counterparty(cp.clone());
    bank.engine.invalidate_counterparty(CP_ACME);
    assert_eq!(
        reason(bank.engine.open_wire(&json, &at)),
        Reason::KeyStatusNotUsable
    );
    // A sender that is not a registered partner is refused.
    cp.partner_org_id = "0190f1a2-7e00-7c44-9d55-0123456789ff".into();
    cp.active = true;
    bank.store.put_counterparty(cp);
    bank.engine.invalidate_counterparty(CP_ACME);
    assert_eq!(
        reason(bank.engine.open_wire(&json, &at)),
        Reason::KeyNotFound
    );
}

#[test]
fn stale_messages_are_rejected_and_not_recorded() {
    let (acme, bank) = partners();
    let json = acme.engine.seal_wire(&b2b(M2), b"x").unwrap();
    let at = rx(Channel::B2b, Some("POST /v1/payments"));
    bank.clock.0.store(T0 + 300_001, Ordering::SeqCst);
    assert_eq!(
        reason(bank.engine.open_wire(&json, &at)),
        Reason::StaleTimestamp
    );
    bank.clock.0.store(T0 + 1_000, Ordering::SeqCst);
    // Not recorded by the failed attempt, so it still opens once.
    assert!(bank.engine.open_wire(&json, &at).is_ok());
    let _ = acme.clock.0.load(Ordering::SeqCst);
}

#[test]
fn internal_traffic_with_shared_keys() {
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let svc = party(&chain);
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: false,
    };
    svc.store
        .provision(&chain, &b(ACME, "internal-events", 1), &spec)
        .unwrap();
    svc.store.put_wire_policy(
        Some(ACME),
        None,
        Channel::Webhook,
        policy(WireDirection::Both, "internal-events", "internal-events"),
    );
    let req = WireSendRequest {
        channel: Channel::Webhook,
        counterparty_id: None,
        endpoint: Some("POST /internal/events".into()),
        ..b2b(M1)
    };
    let json = svc.engine.seal_wire(&req, b"event").unwrap();
    let opened = svc
        .engine
        .open_wire(
            &json,
            &WireReceiveContext {
                channel: Channel::Webhook,
                org_id: ACME.into(),
                endpoint: Some("POST /internal/events".into()),
            },
        )
        .unwrap();
    assert_eq!(*opened.payload, b"event");
    // Revoking the key stops further messages.
    svc.store.set_status(
        &b(ACME, "internal-events", 1),
        KeyStatus::CompromisedRevoked,
    );
    assert!(
        svc.engine
            .seal_wire(
                &WireSendRequest {
                    message_id: Some(M2.into()),
                    ..req
                },
                b"e"
            )
            .is_err()
    );
}

#[test]
fn replay_store_sequences_are_strictly_increasing() {
    use pqc_agility_core::engine::ReplayGuardStore;
    let s = MemoryStore::new();
    // A stream starting at sequence 0 must not accept 0 twice.
    assert!(s.advance_sequence(ACME, Channel::Wt, "sess", 4, 0).unwrap());
    assert!(!s.advance_sequence(ACME, Channel::Wt, "sess", 4, 0).unwrap());
    assert!(s.advance_sequence(ACME, Channel::Wt, "sess", 4, 1).unwrap());
    assert!(!s.advance_sequence(ACME, Channel::Wt, "sess", 4, 1).unwrap());
    // Streams are independent.
    assert!(s.advance_sequence(ACME, Channel::Wt, "sess", 5, 0).unwrap());
    assert_eq!(
        s.last_sequence(ACME, Channel::Wt, "sess", 4).unwrap(),
        Some(1)
    );
}

#[test]
fn keys_and_partners_are_cached_within_the_lifetime() {
    let (acme, bank) = partners();
    acme.counts.reset();
    bank.counts.reset();
    let open = |json: &str| bank.engine.open_wire(json, &rx(Channel::Ws, None));
    let frames: Vec<String> = (1..=20)
        .map(|seq| acme.engine.seal_wire(&ws(seq), b"x").unwrap())
        .collect();
    for f in &frames {
        open(f).unwrap();
    }
    // Twenty messages each way: the sender's signing key and the receiver's decapsulation key are
    // loaded from the secret store once; partner lookups happen once each.
    assert_eq!(
        (acme.counts.secret_loads(), acme.counts.partner_calls()),
        (1, 3)
    );
    assert_eq!(
        (bank.counts.secret_loads(), bank.counts.partner_calls()),
        (1, 2)
    );

    // After the key-cache lifetime everything is loaded again.
    for p in [&acme, &bank] {
        p.clock.0.fetch_add(300_000, Ordering::SeqCst);
    }
    let f21 = acme.engine.seal_wire(&ws(21), b"x").unwrap();
    open(&f21).unwrap();
    assert_eq!(
        (acme.counts.secret_loads(), bank.counts.secret_loads()),
        (2, 2)
    );
    // The replay store is never cached.
    assert_eq!(reason(open(&f21)), Reason::SequenceNotIncreasing);

    // A suspension applies within the lifetime, or at once after invalidation.
    bank.store.put_counterparty(Counterparty {
        counterparty_id: CP_ACME.into(),
        org_id: Some(BANK.into()),
        partner_org_id: ACME.into(),
        active: false,
    });
    assert!(open(&acme.engine.seal_wire(&ws(22), b"x").unwrap()).is_ok());
    bank.engine.invalidate_counterparty(CP_ACME);
    assert_eq!(
        reason(open(&acme.engine.seal_wire(&ws(23), b"x").unwrap())),
        Reason::KeyStatusNotUsable
    );

    // Invalidating an own binding drops its cached wire key.
    let before = acme.counts.secret_loads();
    acme.engine.resolver().invalidate(&b(ACME, "acme-sig", 1));
    acme.engine.seal_wire(&ws(24), b"x").unwrap();
    assert_eq!(acme.counts.secret_loads(), before + 1);
    let partner_before = acme.counts.partner_calls();
    acme.engine.clear_wire_cache();
    acme.engine.seal_wire(&ws(25), b"x").unwrap();
    assert_eq!(
        acme.counts.partner_calls() - partner_before,
        3,
        "partner data reloaded after clear_wire_cache"
    );
}
