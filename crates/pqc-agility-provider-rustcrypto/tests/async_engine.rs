//! The asynchronous engine under a real runtime (Tokio, multi-threaded): blocking ports offloaded
//! to the runtime's blocking pool (so every port call is genuinely asynchronous), concurrent
//! tasks, interoperability with the blocking engine, and `Send` futures.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqc_agility_core::async_ports::{BlockingExecutor, Offload};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext, Reason};
use pqc_agility_core::engine::{
    AsyncEngine, AsyncSubjectPorts, AsyncWirePorts, BlindIndexMode, Engine, FieldPolicy,
    KeyMetadataRepository, SystemClock, WireChannelPolicy, WireDirection, WireReceiveContext,
    WireSendRequest,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_core::subject::LocalKeyWrapper;
use pqc_agility_core::wire::Channel;
use pqc_agility_provider_aws_lc::AwsLcProvider;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const SERVICE: &str = "crm";

/// Runs blocking jobs on Tokio's blocking pool and counts them.
struct TokioBlocking(AtomicUsize);

impl BlockingExecutor for TokioBlocking {
    fn run(
        &self,
        job: Box<dyn FnOnce() + Send + 'static>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let handle = tokio::task::spawn_blocking(job);
        Box::pin(async move {
            let _ = handle.await;
        })
    }
}

fn b(label: &str, version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: label.into(),
        key_version: version,
    }
}

fn ctx(column: &str, row: usize) -> FieldContext {
    FieldContext {
        table: "customers".into(),
        column: column.into(),
        record_pk: vec![format!("0190f1a2-7c00-7a11-9b22-{row:012}")],
        row_version: None,
    }
}

struct Setup {
    store: Arc<MemoryStore>,
    chain: Arc<ProviderChain>,
    exec: Arc<TokioBlocking>,
}

fn setup() -> Setup {
    let chain = Arc::new(ProviderChain::new(
        vec![Arc::new(AwsLcProvider::new().unwrap())],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let email = FieldPolicy {
        key_label: "customer-pii".into(),
        data_subject_scope: false,
        blind_index: BlindIndexMode::Standalone,
        normalization_rule: Some("nfc_trim_lower".into()),
        compound_columns: Vec::new(),
        active: true,
    };
    store.put_policy(SERVICE, "customers", "email", email.clone());
    store.put_policy(
        SERVICE,
        "customers",
        "date_of_birth",
        FieldPolicy {
            key_label: "patient-pii".into(),
            data_subject_scope: true,
            blind_index: BlindIndexMode::None,
            normalization_rule: None,
            ..email
        },
    );
    let spec = |kek: bool| KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "ML-DSA-65".into(),
        blind_index: Some("HMAC-SHA512".into()),
        subject_kek: kek,
    };
    store
        .provision(&chain, &b("customer-pii", 1), &spec(false))
        .unwrap();
    store
        .provision(&chain, &b("patient-pii", 1), &spec(true))
        .unwrap();
    Setup {
        store,
        chain,
        exec: Arc::new(TokioBlocking(AtomicUsize::new(0))),
    }
}

impl Setup {
    fn offload<T: ?Sized + Send + Sync + 'static>(&self, port: Arc<T>) -> Arc<Offload<T>> {
        Arc::new(Offload::new(port, self.exec.clone()))
    }

    fn async_engine(&self) -> AsyncEngine {
        let s = &self.store;
        AsyncEngine::new(
            SERVICE,
            self.chain.clone(),
            self.offload(s.clone()),
            self.offload(s.clone()),
            self.offload(s.clone()),
            Arc::new(SystemClock),
            300,
        )
        .with_data_subjects(AsyncSubjectPorts {
            keys: self.offload(s.clone()),
            wrapper: Arc::new(pqc_agility_core::async_ports::Inline(Arc::new(
                LocalKeyWrapper::new(self.chain.clone(), s.clone()),
            ))),
        })
        .with_wire(AsyncWirePorts {
            counterparties: self.offload(s.clone()),
            policies: self.offload(s.clone()),
            replay: self.offload(s.clone()),
        })
    }

    fn blocking_engine(&self) -> Engine {
        let s = &self.store;
        Engine::new(
            SERVICE,
            self.chain.clone(),
            s.clone(),
            s.clone(),
            s.clone(),
            Arc::new(SystemClock),
            300,
        )
    }
}

fn assert_send<T: Send>(_: &T) {}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tasks_and_interoperability() {
    let s = setup();
    let engine = Arc::new(s.async_engine());

    // The engine's futures can be spawned on a multi-threaded runtime.
    let probe_ctx = ctx("email", 0);
    let probe = engine.protect_field(&probe_ctx, b"x", Some(ORG));
    assert_send(&probe);
    drop(probe);

    // 64 concurrent tasks protect and open their own values.
    let tasks: Vec<_> = (0..64)
        .map(|i| {
            let engine = engine.clone();
            tokio::spawn(async move {
                let plaintext = format!("user{i}@example.com");
                let v = engine
                    .protect_field(&ctx("email", i), plaintext.as_bytes(), Some(ORG))
                    .await
                    .unwrap();
                assert_eq!(
                    *engine.open_field(&ctx("email", i), &v).await.unwrap(),
                    plaintext.as_bytes()
                );
                v
            })
        })
        .collect();
    let mut values = Vec::new();
    for t in tasks {
        values.push(t.await.unwrap());
    }
    // Port calls went through the blocking pool, and the key resolver cached after the first load.
    assert!(s.exec.0.load(Ordering::SeqCst) >= 64);

    // Identical behaviour and bytes: values written by the asynchronous engine open in the
    // blocking engine and vice versa; blind indexes agree.
    let blocking = s.blocking_engine();
    assert_eq!(
        *blocking.open_field(&ctx("email", 7), &values[7]).unwrap(),
        b"user7@example.com"
    );
    let w = blocking
        .protect_field(&ctx("email", 99), b"x@example.com", Some(ORG))
        .unwrap();
    assert_eq!(
        *engine.open_field(&ctx("email", 99), &w).await.unwrap(),
        b"x@example.com"
    );
    assert_eq!(
        engine
            .blind_indexes_for_query("customers", "email", "USER7@example.com ", Some(ORG))
            .await
            .unwrap(),
        blocking
            .blind_indexes_for_query("customers", "email", "user7@example.com", Some(ORG))
            .unwrap()
    );

    // Tampering is detected the same way.
    let mut bad = values[3].clone();
    bad.stored_ciphertext[20] ^= 1;
    assert_eq!(
        engine
            .open_field(&ctx("email", 3), &bad)
            .await
            .unwrap_err()
            .reason(),
        Reason::SignatureInvalid
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_c_and_wire_asynchronously() {
    let s = setup();
    let engine = s.async_engine();
    let alice = "0190f1a2-8a00-7b11-9c22-00000000a11c";
    let v = engine
        .protect_subject_field(&ctx("date_of_birth", 1), b"1990-04-01", alice, Some(ORG))
        .await
        .unwrap();
    assert_eq!(
        *engine
            .open_subject_field(&ctx("date_of_birth", 1), &v, alice)
            .await
            .unwrap(),
        b"1990-04-01"
    );
    assert_eq!(
        *s.blocking_engine_subjects()
            .open_subject_field(&ctx("date_of_birth", 1), &v, alice)
            .unwrap(),
        b"1990-04-01"
    );
    engine.erase_data_subject(Some(ORG), alice).await.unwrap();
    assert_eq!(
        engine
            .open_subject_field(&ctx("date_of_birth", 1), &v, alice)
            .await
            .unwrap_err()
            .reason(),
        Reason::KeyNotFound
    );

    // Internal wire traffic: seal and open, then a replay is rejected.
    let spec = KeySetSpec {
        cipher: "AES-256-CTR".into(),
        kem: None,
        ds_algorithm: "HMAC-SHA512".into(),
        blind_index: None,
        subject_kek: false,
    };
    s.store.provision(&s.chain, &b("events", 1), &spec).unwrap();
    s.store.put_wire_policy(
        Some(ORG),
        None,
        Channel::Webhook,
        WireChannelPolicy {
            direction: WireDirection::Both,
            signer_key_label: "events".into(),
            recipient_key_label: "events".into(),
            replay_window_seconds: 300,
            enabled: true,
        },
    );
    let req = WireSendRequest {
        channel: Channel::Webhook,
        org_id: ORG.into(),
        counterparty_id: None,
        internal_receiver_org_id: None,
        message_id: Some("0190f1a2-7f00-7d66-ae77-000000000001".into()),
        endpoint: Some("POST /internal/events".into()),
        session_id: None,
        stream_id: None,
        sequence: None,
    };
    let json = engine.seal_wire(&req, b"event").await.unwrap();
    let rx = WireReceiveContext {
        channel: Channel::Webhook,
        org_id: ORG.into(),
        endpoint: Some("POST /internal/events".into()),
    };
    assert_eq!(
        *engine.open_wire(&json, &rx).await.unwrap().payload,
        b"event"
    );
    assert_eq!(
        engine.open_wire(&json, &rx).await.unwrap_err().reason(),
        Reason::ReplayDetected
    );
    assert_eq!(
        s.store.current_version(Some(ORG), "events").unwrap(),
        Some(1)
    );
}

impl Setup {
    fn blocking_engine_subjects(&self) -> Engine {
        self.blocking_engine()
            .with_data_subjects(pqc_agility_core::engine::SubjectPorts {
                keys: self.store.clone(),
                wrapper: Arc::new(LocalKeyWrapper::new(self.chain.clone(), self.store.clone())),
            })
    }
}
