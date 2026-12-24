//! Asynchronous storage ports (contracts, Execution Model) and the bridges from blocking ports.
//!
//! The traits mirror the blocking ports in [`crate::engine`] and return boxed futures, so they
//! work with any executor (Tokio, async-std, smol, or none) and stay object-safe (`Arc<dyn …>`).
//! No runtime is started or required by this crate.
//!
//! * [`Inline`] adapts a blocking port by calling it immediately; its futures are always ready.
//!   The blocking [`Engine`](crate::engine::Engine) uses it, so both engine forms run the same
//!   decision steps.
//! * [`Offload`] adapts a blocking port for an asynchronous host by running each call through a
//!   [`BlockingExecutor`] the host supplies (for example, `tokio::task::spawn_blocking`), so
//!   blocking I/O never runs on the event loop.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::crypto_core::FieldContext;
use crate::crypto_core::{Binding, CoreResult};
use crate::engine::BlindIndexKeyRecord;
use crate::engine::{
    Counterparty, CounterpartyRepository, EncryptionKeyRecord, FieldPolicy, FieldPolicyRepository,
    KeyMetadataRepository, ReplayGuardStore, SecretKeyStore, SignatureKeyRecord, StoreError,
    StoreResult, WireChannelPolicy, WireChannelPolicyRepository,
};
use crate::provider::KeyHandle;
use crate::storage::{RecordPk, RotationRow, RotationSource, StorageBinding, StoredValue};
use crate::subject::{DataSubjectKeyRepository, KekBinding, KeyWrapper, WrappedSubjectKey};
use crate::wire::Channel;

/// A port's future.
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = StoreResult<T>> + Send + 'a>>;
/// A future returning the uniform error.
pub type CoreFuture<'a, T> = Pin<Box<dyn Future<Output = CoreResult<T>> + Send + 'a>>;

/// Asynchronous `IKeyMetadataRepository`.
pub trait AsyncKeyMetadataRepository: Send + Sync {
    /// See [`KeyMetadataRepository::current_version`].
    fn current_version<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>>;
    /// See [`KeyMetadataRepository::usable_versions`].
    fn usable_versions<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Vec<u32>>;
    /// See [`KeyMetadataRepository::encryption_key`].
    fn encryption_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>>;
    /// See [`KeyMetadataRepository::signature_key`].
    fn signature_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>>;
    /// See [`KeyMetadataRepository::blind_index_key`].
    fn blind_index_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<BlindIndexKeyRecord>>;
}

/// Asynchronous `ISecretKeyStore`.
pub trait AsyncSecretKeyStore: Send + Sync {
    /// See [`SecretKeyStore::load`].
    fn load<'a>(&'a self, reference: &'a str) -> PortFuture<'a, Zeroizing<Vec<u8>>>;
}

/// Asynchronous field policy repository.
pub trait AsyncFieldPolicyRepository: Send + Sync {
    /// See [`FieldPolicyRepository::find`].
    fn find<'a>(
        &'a self,
        service: &'a str,
        table: &'a str,
        column: &'a str,
    ) -> PortFuture<'a, Option<FieldPolicy>>;
}

/// Asynchronous counterparty repository.
pub trait AsyncCounterpartyRepository: Send + Sync {
    /// See [`CounterpartyRepository::find_by_partner_org`].
    fn find_by_partner_org<'a>(
        &'a self,
        org_id: Option<&'a str>,
        partner_org_id: &'a str,
    ) -> PortFuture<'a, Option<Counterparty>>;
    /// See [`CounterpartyRepository::find`].
    fn find<'a>(&'a self, counterparty_id: &'a str) -> PortFuture<'a, Option<Counterparty>>;
    /// See [`CounterpartyRepository::current_encryption_version`].
    fn current_encryption_version<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>>;
    /// See [`CounterpartyRepository::encryption_key`].
    fn encryption_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>>;
    /// See [`CounterpartyRepository::signature_key`].
    fn signature_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>>;
}

/// Asynchronous wire channel policy repository.
pub trait AsyncWireChannelPolicyRepository: Send + Sync {
    /// See [`WireChannelPolicyRepository::find`].
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        counterparty_id: Option<&'a str>,
        channel: Channel,
    ) -> PortFuture<'a, Option<WireChannelPolicy>>;
}

/// Asynchronous `IReplayGuardStore`.
pub trait AsyncReplayGuardStore: Send + Sync {
    /// See [`ReplayGuardStore::seen`].
    fn seen<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
    ) -> PortFuture<'a, bool>;
    /// See [`ReplayGuardStore::record`].
    fn record<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
        expires_at_ms: u64,
    ) -> PortFuture<'a, bool>;
    /// See [`ReplayGuardStore::last_sequence`].
    fn last_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
    ) -> PortFuture<'a, Option<u64>>;
    /// See [`ReplayGuardStore::advance_sequence`].
    fn advance_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
        sequence: u64,
    ) -> PortFuture<'a, bool>;
}

/// Asynchronous `IDataSubjectKeyRepository`.
pub trait AsyncDataSubjectKeyRepository: Send + Sync {
    /// See [`DataSubjectKeyRepository::find`].
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<WrappedSubjectKey>>;
    /// See [`DataSubjectKeyRepository::find_for_subject`].
    fn find_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>>;
    /// See [`DataSubjectKeyRepository::insert`].
    fn insert<'a>(&'a self, key: &'a WrappedSubjectKey) -> PortFuture<'a, bool>;
    /// See [`DataSubjectKeyRepository::rewrap`].
    #[allow(clippy::too_many_arguments)]
    fn rewrap<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &'a [u8],
    ) -> PortFuture<'a, bool>;
    /// See [`DataSubjectKeyRepository::find_stale`].
    fn find_stale<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
        current_version: u32,
        limit: u32,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>>;
    /// See [`DataSubjectKeyRepository::set_legal_hold`].
    fn set_legal_hold<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        reason: Option<&'a str>,
    ) -> PortFuture<'a, u64>;
    /// See [`DataSubjectKeyRepository::mark_erasure_deferred`].
    fn mark_erasure_deferred<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, u64>;
    /// See [`DataSubjectKeyRepository::delete`].
    fn delete<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: Option<&'a str>,
    ) -> PortFuture<'a, u64>;
    /// See [`DataSubjectKeyRepository::is_tombstoned`].
    fn is_tombstoned<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, bool>;
    /// See [`DataSubjectKeyRepository::tombstone`].
    fn tombstone<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        tombstone_id: &'a str,
    ) -> PortFuture<'a, ()>;
    /// See [`DataSubjectKeyRepository::reinstate`].
    fn reinstate<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, u64>;
}

/// Asynchronous `IKeyWrapper` (KMS adapters implement it natively).
pub trait AsyncKeyWrapper: Send + Sync {
    /// See [`KeyWrapper::algorithm`].
    fn algorithm(&self) -> &str;
    /// See [`KeyWrapper::wrap`].
    fn wrap<'a>(
        &'a self,
        kek: KekBinding<'a>,
        subject_key: &'a KeyHandle,
    ) -> CoreFuture<'a, Vec<u8>>;
    /// See [`KeyWrapper::unwrap`].
    fn unwrap<'a>(
        &'a self,
        kek: KekBinding<'a>,
        wrapped_key: &'a [u8],
        key_algorithm: &'a str,
    ) -> CoreFuture<'a, KeyHandle>;
}

// ----------------------------------------------------------------------------- inline bridge

/// Calls a blocking port immediately (its futures are always ready). Used by the blocking
/// engine; in an asynchronous host prefer [`Offload`] for ports that perform I/O.
#[derive(Debug)]
pub struct Inline<T: ?Sized>(pub Arc<T>);

fn ready<'a, T: Send + 'a>(v: T) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(std::future::ready(v))
}

impl<T: KeyMetadataRepository + ?Sized> AsyncKeyMetadataRepository for Inline<T> {
    fn current_version<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>> {
        ready(self.0.current_version(org_id, key_label))
    }
    fn usable_versions<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Vec<u32>> {
        ready(self.0.usable_versions(org_id, key_label))
    }
    fn encryption_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>> {
        ready(self.0.encryption_key(binding))
    }
    fn signature_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>> {
        ready(self.0.signature_key(binding))
    }
    fn blind_index_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<BlindIndexKeyRecord>> {
        ready(self.0.blind_index_key(binding))
    }
}

impl<T: SecretKeyStore + ?Sized> AsyncSecretKeyStore for Inline<T> {
    fn load<'a>(&'a self, reference: &'a str) -> PortFuture<'a, Zeroizing<Vec<u8>>> {
        ready(self.0.load(reference))
    }
}

impl<T: FieldPolicyRepository + ?Sized> AsyncFieldPolicyRepository for Inline<T> {
    fn find<'a>(
        &'a self,
        service: &'a str,
        table: &'a str,
        column: &'a str,
    ) -> PortFuture<'a, Option<FieldPolicy>> {
        ready(self.0.find(service, table, column))
    }
}

impl<T: CounterpartyRepository + ?Sized> AsyncCounterpartyRepository for Inline<T> {
    fn find_by_partner_org<'a>(
        &'a self,
        org_id: Option<&'a str>,
        partner_org_id: &'a str,
    ) -> PortFuture<'a, Option<Counterparty>> {
        ready(self.0.find_by_partner_org(org_id, partner_org_id))
    }
    fn find<'a>(&'a self, counterparty_id: &'a str) -> PortFuture<'a, Option<Counterparty>> {
        ready(self.0.find(counterparty_id))
    }
    fn current_encryption_version<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>> {
        ready(
            self.0
                .current_encryption_version(counterparty_id, key_label),
        )
    }
    fn encryption_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>> {
        ready(
            self.0
                .encryption_key(counterparty_id, key_label, key_version),
        )
    }
    fn signature_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>> {
        ready(
            self.0
                .signature_key(counterparty_id, key_label, key_version),
        )
    }
}

impl<T: WireChannelPolicyRepository + ?Sized> AsyncWireChannelPolicyRepository for Inline<T> {
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        counterparty_id: Option<&'a str>,
        channel: Channel,
    ) -> PortFuture<'a, Option<WireChannelPolicy>> {
        ready(self.0.find(org_id, counterparty_id, channel))
    }
}

impl<T: ReplayGuardStore + ?Sized> AsyncReplayGuardStore for Inline<T> {
    fn seen<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
    ) -> PortFuture<'a, bool> {
        ready(self.0.seen(sender_org_id, channel, message_id))
    }
    fn record<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
        expires_at_ms: u64,
    ) -> PortFuture<'a, bool> {
        ready(
            self.0
                .record(sender_org_id, channel, message_id, expires_at_ms),
        )
    }
    fn last_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
    ) -> PortFuture<'a, Option<u64>> {
        ready(
            self.0
                .last_sequence(sender_org_id, channel, session_id, stream_id),
        )
    }
    fn advance_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
        sequence: u64,
    ) -> PortFuture<'a, bool> {
        ready(
            self.0
                .advance_sequence(sender_org_id, channel, session_id, stream_id, sequence),
        )
    }
}

impl<T: DataSubjectKeyRepository + ?Sized> AsyncDataSubjectKeyRepository for Inline<T> {
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<WrappedSubjectKey>> {
        ready(self.0.find(org_id, data_subject_id, key_label))
    }
    fn find_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>> {
        ready(self.0.find_for_subject(org_id, data_subject_id))
    }
    fn insert<'a>(&'a self, key: &'a WrappedSubjectKey) -> PortFuture<'a, bool> {
        ready(self.0.insert(key))
    }
    fn rewrap<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &'a [u8],
    ) -> PortFuture<'a, bool> {
        ready(self.0.rewrap(
            org_id,
            data_subject_id,
            key_label,
            expected_version,
            new_version,
            wrapped_key,
        ))
    }
    fn find_stale<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
        current_version: u32,
        limit: u32,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>> {
        ready(self.0.find_stale(org_id, key_label, current_version, limit))
    }
    fn set_legal_hold<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        reason: Option<&'a str>,
    ) -> PortFuture<'a, u64> {
        ready(self.0.set_legal_hold(org_id, data_subject_id, reason))
    }
    fn mark_erasure_deferred<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, u64> {
        ready(self.0.mark_erasure_deferred(org_id, data_subject_id))
    }
    fn delete<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: Option<&'a str>,
    ) -> PortFuture<'a, u64> {
        ready(self.0.delete(org_id, data_subject_id, key_label))
    }
    fn is_tombstoned<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, bool> {
        ready(self.0.is_tombstoned(org_id, data_subject_id, key_label))
    }
    fn tombstone<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        tombstone_id: &'a str,
    ) -> PortFuture<'a, ()> {
        ready(
            self.0
                .tombstone(org_id, data_subject_id, key_label, tombstone_id),
        )
    }
    fn reinstate<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, u64> {
        ready(self.0.reinstate(org_id, data_subject_id, key_label))
    }
}

impl<T: KeyWrapper + ?Sized> AsyncKeyWrapper for Inline<T> {
    fn algorithm(&self) -> &str {
        self.0.algorithm()
    }
    fn wrap<'a>(
        &'a self,
        kek: KekBinding<'a>,
        subject_key: &'a KeyHandle,
    ) -> CoreFuture<'a, Vec<u8>> {
        ready(self.0.wrap(&kek, subject_key))
    }
    fn unwrap<'a>(
        &'a self,
        kek: KekBinding<'a>,
        wrapped_key: &'a [u8],
        key_algorithm: &'a str,
    ) -> CoreFuture<'a, KeyHandle> {
        ready(self.0.unwrap(&kek, wrapped_key, key_algorithm))
    }
}

// ----------------------------------------------------------------------------- offload bridge

/// Runs blocking work where blocking is allowed, supplied by an asynchronous host. With Tokio:
///
/// ```text
/// struct TokioBlocking;
/// impl BlockingExecutor for TokioBlocking {
///     fn run(&self, job: Box<dyn FnOnce() + Send>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
///         let handle = tokio::task::spawn_blocking(job);
///         Box::pin(async move { let _ = handle.await; })
///     }
/// }
/// ```
pub trait BlockingExecutor: Send + Sync {
    /// Runs `job` on a thread that may block; the future completes when the job has finished (or
    /// was abandoned, which the bridge reports as a store error).
    fn run(
        &self,
        job: Box<dyn FnOnce() + Send + 'static>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
}

/// Adapts a blocking port for an asynchronous host: every call runs through the host's
/// [`BlockingExecutor`], so blocking database or network I/O never occupies the event loop.
pub struct Offload<T: ?Sized> {
    inner: Arc<T>,
    executor: Arc<dyn BlockingExecutor>,
}

impl<T: ?Sized> std::fmt::Debug for Offload<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Offload")
    }
}

impl<T: ?Sized + Send + Sync + 'static> Offload<T> {
    /// Wraps a blocking port.
    pub fn new(inner: Arc<T>, executor: Arc<dyn BlockingExecutor>) -> Self {
        Self { inner, executor }
    }

    fn run<R: Send + 'static>(
        &self,
        job: impl FnOnce(&T) -> StoreResult<R> + Send + 'static,
    ) -> PortFuture<'static, R> {
        let inner = self.inner.clone();
        let slot: Arc<Mutex<Option<StoreResult<R>>>> = Arc::new(Mutex::new(None));
        let out = slot.clone();
        let done = self.executor.run(Box::new(move || {
            let result = job(&inner);
            *out.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        }));
        Box::pin(async move {
            done.await;
            let result = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
            result.unwrap_or_else(|| Err(StoreError::unavailable("blocking task did not complete")))
        })
    }
}

fn own(s: Option<&str>) -> Option<String> {
    s.map(str::to_owned)
}

impl<T: KeyMetadataRepository + ?Sized + 'static> AsyncKeyMetadataRepository for Offload<T> {
    fn current_version<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>> {
        let (o, l) = (own(org_id), key_label.to_owned());
        self.run(move |s| s.current_version(o.as_deref(), &l))
    }
    fn usable_versions<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
    ) -> PortFuture<'a, Vec<u32>> {
        let (o, l) = (own(org_id), key_label.to_owned());
        self.run(move |s| s.usable_versions(o.as_deref(), &l))
    }
    fn encryption_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>> {
        let b = binding.clone();
        self.run(move |s| s.encryption_key(&b))
    }
    fn signature_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>> {
        let b = binding.clone();
        self.run(move |s| s.signature_key(&b))
    }
    fn blind_index_key<'a>(
        &'a self,
        binding: &'a Binding,
    ) -> PortFuture<'a, Option<BlindIndexKeyRecord>> {
        let b = binding.clone();
        self.run(move |s| s.blind_index_key(&b))
    }
}

impl<T: SecretKeyStore + ?Sized + 'static> AsyncSecretKeyStore for Offload<T> {
    fn load<'a>(&'a self, reference: &'a str) -> PortFuture<'a, Zeroizing<Vec<u8>>> {
        let r = reference.to_owned();
        self.run(move |s| s.load(&r))
    }
}

impl<T: FieldPolicyRepository + ?Sized + 'static> AsyncFieldPolicyRepository for Offload<T> {
    fn find<'a>(
        &'a self,
        service: &'a str,
        table: &'a str,
        column: &'a str,
    ) -> PortFuture<'a, Option<FieldPolicy>> {
        let (a, b, c) = (service.to_owned(), table.to_owned(), column.to_owned());
        self.run(move |s| s.find(&a, &b, &c))
    }
}

impl<T: CounterpartyRepository + ?Sized + 'static> AsyncCounterpartyRepository for Offload<T> {
    fn find_by_partner_org<'a>(
        &'a self,
        org_id: Option<&'a str>,
        partner_org_id: &'a str,
    ) -> PortFuture<'a, Option<Counterparty>> {
        let (o, p) = (own(org_id), partner_org_id.to_owned());
        self.run(move |s| s.find_by_partner_org(o.as_deref(), &p))
    }
    fn find<'a>(&'a self, counterparty_id: &'a str) -> PortFuture<'a, Option<Counterparty>> {
        let c = counterparty_id.to_owned();
        self.run(move |s| s.find(&c))
    }
    fn current_encryption_version<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<u32>> {
        let (c, l) = (counterparty_id.to_owned(), key_label.to_owned());
        self.run(move |s| s.current_encryption_version(&c, &l))
    }
    fn encryption_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<EncryptionKeyRecord>> {
        let (c, l) = (counterparty_id.to_owned(), key_label.to_owned());
        self.run(move |s| s.encryption_key(&c, &l, key_version))
    }
    fn signature_key<'a>(
        &'a self,
        counterparty_id: &'a str,
        key_label: &'a str,
        key_version: u32,
    ) -> PortFuture<'a, Option<SignatureKeyRecord>> {
        let (c, l) = (counterparty_id.to_owned(), key_label.to_owned());
        self.run(move |s| s.signature_key(&c, &l, key_version))
    }
}

impl<T: WireChannelPolicyRepository + ?Sized + 'static> AsyncWireChannelPolicyRepository
    for Offload<T>
{
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        counterparty_id: Option<&'a str>,
        channel: Channel,
    ) -> PortFuture<'a, Option<WireChannelPolicy>> {
        let (o, c) = (own(org_id), own(counterparty_id));
        self.run(move |s| s.find(o.as_deref(), c.as_deref(), channel))
    }
}

impl<T: ReplayGuardStore + ?Sized + 'static> AsyncReplayGuardStore for Offload<T> {
    fn seen<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
    ) -> PortFuture<'a, bool> {
        let (o, m) = (sender_org_id.to_owned(), message_id.to_owned());
        self.run(move |s| s.seen(&o, channel, &m))
    }
    fn record<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        message_id: &'a str,
        expires_at_ms: u64,
    ) -> PortFuture<'a, bool> {
        let (o, m) = (sender_org_id.to_owned(), message_id.to_owned());
        self.run(move |s| s.record(&o, channel, &m, expires_at_ms))
    }
    fn last_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
    ) -> PortFuture<'a, Option<u64>> {
        let (o, x) = (sender_org_id.to_owned(), session_id.to_owned());
        self.run(move |s| s.last_sequence(&o, channel, &x, stream_id))
    }
    fn advance_sequence<'a>(
        &'a self,
        sender_org_id: &'a str,
        channel: Channel,
        session_id: &'a str,
        stream_id: u64,
        sequence: u64,
    ) -> PortFuture<'a, bool> {
        let (o, x) = (sender_org_id.to_owned(), session_id.to_owned());
        self.run(move |s| s.advance_sequence(&o, channel, &x, stream_id, sequence))
    }
}

impl<T: DataSubjectKeyRepository + ?Sized + 'static> AsyncDataSubjectKeyRepository for Offload<T> {
    fn find<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, Option<WrappedSubjectKey>> {
        let (o, d, l) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        );
        self.run(move |s| s.find(o.as_deref(), &d, &l))
    }
    fn find_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>> {
        let (o, d) = (own(org_id), data_subject_id.to_owned());
        self.run(move |s| s.find_for_subject(o.as_deref(), &d))
    }
    fn insert<'a>(&'a self, key: &'a WrappedSubjectKey) -> PortFuture<'a, bool> {
        let k = key.clone();
        self.run(move |s| s.insert(&k))
    }
    fn rewrap<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &'a [u8],
    ) -> PortFuture<'a, bool> {
        let (o, d, l, w) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_label.to_owned(),
            wrapped_key.to_vec(),
        );
        self.run(move |s| s.rewrap(o.as_deref(), &d, &l, expected_version, new_version, &w))
    }
    fn find_stale<'a>(
        &'a self,
        org_id: Option<&'a str>,
        key_label: &'a str,
        current_version: u32,
        limit: u32,
    ) -> PortFuture<'a, Vec<WrappedSubjectKey>> {
        let (o, l) = (own(org_id), key_label.to_owned());
        self.run(move |s| s.find_stale(o.as_deref(), &l, current_version, limit))
    }
    fn set_legal_hold<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        reason: Option<&'a str>,
    ) -> PortFuture<'a, u64> {
        let (o, d, r) = (own(org_id), data_subject_id.to_owned(), own(reason));
        self.run(move |s| s.set_legal_hold(o.as_deref(), &d, r.as_deref()))
    }
    fn mark_erasure_deferred<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
    ) -> PortFuture<'a, u64> {
        let (o, d) = (own(org_id), data_subject_id.to_owned());
        self.run(move |s| s.mark_erasure_deferred(o.as_deref(), &d))
    }
    fn delete<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: Option<&'a str>,
    ) -> PortFuture<'a, u64> {
        let (o, d, l) = (own(org_id), data_subject_id.to_owned(), own(key_label));
        self.run(move |s| s.delete(o.as_deref(), &d, l.as_deref()))
    }
    fn is_tombstoned<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, bool> {
        let (o, d, l) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        );
        self.run(move |s| s.is_tombstoned(o.as_deref(), &d, &l))
    }
    fn tombstone<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
        tombstone_id: &'a str,
    ) -> PortFuture<'a, ()> {
        let (o, d, l, t) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_label.to_owned(),
            tombstone_id.to_owned(),
        );
        self.run(move |s| s.tombstone(o.as_deref(), &d, &l, &t))
    }
    fn reinstate<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_label: &'a str,
    ) -> PortFuture<'a, u64> {
        let (o, d, l) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_label.to_owned(),
        );
        self.run(move |s| s.reinstate(o.as_deref(), &d, &l))
    }
}

/// Drives a future that is ready on its first poll (the blocking engine over [`Inline`] ports).
/// A future that is not ready fails closed instead of blocking or spinning.
pub(crate) fn block_on<T>(future: impl Future<Output = CoreResult<T>>) -> CoreResult<T> {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => {
            crate::crypto_core::fail(crate::crypto_core::Reason::StoreUnavailable)
        }
    }
}

// ----------------------------------------------------------------------------- storage binding

/// Asynchronous `IStorageBindingAdapter`.
pub trait AsyncStorageBinding: Send + Sync {
    /// See [`StorageBinding::write`].
    fn write<'a>(
        &'a self,
        ctx: &'a FieldContext,
        value: &'a StoredValue,
        data_subject_id: Option<&'a str>,
    ) -> PortFuture<'a, ()>;
    /// See [`StorageBinding::read`].
    fn read<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, Option<StoredValue>>;
    /// See [`StorageBinding::delete`].
    fn delete<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, u64>;
    /// See [`StorageBinding::find_by_blind_index`].
    fn find_by_blind_index<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        blind_indexes: &'a [String],
    ) -> PortFuture<'a, Vec<RecordPk>>;
    /// See [`StorageBinding::clear_blind_indexes_for_subject`].
    fn clear_blind_indexes_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_labels: Option<&'a [String]>,
    ) -> PortFuture<'a, u64>;
}

impl<T: StorageBinding + ?Sized> AsyncStorageBinding for Inline<T> {
    fn write<'a>(
        &'a self,
        ctx: &'a FieldContext,
        value: &'a StoredValue,
        data_subject_id: Option<&'a str>,
    ) -> PortFuture<'a, ()> {
        ready(self.0.write(ctx, value, data_subject_id))
    }
    fn read<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, Option<StoredValue>> {
        ready(self.0.read(ctx))
    }
    fn delete<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, u64> {
        ready(self.0.delete(ctx))
    }
    fn find_by_blind_index<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        blind_indexes: &'a [String],
    ) -> PortFuture<'a, Vec<RecordPk>> {
        ready(self.0.find_by_blind_index(table, column, blind_indexes))
    }
    fn clear_blind_indexes_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_labels: Option<&'a [String]>,
    ) -> PortFuture<'a, u64> {
        ready(
            self.0
                .clear_blind_indexes_for_subject(org_id, data_subject_id, key_labels),
        )
    }
}

impl<T: StorageBinding + ?Sized + 'static> AsyncStorageBinding for Offload<T> {
    fn write<'a>(
        &'a self,
        ctx: &'a FieldContext,
        value: &'a StoredValue,
        data_subject_id: Option<&'a str>,
    ) -> PortFuture<'a, ()> {
        let (c, v, d) = (ctx.clone(), value.clone(), own(data_subject_id));
        self.run(move |s| s.write(&c, &v, d.as_deref()))
    }
    fn read<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, Option<StoredValue>> {
        let c = ctx.clone();
        self.run(move |s| s.read(&c))
    }
    fn delete<'a>(&'a self, ctx: &'a FieldContext) -> PortFuture<'a, u64> {
        let c = ctx.clone();
        self.run(move |s| s.delete(&c))
    }
    fn find_by_blind_index<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        blind_indexes: &'a [String],
    ) -> PortFuture<'a, Vec<RecordPk>> {
        let (t, c, b) = (table.to_owned(), column.to_owned(), blind_indexes.to_vec());
        self.run(move |s| s.find_by_blind_index(&t, &c, &b))
    }
    fn clear_blind_indexes_for_subject<'a>(
        &'a self,
        org_id: Option<&'a str>,
        data_subject_id: &'a str,
        key_labels: Option<&'a [String]>,
    ) -> PortFuture<'a, u64> {
        let (o, d, l) = (
            own(org_id),
            data_subject_id.to_owned(),
            key_labels.map(<[String]>::to_vec),
        );
        self.run(move |s| s.clear_blind_indexes_for_subject(o.as_deref(), &d, l.as_deref()))
    }
}

/// Asynchronous rotation read side.
pub trait AsyncRotationSource: Send + Sync {
    /// See [`RotationSource::scan_for_rotation`].
    #[allow(clippy::too_many_arguments)]
    fn scan_for_rotation<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        org_id: Option<&'a str>,
        key_label: &'a str,
        below_version: u32,
        after: Option<&'a [String]>,
        limit: u32,
    ) -> PortFuture<'a, Vec<RotationRow>>;
}

impl<T: RotationSource + ?Sized> AsyncRotationSource for Inline<T> {
    fn scan_for_rotation<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        org_id: Option<&'a str>,
        key_label: &'a str,
        below_version: u32,
        after: Option<&'a [String]>,
        limit: u32,
    ) -> PortFuture<'a, Vec<RotationRow>> {
        ready(self.0.scan_for_rotation(
            table,
            column,
            org_id,
            key_label,
            below_version,
            after,
            limit,
        ))
    }
}

impl<T: RotationSource + ?Sized + 'static> AsyncRotationSource for Offload<T> {
    fn scan_for_rotation<'a>(
        &'a self,
        table: &'a str,
        column: &'a str,
        org_id: Option<&'a str>,
        key_label: &'a str,
        below_version: u32,
        after: Option<&'a [String]>,
        limit: u32,
    ) -> PortFuture<'a, Vec<RotationRow>> {
        let (t, c, o, l, a) = (
            table.to_owned(),
            column.to_owned(),
            own(org_id),
            key_label.to_owned(),
            after.map(<[String]>::to_vec),
        );
        self.run(move |s| {
            s.scan_for_rotation(&t, &c, o.as_deref(), &l, below_version, a.as_deref(), limit)
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use crate::crypto_core::{CoreResult, Reason};

    #[test]
    fn block_on_fails_closed_on_a_pending_future() {
        let pending = std::future::pending::<CoreResult<u8>>();
        assert_eq!(
            super::block_on(pending).unwrap_err().reason(),
            Reason::StoreUnavailable
        );
        assert_eq!(
            super::block_on(std::future::ready(Ok::<u8, _>(7))).unwrap(),
            7
        );
    }
}
