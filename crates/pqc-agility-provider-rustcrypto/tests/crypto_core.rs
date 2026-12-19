//! Tests for the sans-I/O core (`pqc_agility_core::crypto_core`) over a two-provider chain:
//! aws-lc-rs (wrapped in a spy that counts decryptions and decapsulations) followed by RustCrypto.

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
use std::sync::atomic::{AtomicUsize, Ordering};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::composite;
use pqc_agility_core::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CryptoCore, CryptoError, EncryptionKey,
    EncryptionMode, FieldContext, KeyStatus, LogContext, ProtectedValue, Reason, ResolvedFieldKeys,
};
use pqc_agility_core::hybrid;
use pqc_agility_core::provider::{
    CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle, ProviderInfo,
    ProviderResult,
};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use zeroize::Zeroizing;

// ----------------------------------------------------------------------------- spy provider

struct Spy {
    inner: AwsLcProvider,
    decrypts: Arc<AtomicUsize>,
    decapsulations: Arc<AtomicUsize>,
}

impl CryptoProvider for Spy {
    fn info(&self) -> ProviderInfo {
        self.inner.info()
    }
    fn supports(&self, a: &str) -> bool {
        self.inner.supports(a)
    }
    fn supports_signature_context(&self, a: &str) -> bool {
        self.inner.supports_signature_context(a)
    }
    fn random_bytes(&self, n: usize) -> ProviderResult<Vec<u8>> {
        self.inner.random_bytes(n)
    }
    fn generate_key(&self, a: &str) -> ProviderResult<GeneratedKey> {
        self.inner.generate_key(a)
    }
    fn import_key(&self, a: &str, m: &[u8]) -> ProviderResult<KeyHandle> {
        self.inner.import_key(a, m)
    }
    fn export_key(&self, k: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>> {
        self.inner.export_key(k)
    }
    fn encrypt(&self, a: &str, k: &KeyHandle, iv: &[u8], p: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.encrypt(a, k, iv, p)
    }
    fn decrypt(
        &self,
        a: &str,
        k: &KeyHandle,
        iv: &[u8],
        c: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        self.decrypts.fetch_add(1, Ordering::SeqCst);
        self.inner.decrypt(a, k, iv, c)
    }
    fn mac(&self, a: &str, k: &KeyHandle, d: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.mac(a, k, d)
    }
    fn mac_verify(&self, a: &str, k: &KeyHandle, d: &[u8], t: &[u8]) -> ProviderResult<bool> {
        self.inner.mac_verify(a, k, d, t)
    }
    fn hash(&self, a: &str) -> ProviderResult<Box<dyn IncrementalHash>> {
        self.inner.hash(a)
    }
    fn hkdf(
        &self,
        a: &str,
        ikm: &[&KeyHandle],
        s: &[u8],
        i: &[u8],
        o: &str,
        l: usize,
    ) -> ProviderResult<KeyHandle> {
        self.inner.hkdf(a, ikm, s, i, o, l)
    }
    fn wrap_key(&self, a: &str, kek: &KeyHandle, k: &KeyHandle) -> ProviderResult<Vec<u8>> {
        self.inner.wrap_key(a, kek, k)
    }
    fn unwrap_key(
        &self,
        a: &str,
        kek: &KeyHandle,
        w: &[u8],
        ka: &str,
    ) -> ProviderResult<KeyHandle> {
        self.inner.unwrap_key(a, kek, w, ka)
    }
    fn kem_encapsulate(&self, a: &str, pk: &[u8]) -> ProviderResult<Encapsulation> {
        self.inner.kem_encapsulate(a, pk)
    }
    fn kem_decapsulate(&self, a: &str, sk: &KeyHandle, ct: &[u8]) -> ProviderResult<KeyHandle> {
        self.decapsulations.fetch_add(1, Ordering::SeqCst);
        self.inner.kem_decapsulate(a, sk, ct)
    }
    fn sign(&self, a: &str, sk: &KeyHandle, m: &[u8], c: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.sign(a, sk, m, c)
    }
    fn verify(&self, a: &str, pk: &[u8], m: &[u8], s: &[u8], c: &[u8]) -> ProviderResult<bool> {
        self.inner.verify(a, pk, m, s, c)
    }
}

struct Fixture {
    core: CryptoCore,
    aws: Arc<Spy>,
    rc: Arc<RustCryptoProvider>,
    decrypts: Arc<AtomicUsize>,
    decapsulations: Arc<AtomicUsize>,
}

impl Fixture {
    fn new() -> Self {
        let (decrypts, decapsulations) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let aws = Arc::new(Spy {
            inner: AwsLcProvider::new().unwrap(),
            decrypts: decrypts.clone(),
            decapsulations: decapsulations.clone(),
        });
        let rc = Arc::new(RustCryptoProvider::new());
        let chain = ProviderChain::new(vec![aws.clone(), rc.clone()], false);
        Self {
            core: CryptoCore::new(Arc::new(chain)),
            aws,
            rc,
            decrypts,
            decapsulations,
        }
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.decrypts.load(Ordering::SeqCst),
            self.decapsulations.load(Ordering::SeqCst),
        )
    }

    /// Generates the encryption, authentication, and blind-index keys of one key version,
    /// each from the first provider in the chain that supports it.
    fn keys(
        &self,
        version: u32,
        auth_alg: &str,
        kem: Option<&str>,
    ) -> (ResolvedFieldKeys, ResolvedFieldKeys) {
        let binding = Binding {
            org_id: Some(ORG.into()),
            key_label: "customer-pii".into(),
            key_version: version,
        };
        let (writer_mode, reader_mode) = match kem {
            None => {
                let k = self.aws.generate_key("AES-256-CTR").unwrap().handle;
                let raw = self.aws.export_key(&k).unwrap();
                let k2 = self.aws.import_key("AES-256-CTR", &raw).unwrap();
                (EncryptionMode::Symmetric(k), EncryptionMode::Symmetric(k2))
            }
            Some(alg) => {
                let g = if alg == hybrid::X25519_MLKEM768 {
                    hybrid::generate(self.aws.as_ref(), self.aws.as_ref()).unwrap()
                } else {
                    self.aws.generate_key(alg).unwrap()
                };
                (
                    // The writer holds only the public key.
                    EncryptionMode::Kem {
                        algorithm: alg.into(),
                        public_key: g.public.clone(),
                        private_key: None,
                    },
                    EncryptionMode::Kem {
                        algorithm: alg.into(),
                        public_key: g.public,
                        private_key: Some(g.handle),
                    },
                )
            }
        };
        let auth = |b: &Binding| -> AuthenticationKey {
            let (secret, public_key) = if auth_alg.starts_with("HMAC-") {
                let k = self.aws.generate_key(auth_alg).unwrap().handle;
                (Some(k), None)
            } else if composite::combination(auth_alg).is_some() {
                let g = composite::generate(auth_alg, self.aws.as_ref(), self.rc.as_ref()).unwrap();
                (Some(g.handle), Some(g.public))
            } else {
                let p: &dyn CryptoProvider = if self.aws.supports(auth_alg) {
                    self.aws.as_ref()
                } else {
                    self.rc.as_ref()
                };
                let g = p.generate_key(auth_alg).unwrap();
                (Some(g.handle), Some(g.public))
            };
            AuthenticationKey {
                binding: b.clone(),
                status: KeyStatus::Active,
                algorithm: auth_alg.into(),
                secret,
                public_key,
            }
        };
        // MAC keys are shared secrets: the reader needs the same key, so one AuthenticationKey is built
        // and its secret re-imported for the reader.
        let writer_auth = auth(&binding);
        let reader_auth = AuthenticationKey {
            binding: binding.clone(),
            status: KeyStatus::Active,
            algorithm: auth_alg.into(),
            secret: writer_auth.secret.as_ref().map(|s| {
                let owner: &dyn CryptoProvider = if s.provider() == "rustcrypto" {
                    self.rc.as_ref()
                } else {
                    self.aws.as_ref()
                };
                if s.provider() == hybrid::CORE_PROVIDER {
                    let raw = composite::export(auth_alg, self.aws.as_ref(), self.rc.as_ref(), s)
                        .unwrap();
                    composite::import(auth_alg, self.aws.as_ref(), self.rc.as_ref(), &raw).unwrap()
                } else {
                    owner
                        .import_key(s.algorithm(), &owner.export_key(s).unwrap())
                        .unwrap()
                }
            }),
            public_key: writer_auth.public_key.clone(),
        };
        let bi = self.aws.generate_key("HMAC-SHA512").unwrap().handle;
        let bi_raw = self.aws.export_key(&bi).unwrap();
        let bi_key = |k: KeyHandle| BlindIndexKey {
            binding: binding.clone(),
            status: KeyStatus::Active,
            algorithm: "HMAC-SHA512".into(),
            key: k,
        };
        let writer = ResolvedFieldKeys {
            encryption: EncryptionKey {
                binding: binding.clone(),
                status: KeyStatus::Active,
                cipher: "AES-256-CTR".into(),
                mode: writer_mode,
            },
            authentication: writer_auth,
            blind_index: vec![bi_key(bi)],
        };
        let reader = ResolvedFieldKeys {
            encryption: EncryptionKey {
                binding: binding.clone(),
                status: KeyStatus::Active,
                cipher: "AES-256-CTR".into(),
                mode: reader_mode,
            },
            authentication: reader_auth,
            blind_index: vec![bi_key(self.aws.import_key("HMAC-SHA512", &bi_raw).unwrap())],
        };
        (writer, reader)
    }
}

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ROW: &str = "0190f1a2-7c00-7a11-9b22-0123456789ab";

fn ctx() -> FieldContext {
    FieldContext {
        table: "customers".into(),
        column: "email".into(),
        record_pk: vec![ROW.into()],
        row_version: Some(7),
    }
}

fn reason<T: std::fmt::Debug>(r: Result<T, CryptoError>) -> Reason {
    r.expect_err("operation must fail").reason()
}

/// Alterations of a stored value or its context; every one must fail before any decryption.
fn tampered(
    v: &ProtectedValue,
    c: &FieldContext,
) -> Vec<(&'static str, ProtectedValue, FieldContext)> {
    let mut out = Vec::new();
    let mut add = |name, fv: &dyn Fn(&mut ProtectedValue), fc: &dyn Fn(&mut FieldContext)| {
        let (mut v2, mut c2) = (v.clone(), c.clone());
        fv(&mut v2);
        fc(&mut c2);
        out.push((name, v2, c2));
    };
    let none_v = |_: &mut ProtectedValue| {};
    let none_c = |_: &mut FieldContext| {};
    add(
        "ciphertext flip",
        &|v| {
            let n = v.stored_ciphertext.len() - 1;
            v.stored_ciphertext[n] ^= 1
        },
        &none_c,
    );
    add(
        "first byte flip (IV or KEM ciphertext)",
        &|v| v.stored_ciphertext[0] ^= 1,
        &none_c,
    );
    add("signature flip", &|v| v.signature[0] ^= 1, &none_c);
    add(
        "signature truncated",
        &|v| {
            v.signature.pop();
        },
        &none_c,
    );
    add(
        "value truncated below IV",
        &|v| v.stored_ciphertext.truncate(4),
        &none_c,
    );
    add("other row", &none_v, &|c| {
        c.record_pk = vec!["0190f1a2-7c00-7a11-9b22-0123456789ac".into()]
    });
    add("other column", &none_v, &|c| c.column = "phone".into());
    add("other table", &none_v, &|c| c.table = "suppliers".into());
    add("older row version", &none_v, &|c| c.row_version = Some(6));
    add("row version dropped", &none_v, &|c| c.row_version = None);
    out
}

fn round_trip_and_tamper(auth_alg: &str, kem: Option<&str>) {
    let f = Fixture::new();
    let (writer, reader) = f.keys(3, auth_alg, kem);
    let c = ctx();
    let v = f
        .core
        .protect_field(&writer, &c, b"alice@example.com", Some("alice@example.com"))
        .unwrap();
    assert_eq!(
        *f.core.open_field(&reader, &c, &v).unwrap(),
        b"alice@example.com",
        "{auth_alg} {kem:?}"
    );
    let before = f.counts();
    for (what, v2, c2) in tampered(&v, &c) {
        assert!(
            f.core.open_field(&reader, &c2, &v2).is_err(),
            "{auth_alg} {kem:?}: {what}"
        );
        assert_eq!(
            f.counts(),
            before,
            "{auth_alg} {kem:?}: decrypted or decapsulated after '{what}'"
        );
    }
    // Blind index: deterministic, independent of the row, and the same through the query path.
    let bi = v.blind_index.clone().unwrap();
    let other_row = FieldContext {
        record_pk: vec!["0190f1a2-7c00-7a11-9b22-0123456789ff".into()],
        ..c.clone()
    };
    let again = f
        .core
        .protect_field(
            &writer,
            &other_row,
            b"alice@example.com",
            Some("alice@example.com"),
        )
        .unwrap();
    assert_eq!(
        again.blind_index.as_ref(),
        Some(&bi),
        "same value in another row, same blind index"
    );
    assert_ne!(
        again.stored_ciphertext, v.stored_ciphertext,
        "fresh IV (or KEM ciphertext) per value"
    );
    let q = f
        .core
        .blind_indexes(
            &reader.blind_index,
            "customers",
            "email",
            "alice@example.com",
        )
        .unwrap();
    assert_eq!(q, vec![bi]);
}

#[test]
fn mode_a_hmac() {
    round_trip_and_tamper("HMAC-SHA512", None);
}

#[test]
fn mode_a_ml_dsa_65() {
    round_trip_and_tamper("ML-DSA-65", None);
}

#[test]
fn mode_a_slh_dsa_from_the_second_provider() {
    round_trip_and_tamper("SLH-DSA-SHA2-128s", None);
}

#[test]
fn mode_a_composite_across_providers() {
    round_trip_and_tamper(composite::MLDSA87_ED448_SHAKE256, None);
}

#[test]
fn mode_b_ml_kem_768() {
    round_trip_and_tamper("ML-DSA-65", Some("ML-KEM-768"));
}

#[test]
fn mode_b_hybrid() {
    round_trip_and_tamper("ML-DSA-65", Some(hybrid::X25519_MLKEM768));
}

#[test]
fn mode_b_writer_cannot_read() {
    let f = Fixture::new();
    let (writer, _) = f.keys(1, "ML-DSA-65", Some("ML-KEM-768"));
    let v = f
        .core
        .protect_field(&writer, &ctx(), b"secret", None)
        .unwrap();
    assert_eq!(
        reason(f.core.open_field(&writer, &ctx(), &v)),
        Reason::AlgorithmMismatch
    );
}

#[test]
fn key_status_rules() {
    let f = Fixture::new();
    let (mut writer, mut reader) = f.keys(1, "HMAC-SHA512", None);
    let v = f
        .core
        .protect_field(&writer, &ctx(), b"value", None)
        .unwrap();
    // After rotation the old version is verify_decrypt_only: it still opens but cannot write.
    reader.encryption.status = KeyStatus::VerifyDecryptOnly;
    reader.authentication.status = KeyStatus::VerifyDecryptOnly;
    assert_eq!(*f.core.open_field(&reader, &ctx(), &v).unwrap(), b"value");
    writer.encryption.status = KeyStatus::VerifyDecryptOnly;
    assert_eq!(
        reason(f.core.protect_field(&writer, &ctx(), b"value", None)),
        Reason::KeyStatusNotUsable
    );
    for s in [
        KeyStatus::Disabled,
        KeyStatus::CompromisedRevoked,
        KeyStatus::Destroyed,
    ] {
        reader.authentication.status = s;
        assert_eq!(
            reason(f.core.open_field(&reader, &ctx(), &v)),
            Reason::KeyStatusNotUsable
        );
    }
}

#[test]
fn bindings_are_lock_step_and_must_match() {
    let f = Fixture::new();
    let (writer, _) = f.keys(3, "HMAC-SHA512", None);
    let v = f
        .core
        .protect_field(&writer, &ctx(), b"value", None)
        .unwrap();
    // Keys of another version cannot open the value.
    let (_, other) = f.keys(4, "HMAC-SHA512", None);
    assert_eq!(
        reason(f.core.open_field(&other, &ctx(), &v)),
        Reason::BindingMismatch
    );
    // A value relabelled to the reader's version still fails (the binding is signed).
    let mut relabelled = v.clone();
    relabelled.binding.key_version = 4;
    assert!(f.core.open_field(&other, &ctx(), &relabelled).is_err());
    // Encryption and authentication keys of different versions cannot write.
    let (mut mixed, _) = f.keys(5, "HMAC-SHA512", None);
    mixed.authentication.binding.key_version = 6;
    assert_eq!(
        reason(f.core.protect_field(&mixed, &ctx(), b"value", None)),
        Reason::BindingMismatch
    );
}

#[test]
fn log_fields() {
    let f = Fixture::new();
    let (writer, reader) = f.keys(1, "ML-DSA-65", None);
    let lc = LogContext {
        log_stream: "payments".into(),
        field_name: "card_holder".into(),
        log_event_id: "0190f1a2-7d00-7a11-9b22-0123456789ab".into(),
    };
    let v = f.core.protect_log_field(&writer, &lc, b"A. Kumar").unwrap();
    assert_eq!(
        *f.core.open_log_field(&reader, &lc, &v).unwrap(),
        b"A. Kumar"
    );
    let before = f.counts();
    let moved = LogContext {
        log_event_id: "0190f1a2-7d00-7a11-9b22-0123456789ac".into(),
        ..lc.clone()
    };
    assert_eq!(
        reason(f.core.open_log_field(&reader, &moved, &v)),
        Reason::SignatureInvalid
    );
    let other_field = LogContext {
        field_name: "pan".into(),
        ..lc
    };
    assert_eq!(
        reason(f.core.open_log_field(&reader, &other_field, &v)),
        Reason::SignatureInvalid
    );
    assert_eq!(f.counts(), before);
}

#[test]
fn errors_are_uniform() {
    let f = Fixture::new();
    let (writer, reader) = f.keys(1, "HMAC-SHA512", None);
    let mut v = f
        .core
        .protect_field(&writer, &ctx(), b"value", None)
        .unwrap();
    v.signature[0] ^= 1;
    let e = f.core.open_field(&reader, &ctx(), &v).unwrap_err();
    assert_eq!(e.reason(), Reason::MacInvalid);
    assert_eq!(e.to_string(), "CRYPTO_OPERATION_FAILED");
    v.stored_ciphertext.truncate(3);
    assert_eq!(
        f.core
            .open_field(&reader, &ctx(), &v)
            .unwrap_err()
            .to_string(),
        "CRYPTO_OPERATION_FAILED"
    );
}

// ----------------------------------------------------------------------------- wire envelopes

mod wire_tests {
    use super::*;
    use pqc_agility_core::crypto_core::{ResolvedWireKeys, WireOpenContext};
    use pqc_agility_core::wire::{self, Channel, WireEnvelope, WireHeader};

    const SENDER: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
    const RECEIVER: &str = "0190f1a2-7e00-7c44-9d55-0123456789ab";
    const NOW: u64 = 1_765_000_000_000;

    fn binding(org: &str, label: &str, version: u32) -> Binding {
        Binding {
            org_id: Some(org.into()),
            key_label: label.into(),
            key_version: version,
        }
    }

    /// (sealing keys, opening keys). The receiver holds only the sender's public key when the
    /// sender signs; a MAC key is shared.
    fn wire_keys(
        f: &Fixture,
        signer_alg: &str,
        kem: Option<&str>,
    ) -> (ResolvedWireKeys, ResolvedWireKeys) {
        let (w, mut r) = f.keys(1, signer_alg, kem);
        let (signer, recipient) = (
            binding(SENDER, "acme-sig", 2),
            binding(RECEIVER, "acme-enc", 5),
        );
        if !signer_alg.starts_with("HMAC-") {
            r.authentication.secret = None;
        }
        let rebind = |mut k: ResolvedFieldKeys| {
            k.authentication.binding = signer.clone();
            k.encryption.binding = recipient.clone();
            ResolvedWireKeys {
                signer: k.authentication,
                recipient: k.encryption,
            }
        };
        (rebind(w), rebind(r))
    }

    fn header(channel: Channel) -> WireHeader {
        let (message_id, endpoint, session_id, stream_id, sequence) = match channel {
            Channel::B2b | Channel::Webhook => (
                Some("0190f1a2-7f00-7d66-ae77-0123456789ab".to_owned()),
                Some("POST /v1/payments?mode=sync".to_owned()),
                None,
                None,
                None,
            ),
            Channel::Ws => (None, None, Some("sess-42".to_owned()), None, Some(7)),
            Channel::Wt => (None, None, Some("sess-42".to_owned()), Some(3), Some(7)),
        };
        WireHeader {
            channel,
            sender_org_id: SENDER.into(),
            receiver_org_id: RECEIVER.into(),
            signer_key_label: "acme-sig".into(),
            signer_key_version: 2,
            recipient_key_label: "acme-enc".into(),
            recipient_key_version: 5,
            message_id,
            endpoint,
            session_id,
            stream_id,
            sequence,
            timestamp_epoch_ms: NOW,
        }
    }

    fn ctx(channel: Channel) -> WireOpenContext {
        WireOpenContext {
            receiver_org_id: RECEIVER.into(),
            channel,
            now_epoch_ms: NOW + 1_000,
            window_ms: 300_000,
            last_sequence: Some(6),
            message_id_seen: false,
        }
    }

    #[test]
    fn round_trips_on_every_channel() {
        let f = Fixture::new();
        for (channel, signer, kem) in [
            (Channel::Webhook, "HMAC-SHA512", None),
            (Channel::B2b, "ML-DSA-65", Some("ML-KEM-768")),
            (Channel::Ws, "HMAC-SHA512", None),
            (
                Channel::Wt,
                composite::MLDSA87_ED448_SHAKE256,
                Some(hybrid::X25519_MLKEM768),
            ),
        ] {
            let (seal, open) = wire_keys(&f, signer, kem);
            let env = f
                .core
                .seal_wire(&seal, &header(channel), b"{\"amount\":\"10.00\"}")
                .unwrap();
            // Over the transport: JSON, framed with a length prefix on WebTransport streams.
            let json = env.to_json();
            let received = if channel == Channel::Wt {
                let mut stream = wire::frame(&json).unwrap();
                stream.extend_from_slice(&wire::frame("{}").unwrap());
                let (first, rest) = wire::unframe(&stream).unwrap();
                assert_eq!(wire::unframe(rest).unwrap().0, "{}");
                first.to_owned()
            } else {
                json
            };
            let parsed = WireEnvelope::parse(&received).unwrap();
            let opened = f.core.open_wire(&open, &parsed, &ctx(channel)).unwrap();
            assert_eq!(*opened.payload, b"{\"amount\":\"10.00\"}", "{channel:?}");
            assert_eq!(opened.sender_org_id, SENDER);
            assert_eq!(opened.message_id, header(channel).message_id);
            assert_eq!(opened.sequence, header(channel).sequence);
        }
    }

    #[test]
    fn receiver_checks_fail_before_any_decryption() {
        let f = Fixture::new();
        let (seal, open) = wire_keys(&f, "ML-DSA-65", Some("ML-KEM-768"));
        let sealed = f
            .core
            .seal_wire(&seal, &header(Channel::B2b), b"payload")
            .unwrap();
        let env = WireEnvelope::parse(&sealed.to_json()).unwrap();
        let ws_env = f
            .core
            .seal_wire(&seal, &header(Channel::Ws), b"frame")
            .unwrap();
        let before = f.counts();
        let check = |what: &str, env: &WireEnvelope, c: &WireOpenContext, expected: Reason| {
            assert_eq!(reason(f.core.open_wire(&open, env, c)), expected, "{what}");
        };
        let c = ctx(Channel::B2b);
        check(
            "other receiver",
            &env,
            &WireOpenContext {
                receiver_org_id: SENDER.into(),
                ..c.clone()
            },
            Reason::ContextMismatch,
        );
        check(
            "other channel",
            &env,
            &WireOpenContext {
                channel: Channel::Webhook,
                ..c.clone()
            },
            Reason::ContextMismatch,
        );
        check(
            "too old",
            &env,
            &WireOpenContext {
                now_epoch_ms: NOW + 300_001,
                ..c.clone()
            },
            Reason::StaleTimestamp,
        );
        check(
            "from the future",
            &env,
            &WireOpenContext {
                now_epoch_ms: NOW - 300_001,
                ..c.clone()
            },
            Reason::StaleTimestamp,
        );
        check(
            "replayed message_id",
            &env,
            &WireOpenContext {
                message_id_seen: true,
                ..c.clone()
            },
            Reason::ReplayDetected,
        );
        check(
            "sequence not increasing",
            &ws_env,
            &WireOpenContext {
                last_sequence: Some(7),
                ..ctx(Channel::Ws)
            },
            Reason::SequenceNotIncreasing,
        );
        let mut t = env.clone();
        t.header.endpoint = Some("POST /v1/refunds".into());
        check("endpoint changed", &t, &c, Reason::SignatureInvalid);
        let mut t = env.clone();
        t.header.timestamp_epoch_ms += 1;
        check("timestamp changed", &t, &c, Reason::SignatureInvalid);
        let mut t = env.clone();
        t.kem_ciphertext.as_mut().unwrap()[0] ^= 1;
        check("KEM ciphertext changed", &t, &c, Reason::SignatureInvalid);
        let mut t = env.clone();
        t.ciphertext[0] ^= 1;
        check("ciphertext changed", &t, &c, Reason::SignatureInvalid);
        let mut t = env.clone();
        t.header.sender_org_id = RECEIVER.into();
        check("other sender", &t, &c, Reason::BindingMismatch);
        let mut t = env.clone();
        t.header.recipient_key_version = 6;
        check(
            "other recipient key version",
            &t,
            &c,
            Reason::BindingMismatch,
        );
        let mut t = env.clone();
        t.kem_ciphertext = None;
        check("KEM ciphertext removed", &t, &c, Reason::EnvelopeMalformed);
        assert_eq!(
            f.counts(),
            before,
            "decrypted or decapsulated after a failed check"
        );
        // The same envelope still opens with the right context.
        assert!(f.core.open_wire(&open, &env, &c).is_ok());
        // The ws envelope opens with a lower last sequence.
        assert!(f.core.open_wire(&open, &ws_env, &ctx(Channel::Ws)).is_ok());
    }

    #[test]
    fn sealing_rejects_invalid_headers_and_mismatched_keys() {
        let f = Fixture::new();
        let (seal, _) = wire_keys(&f, "HMAC-SHA512", None);
        let mut h = header(Channel::Webhook);
        h.endpoint = None;
        assert_eq!(
            reason(f.core.seal_wire(&seal, &h, b"x")),
            Reason::EnvelopeMalformed
        );
        let mut h = header(Channel::Webhook);
        h.sender_org_id = h.sender_org_id.to_uppercase();
        assert_eq!(
            reason(f.core.seal_wire(&seal, &h, b"x")),
            Reason::EnvelopeMalformed
        );
        let mut h = header(Channel::Webhook);
        h.signer_key_version = 3;
        assert_eq!(
            reason(f.core.seal_wire(&seal, &h, b"x")),
            Reason::BindingMismatch
        );
    }

    #[test]
    fn appendix_b5_envelope_verifies() {
        let f = Fixture::new();
        let dir = std::env::var_os("PQCA_SPEC_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec")
            });
        let read = |p: &str| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(dir.join(p)).unwrap()).unwrap()
        };
        let suite = read("conformance/vectors/wire-envelope-v1.json");
        let keys = read("conformance/vectors/canonical-v1.json")["keys"].clone();
        let env = WireEnvelope::parse(&suite["cases"][0]["envelope"].to_string()).unwrap();
        let ds_key = f
            .aws
            .import_key(
                "HMAC-SHA512",
                &hex::decode(keys["ds_key"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
        // The B.1 ciphertext is opaque test bytes; any AES key exercises decryption after verification.
        let enc_key = f.aws.import_key("AES-256-CTR", &[7u8; 32]).unwrap();
        let open = ResolvedWireKeys {
            signer: AuthenticationKey {
                binding: binding(SENDER, "acme-webhook-sig", 2),
                status: KeyStatus::Active,
                algorithm: "HMAC-SHA512".into(),
                secret: Some(ds_key),
                public_key: None,
            },
            recipient: EncryptionKey {
                binding: binding(RECEIVER, "acme-webhook-enc", 5),
                status: KeyStatus::Active,
                cipher: "AES-256-CTR".into(),
                mode: EncryptionMode::Symmetric(enc_key),
            },
        };
        let c = WireOpenContext {
            now_epoch_ms: NOW,
            last_sequence: None,
            ..ctx(Channel::Webhook)
        };
        let opened = f.core.open_wire(&open, &env, &c).unwrap();
        assert_eq!(opened.payload.len(), env.ciphertext.len());
        let mut bad = env.clone();
        bad.signature[0] ^= 1;
        assert_eq!(
            reason(f.core.open_wire(&open, &bad, &c)),
            Reason::MacInvalid
        );
    }
}
