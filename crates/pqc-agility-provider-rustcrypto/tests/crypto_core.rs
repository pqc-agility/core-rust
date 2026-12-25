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
    SUBJECT_KEY_COMMITMENT_LEN, SubjectKeyRef,
};
use pqc_agility_core::hybrid;
use pqc_agility_core::provider::{
    CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle, ProviderInfo,
    ProviderResult,
};
use pqc_agility_core::signed_inputs::{DbField, DbSubjectField, KeyBinding, Payload};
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
            encodings: Default::default(),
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
            encodings: Default::default(),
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
        Reason::DecryptionKeyMissing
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
                signer: Arc::new(k.authentication),
                recipient: Arc::new(k.encryption),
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
            endpoint: None,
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
            signer: Arc::new(AuthenticationKey {
                binding: binding(SENDER, "acme-webhook-sig", 2),
                status: KeyStatus::Active,
                algorithm: "HMAC-SHA512".into(),
                secret: Some(ds_key),
                public_key: None,
            }),
            recipient: Arc::new(EncryptionKey {
                binding: binding(RECEIVER, "acme-webhook-enc", 5),
                status: KeyStatus::Active,
                cipher: "AES-256-CTR".into(),
                mode: EncryptionMode::Symmetric(enc_key),
            }),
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

// ----------------------------------------------------------------------------- files

mod file_tests {
    use super::*;
    use pqc_agility_core::files::{self, SealedFile};

    const FILE_ID: &str = "0190f1a2-7e10-7a11-9b22-0123456789ab";

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Seals `plaintext` into a complete object.
    fn seal(
        f: &Fixture,
        keys: &ResolvedFieldKeys,
        plaintext: &[u8],
        chunk_size: u32,
    ) -> (Vec<u8>, SealedFile) {
        let mut sealer = f.core.seal_file(keys, FILE_ID, chunk_size).unwrap();
        let mut object = sealer.prefix().unwrap();
        let chunks: Vec<&[u8]> = plaintext.chunks(chunk_size as usize).collect();
        for (i, c) in chunks.iter().enumerate() {
            object.extend_from_slice(&sealer.seal_chunk(c, i + 1 == chunks.len()).unwrap());
        }
        let sealed = sealer.finish().unwrap();
        object.extend_from_slice(&sealed.suffix);
        (object, sealed)
    }

    /// (prefix, body, footer) of an object, located the way a reader with ranged reads would.
    fn split(object: &[u8]) -> (&[u8], &[u8], &[u8]) {
        let prefix_len = files::prefix_len(&object[..8]).unwrap();
        let footer_len = files::footer_len(&object[object.len() - 8..]).unwrap() as usize;
        let footer_start = object.len() - 8 - footer_len;
        (
            &object[..prefix_len],
            &object[prefix_len..footer_start],
            &object[footer_start..object.len() - 8],
        )
    }

    fn open_all(
        f: &Fixture,
        keys: &ResolvedFieldKeys,
        object: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (prefix, body, footer) = split(object);
        let opener = f.core.open_file(keys, prefix, footer)?;
        let mut out = Vec::new();
        let mut offset = 0usize;
        for i in 0..opener.chunk_count() {
            let (_, len) = opener.chunk_location(i)?;
            let chunk = &body[offset..offset + len as usize];
            out.extend_from_slice(&opener.open_chunk(i, chunk)?);
            offset += len as usize;
        }
        Ok(out)
    }

    fn stream_verify(
        f: &Fixture,
        keys: &ResolvedFieldKeys,
        object: &[u8],
    ) -> Result<(), CryptoError> {
        let (prefix, body, footer) = split(object);
        let mut v = f.core.verify_file_stream(keys, prefix)?;
        let size = v.chunk_size() as usize;
        let chunks: Vec<&[u8]> = if body.is_empty() {
            vec![&[][..]]
        } else {
            body.chunks(size).collect()
        };
        for (i, c) in chunks.iter().enumerate() {
            v.update(c, i + 1 == chunks.len())?;
        }
        v.finish(footer)
    }

    #[test]
    fn round_trips_at_chunk_boundaries() {
        let f = Fixture::new();
        let (w, r) = f.keys(1, "HMAC-SHA512", None);
        for n in [0usize, 1, 63, 64, 65, 128, 1000] {
            let plaintext = data(n);
            let (object, sealed) = seal(&f, &w, &plaintext, 64);
            assert_eq!(sealed.plaintext_length, n as u64);
            assert_eq!(
                sealed.chunk_count,
                (n.max(1)).div_ceil(64) as u64,
                "size {n}"
            );
            assert_eq!(open_all(&f, &r, &object).unwrap(), plaintext, "size {n}");
            stream_verify(&f, &r, &object).unwrap();
        }
    }

    #[test]
    fn chunk_counters_continue_the_stream() {
        let f = Fixture::new();
        let (w, r) = f.keys(1, "HMAC-SHA512", None);
        let plaintext = data(1000);
        let (object, _) = seal(&f, &w, &plaintext, 64);
        let (prefix, body, _) = split(&object);
        let header = files::parse_prefix(prefix).unwrap();
        // The concatenated chunks equal one AES-256-CTR pass over the whole file from the base IV.
        let EncryptionMode::Symmetric(key) = &r.encryption.mode else {
            panic!("Mode A expected")
        };
        let one_shot = f
            .aws
            .encrypt("AES-256-CTR", key, &header.base_iv, &plaintext)
            .unwrap();
        assert_eq!(body, one_shot.as_slice());
    }

    #[test]
    fn mode_b_and_hybrid_files() {
        let f = Fixture::new();
        for (sig, kem) in [
            ("ML-DSA-65", "ML-KEM-768"),
            (composite::MLDSA65_ED25519_SHA512, hybrid::X25519_MLKEM768),
        ] {
            let (w, r) = f.keys(1, sig, Some(kem));
            let plaintext = data(300);
            let (object, _) = seal(&f, &w, &plaintext, 128);
            assert_eq!(open_all(&f, &r, &object).unwrap(), plaintext, "{kem}");
            // The writer holds only the public key and cannot open the file.
            let (prefix, _, footer) = split(&object);
            assert!(f.core.open_file(&w, prefix, footer).is_err());
        }
    }

    #[test]
    fn ranged_reads_open_only_the_covering_chunks() {
        let f = Fixture::new();
        let (w, r) = f.keys(1, "ML-DSA-65", None);
        let plaintext = data(1000);
        let (object, _) = seal(&f, &w, &plaintext, 64);
        let (prefix, _, footer) = split(&object);
        let opener = f.core.open_file(&r, prefix, footer).unwrap();
        let (offset, length) = (100u64, 300u64);
        let (first, last) = opener.chunks_for_range(offset, length).unwrap();
        assert_eq!((first, last), (1, 6));
        let mut out = Vec::new();
        for i in first..=last {
            let (pos, len) = opener.chunk_location(i).unwrap();
            out.extend_from_slice(
                &opener
                    .open_chunk(i, &object[pos as usize..(pos + len) as usize])
                    .unwrap(),
            );
        }
        let start = (offset - first * 64) as usize;
        assert_eq!(&out[start..start + length as usize], &plaintext[100..400]);
        assert!(opener.chunks_for_range(900, 101).is_err(), "past the end");
    }

    #[test]
    fn tampering_is_rejected_before_release() {
        let f = Fixture::new();
        let (w, r) = f.keys(1, "ML-DSA-65", Some("ML-KEM-768"));
        let plaintext = data(500);
        let (object, _) = seal(&f, &w, &plaintext, 64);
        let (prefix, body, footer) = split(&object);
        let before = f.counts();

        // A changed header (base IV, cross-checked fields) fails the file signature before decapsulation.
        let mut p = prefix.to_vec();
        let n = p.len();
        p[n - 1] ^= 1;
        assert!(f.core.open_file(&r, &p, footer).is_err(), "header byte");
        // A changed footer (signature, chunk hash, totals) fails before decapsulation.
        for i in [footer.len() - 1, 40, 20] {
            let mut ft = footer.to_vec();
            ft[i] ^= 1;
            assert!(
                f.core.open_file(&r, prefix, &ft).is_err(),
                "footer byte {i}"
            );
        }
        assert_eq!(
            f.counts(),
            before,
            "decapsulated or decrypted after a failed file signature"
        );

        let opener = f.core.open_file(&r, prefix, footer).unwrap();
        let chunk = |i: usize| &body[i * 64..(i + 1) * 64];
        let decrypts = f.counts().0;
        assert_eq!(
            reason(opener.open_chunk(0, chunk(1))),
            Reason::SignatureInvalid,
            "reordered"
        );
        let mut c = chunk(2).to_vec();
        c[5] ^= 1;
        assert_eq!(
            reason(opener.open_chunk(2, &c)),
            Reason::SignatureInvalid,
            "modified"
        );
        assert_eq!(
            reason(opener.open_chunk(1, &chunk(1)[..63])),
            Reason::ValueMalformed,
            "truncated"
        );
        assert!(opener.open_chunk(99, chunk(1)).is_err(), "out of range");
        assert_eq!(
            f.counts().0,
            decrypts,
            "decrypted a chunk that failed its hash"
        );

        // Whole-file verification catches a modified chunk and a dropped final chunk.
        let mut tampered = object.clone();
        tampered[prefix.len() + 70] ^= 1;
        assert!(stream_verify(&f, &r, &tampered).is_err());
        let mut v = f.core.verify_file_stream(&r, prefix).unwrap();
        for i in 0..7 {
            v.update(chunk(i), false).unwrap();
        }
        assert!(v.finish(footer).is_err(), "final chunk missing");
    }

    #[test]
    fn header_is_cross_checked_against_the_resolved_keys() {
        let f = Fixture::new();
        let (w, mut r) = f.keys(1, "HMAC-SHA512", None);
        let (object, _) = seal(&f, &w, &data(100), 64);
        let (prefix, _, footer) = split(&object);
        r.authentication.algorithm = "HMAC-SHA256".into();
        assert_eq!(
            reason(f.core.open_file(&r, prefix, footer)),
            Reason::AlgorithmMismatch
        );
        let (_, other) = f.keys(2, "HMAC-SHA512", None);
        assert_eq!(
            reason(f.core.open_file(&other, prefix, footer)),
            Reason::BindingMismatch
        );
    }

    #[test]
    fn sealer_rejects_misuse() {
        let f = Fixture::new();
        let (w, _) = f.keys(1, "HMAC-SHA512", None);
        assert!(
            f.core.seal_file(&w, FILE_ID, 100).is_err(),
            "chunk size not a multiple of 16"
        );
        assert!(f.core.seal_file(&w, FILE_ID, 0).is_err());
        assert!(
            f.core
                .seal_file(&w, "0190F1A2-7E10-7A11-9B22-0123456789AB", 64)
                .is_err(),
            "uppercase file_id"
        );
        let mut s = f.core.seal_file(&w, FILE_ID, 64).unwrap();
        assert!(
            s.seal_chunk(&data(10), false).is_err(),
            "short non-final chunk"
        );
        s.seal_chunk(&data(10), true).unwrap();
        assert!(
            s.seal_chunk(&data(10), true).is_err(),
            "chunk after the final one"
        );
        let mut s = f.core.seal_file(&w, FILE_ID, 64).unwrap();
        s.seal_chunk(&data(64), false).unwrap();
        assert!(s.finish().is_err(), "no final chunk");
    }
}

// ----------------------------------------------------------------------------- regressions

/// Composite private-key components held by different providers: signing must use the providers
/// that hold them, even when the chain prefers another provider for a component algorithm.
/// (Ed25519 is preferred from aws-lc-rs, but this key's Ed25519 half was generated by RustCrypto.)
#[test]
fn composite_components_held_by_different_providers() {
    round_trip_and_tamper(composite::MLDSA65_ED25519_SHA512, None);
}

/// The same for a hybrid KEM private key: decapsulation uses the providers holding its components.
#[test]
fn hybrid_components_held_by_different_providers() {
    let f = Fixture::new();
    let (mut w, mut r) = f.keys(1, "HMAC-SHA512", None);
    // ML-KEM from aws-lc-rs, X25519 from RustCrypto (aws-lc-rs is preferred for X25519 in the chain).
    let g = hybrid::generate(f.aws.as_ref(), f.rc.as_ref()).unwrap();
    w.encryption.mode = EncryptionMode::Kem {
        algorithm: hybrid::X25519_MLKEM768.into(),
        public_key: g.public.clone(),
        private_key: None,
    };
    r.encryption.mode = EncryptionMode::Kem {
        algorithm: hybrid::X25519_MLKEM768.into(),
        public_key: g.public,
        private_key: Some(g.handle),
    };
    let v = f
        .core
        .protect_field(&w, &ctx(), b"split-provider hybrid", None)
        .unwrap();
    assert_eq!(
        *f.core.open_field(&r, &ctx(), &v).unwrap(),
        b"split-provider hybrid"
    );
}

// ----------------------------------------------------------------------------- Mode C key commitment

const SUBJECT: &str = "0190f1a2-8a00-7b11-9c22-0123456789ab";
const SUBJECT_KEY_ID: &str = "0190f1a2-8b00-7c11-8d22-0123456789ab";

fn subject() -> SubjectKeyRef<'static> {
    SubjectKeyRef {
        data_subject_id: SUBJECT,
        subject_key_id: SUBJECT_KEY_ID,
    }
}

/// A `DB_FIELD_SUBJECT:v1` value (written before the commitment existed), MAC'd directly.
fn v1_value(f: &Fixture, keys: &ResolvedFieldKeys, subject_key: &KeyHandle) -> ProtectedValue {
    let iv = vec![0x24u8; 16];
    let ciphertext = f
        .aws
        .encrypt("AES-256-CTR", subject_key, &iv, b"1990-04-01")
        .unwrap();
    let c = ctx();
    let b = &keys.encryption.binding;
    let input = DbSubjectField {
        field: DbField {
            key: KeyBinding {
                org_id: b.org_id.as_deref(),
                key_label: &b.key_label,
                key_version: b.key_version,
            },
            table: &c.table,
            column: &c.column,
            record_pk: &c.record_pk,
            row_version: c.row_version,
            payload: Payload {
                kem_ciphertext: None,
                iv: &iv,
                ciphertext: &ciphertext,
            },
        },
        data_subject_id: SUBJECT,
        subject_key_id: SUBJECT_KEY_ID,
        commitment: None,
    }
    .signed_input()
    .unwrap();
    let mac_key = keys.authentication.secret.as_ref().unwrap();
    ProtectedValue {
        binding: b.clone(),
        stored_ciphertext: [iv, ciphertext].concat(),
        signature: f.aws.mac("HMAC-SHA512", mac_key, &input).unwrap(),
        blind_index: None,
        row_version: c.row_version,
    }
}

#[test]
fn subject_key_commitment_refuses_a_wrong_key_before_decrypting() {
    let f = Fixture::new();
    let (writer, reader) = f.keys(1, "HMAC-SHA512", None);
    let key = f.aws.generate_key("AES-256-CTR").unwrap().handle;
    let other = f.aws.generate_key("AES-256-CTR").unwrap().handle;
    let v = f
        .core
        .protect_subject_field(&writer, &key, subject(), &ctx(), b"1990-04-01", None)
        .unwrap();
    // commitment || iv || ciphertext
    assert_eq!(
        v.stored_ciphertext.len(),
        SUBJECT_KEY_COMMITMENT_LEN + 16 + b"1990-04-01".len()
    );
    let verified = f
        .core
        .verify_subject_field(&reader, subject(), &ctx(), &v)
        .unwrap();
    assert!(verified.is_committed());
    assert_eq!(
        *f.core
            .decrypt_verified_subject_field(&reader, verified, &key)
            .unwrap(),
        b"1990-04-01"
    );
    // The right subject and key id, the wrong key (a swapped wrapped-key row): refused, and the
    // spy provider shows nothing was decrypted.
    let verified = f
        .core
        .verify_subject_field(&reader, subject(), &ctx(), &v)
        .unwrap();
    let before = f.counts().0;
    assert_eq!(
        reason(
            f.core
                .decrypt_verified_subject_field(&reader, verified, &other)
        ),
        Reason::SubjectKeyMismatch
    );
    assert_eq!(f.counts().0, before, "no decryption with the wrong key");
    // A key of another algorithm is refused the same way.
    let hmac = f.aws.generate_key("HMAC-SHA512").unwrap().handle;
    let verified = f
        .core
        .verify_subject_field(&reader, subject(), &ctx(), &v)
        .unwrap();
    assert_eq!(
        reason(
            f.core
                .decrypt_verified_subject_field(&reader, verified, &hmac)
        ),
        Reason::SubjectKeyMismatch
    );
}

#[test]
fn subject_key_commitment_cannot_be_stripped_or_altered() {
    let f = Fixture::new();
    let (writer, reader) = f.keys(1, "HMAC-SHA512", None);
    let key = f.aws.generate_key("AES-256-CTR").unwrap().handle;
    let v = f
        .core
        .protect_subject_field(&writer, &key, subject(), &ctx(), b"1990-04-01", None)
        .unwrap();
    // Relabelled as a v1 value (commitment removed, same MAC): the v1 input differs, so it fails.
    let stripped = ProtectedValue {
        stored_ciphertext: v.stored_ciphertext[SUBJECT_KEY_COMMITMENT_LEN..].to_vec(),
        ..v.clone()
    };
    assert!(
        f.core
            .verify_subject_field(&reader, subject(), &ctx(), &stripped)
            .is_err()
    );
    // An altered commitment fails verification.
    let mut altered = v.clone();
    altered.stored_ciphertext[0] ^= 1;
    assert!(
        f.core
            .verify_subject_field(&reader, subject(), &ctx(), &altered)
            .is_err()
    );
    // Another subject key id: fails verification.
    let other = SubjectKeyRef {
        data_subject_id: SUBJECT,
        subject_key_id: "0190f1a2-8b00-7c11-8d22-0000000000ff",
    };
    assert!(
        f.core
            .verify_subject_field(&reader, other, &ctx(), &v)
            .is_err()
    );
}

#[test]
fn subject_values_without_a_commitment_still_open() {
    let f = Fixture::new();
    let (_, reader) = f.keys(1, "HMAC-SHA512", None);
    let key = f.aws.generate_key("AES-256-CTR").unwrap().handle;
    let v1 = v1_value(&f, &reader, &key);
    let verified = f
        .core
        .verify_subject_field(&reader, subject(), &ctx(), &v1)
        .unwrap();
    assert!(!verified.is_committed());
    assert_eq!(
        *f.core
            .decrypt_verified_subject_field(&reader, verified, &key)
            .unwrap(),
        b"1990-04-01"
    );
    // A v1 value with a 32-byte-or-longer ciphertext is not mistaken for v2 either.
    let iv = vec![0x24u8; 16];
    let long = vec![0x41u8; 64];
    let mut lv = v1_value(&f, &reader, &key);
    let ct = f.aws.encrypt("AES-256-CTR", &key, &iv, &long).unwrap();
    let c = ctx();
    let b = &reader.encryption.binding;
    let input = DbSubjectField {
        field: DbField {
            key: KeyBinding {
                org_id: b.org_id.as_deref(),
                key_label: &b.key_label,
                key_version: b.key_version,
            },
            table: &c.table,
            column: &c.column,
            record_pk: &c.record_pk,
            row_version: c.row_version,
            payload: Payload {
                kem_ciphertext: None,
                iv: &iv,
                ciphertext: &ct,
            },
        },
        data_subject_id: SUBJECT,
        subject_key_id: SUBJECT_KEY_ID,
        commitment: None,
    }
    .signed_input()
    .unwrap();
    lv.stored_ciphertext = [iv, ct].concat();
    lv.signature = f
        .aws
        .mac(
            "HMAC-SHA512",
            reader.authentication.secret.as_ref().unwrap(),
            &input,
        )
        .unwrap();
    let verified = f
        .core
        .verify_subject_field(&reader, subject(), &ctx(), &lv)
        .unwrap();
    assert!(!verified.is_committed());
    assert_eq!(
        *f.core
            .decrypt_verified_subject_field(&reader, verified, &key)
            .unwrap(),
        long
    );
}
