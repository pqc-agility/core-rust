//! End-to-end protect/open flows for database fields (Blueprint Sections 9.2 and 9.3):
//! encrypt-then-MAC and encrypt-then-sign on write, verify-before-decrypt on read.
//!
//! The runtime engine (`ICryptoAgilityEngine`) is not implemented yet, so `protect` and `open`
//! below are reference flows built from the core's signed-input builders and the provider port.
//! The provider is wrapped in a spy that counts decryptions and decapsulations, which proves that
//! a failed verification stops the read before any key material touches the ciphertext. The engine
//! will be held to the same tests.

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

use std::sync::atomic::{AtomicUsize, Ordering};

use pqc_agility_core::composite;
use pqc_agility_core::hybrid;
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek_handle};
use pqc_agility_core::provider::{
    CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle, ProviderInfo,
    ProviderResult,
};
use pqc_agility_core::signed_inputs::{DbField, KeyBinding, Payload};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use zeroize::Zeroizing;

// ----------------------------------------------------------------------------- spy provider

struct Spy {
    inner: AwsLcProvider,
    decrypts: AtomicUsize,
    decapsulations: AtomicUsize,
}

impl Spy {
    fn new() -> Self {
        Self {
            inner: AwsLcProvider::new().unwrap(),
            decrypts: AtomicUsize::new(0),
            decapsulations: AtomicUsize::new(0),
        }
    }
    fn decrypts(&self) -> usize {
        self.decrypts.load(Ordering::SeqCst)
    }
    fn decapsulations(&self) -> usize {
        self.decapsulations.load(Ordering::SeqCst)
    }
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
        salt: &[u8],
        info: &[u8],
        out: &str,
        len: usize,
    ) -> ProviderResult<KeyHandle> {
        self.inner.hkdf(a, ikm, salt, info, out, len)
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
    fn sign(&self, a: &str, sk: &KeyHandle, m: &[u8], ctx: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.sign(a, sk, m, ctx)
    }
    fn verify(&self, a: &str, pk: &[u8], m: &[u8], s: &[u8], ctx: &[u8]) -> ProviderResult<bool> {
        self.inner.verify(a, pk, m, s, ctx)
    }
}

// ----------------------------------------------------------------------------- reference flows

/// How a field is authenticated (`ds_algorithm`).
enum Authenticator {
    Mac(KeyHandle),
    Signature {
        private: KeyHandle,
        public: Vec<u8>,
    },
    Composite {
        algorithm: &'static str,
        private: KeyHandle,
        public: Vec<u8>,
    },
}

impl Authenticator {
    fn new(p: &Spy, algorithm: &str) -> Self {
        match algorithm {
            a if composite::combination(a).is_some() => {
                let c = composite::combination(a).unwrap();
                let g = composite::generate(c.name, p, p).unwrap();
                Authenticator::Composite {
                    algorithm: c.name,
                    private: g.handle,
                    public: g.public,
                }
            }
            a if a.starts_with("HMAC-") => Authenticator::Mac(p.generate_key(a).unwrap().handle),
            a => {
                let g = p.generate_key(a).unwrap();
                Authenticator::Signature {
                    private: g.handle,
                    public: g.public,
                }
            }
        }
    }

    fn tag(&self, p: &Spy, input: &[u8]) -> Vec<u8> {
        match self {
            Authenticator::Mac(k) => p.mac(k.algorithm(), k, input).unwrap(),
            Authenticator::Signature { private, .. } => {
                p.sign(private.algorithm(), private, input, &[]).unwrap()
            }
            Authenticator::Composite {
                algorithm, private, ..
            } => composite::sign(algorithm, p, p, private, input, &[]).unwrap(),
        }
    }

    fn check(&self, p: &Spy, input: &[u8], tag: &[u8]) -> bool {
        match self {
            Authenticator::Mac(k) => p.mac_verify(k.algorithm(), k, input, tag).unwrap(),
            Authenticator::Signature { private, public } => p
                .verify(private.algorithm(), public, input, tag, &[])
                .unwrap(),
            Authenticator::Composite {
                algorithm, public, ..
            } => composite::verify(algorithm, p, p, public, input, tag, &[]).unwrap(),
        }
    }
}

/// A stored field: the `<field>`, `<field>_iv`, `<field>_ds` columns and the row context.
#[derive(Clone)]
struct StoredField {
    org_id: Option<String>,
    key_label: String,
    key_version: u32,
    table: String,
    column: String,
    record_pk: Vec<String>,
    row_version: Option<u32>,
    kem_ciphertext: Option<Vec<u8>>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

impl StoredField {
    fn signed_input(&self) -> Vec<u8> {
        DbField {
            key: KeyBinding {
                org_id: self.org_id.as_deref(),
                key_label: &self.key_label,
                key_version: self.key_version,
            },
            table: &self.table,
            column: &self.column,
            record_pk: &self.record_pk,
            row_version: self.row_version,
            payload: Payload {
                kem_ciphertext: self.kem_ciphertext.as_deref(),
                iv: &self.iv,
                ciphertext: &self.ciphertext,
            },
        }
        .signed_input()
        .unwrap()
    }
}

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const ROW_1: &str = "0190f1a2-7c00-7a11-9b22-0123456789ab";
const ROW_2: &str = "0190f1a2-7c00-7a11-9b22-0123456789ac";

fn template() -> StoredField {
    StoredField {
        org_id: Some(ORG.into()),
        key_label: "customer-pii".into(),
        key_version: 3,
        table: "customers".into(),
        column: "email".into(),
        record_pk: vec![ROW_1.into()],
        row_version: Some(7),
        kem_ciphertext: None,
        iv: Vec::new(),
        ciphertext: Vec::new(),
        tag: Vec::new(),
    }
}

/// Mode A write: encrypt with the purpose key, then MAC or sign the canonical input.
fn protect(p: &Spy, enc: &KeyHandle, auth: &Authenticator, plaintext: &[u8]) -> StoredField {
    let mut f = template();
    f.iv = p.random_bytes(16).unwrap();
    f.ciphertext = p.encrypt("AES-256-CTR", enc, &f.iv, plaintext).unwrap();
    f.tag = auth.tag(p, &f.signed_input());
    f
}

/// Mode A read: verify first; decrypt only if verification succeeds. One uniform error.
fn open(p: &Spy, enc: &KeyHandle, auth: &Authenticator, f: &StoredField) -> Result<Vec<u8>, ()> {
    if !auth.check(p, &f.signed_input(), &f.tag) {
        return Err(());
    }
    p.decrypt("AES-256-CTR", enc, &f.iv, &f.ciphertext)
        .map(|v| v.to_vec())
        .map_err(|_| ())
}

/// Every way an attacker with write access to the table could alter a stored field.
fn tampered(f: &StoredField) -> Vec<(&'static str, StoredField)> {
    let mut out = Vec::new();
    let mut add = |name, change: &dyn Fn(&mut StoredField)| {
        let mut t = f.clone();
        change(&mut t);
        out.push((name, t));
    };
    add("ciphertext bit flip", &|t| t.ciphertext[0] ^= 1);
    add("IV bit flip", &|t| t.iv[15] ^= 1);
    add("tag bit flip", &|t| t.tag[0] ^= 1);
    add("tag truncated", &|t| t.tag.truncate(t.tag.len() - 1));
    add("copied to another row", &|t| {
        t.record_pk = vec![ROW_2.into()]
    });
    add("copied to another column", &|t| t.column = "phone".into());
    add("copied to another table", &|t| t.table = "suppliers".into());
    add("older row version replayed", &|t| t.row_version = Some(6));
    add("row version removed", &|t| t.row_version = None);
    add("key version relabelled", &|t| t.key_version = 2);
    add("other organization", &|t| t.org_id = None);
    add("KEM ciphertext added", &|t| {
        t.kem_ciphertext = Some(vec![0; 1088])
    });
    if let Some(kc) = f.kem_ciphertext.as_ref() {
        let mut changed = kc.clone();
        changed[0] ^= 1;
        add("KEM ciphertext bit flip", &move |t| {
            t.kem_ciphertext = Some(changed.clone())
        });
    }
    out
}

fn mode_a(ds_algorithm: &str) {
    let p = Spy::new();
    // Three-way isolation: the encryption key and the signature/MAC key are separate keys.
    let enc = p.generate_key("AES-256-CTR").unwrap().handle;
    let auth = Authenticator::new(&p, ds_algorithm);
    let plaintext = b"alice@example.com";

    let stored = protect(&p, &enc, &auth, plaintext);
    assert_ne!(stored.ciphertext, plaintext);
    assert_eq!(open(&p, &enc, &auth, &stored).unwrap(), plaintext);
    assert_eq!(p.decrypts(), 1);

    for (what, t) in tampered(&stored) {
        assert_eq!(open(&p, &enc, &auth, &t), Err(()), "{ds_algorithm}: {what}");
        assert_eq!(p.decrypts(), 1, "{ds_algorithm}: decrypted after '{what}'");
    }

    // A tag made with a different key of the same algorithm is rejected without decrypting.
    let other = Authenticator::new(&p, ds_algorithm);
    assert_eq!(open(&p, &enc, &other, &stored), Err(()));
    assert_eq!(p.decrypts(), 1);
}

#[test]
fn encrypt_then_mac_hmac_sha512_verify_before_decrypt() {
    mode_a("HMAC-SHA512");
}

#[test]
fn encrypt_then_sign_ml_dsa_65_verify_before_decrypt() {
    mode_a("ML-DSA-65");
}

#[test]
fn encrypt_then_sign_ml_dsa_87_verify_before_decrypt() {
    mode_a("ML-DSA-87");
}

#[cfg(not(feature = "fips"))]
#[test]
fn encrypt_then_sign_composite_verify_before_decrypt() {
    mode_a(composite::MLDSA65_ED25519_SHA512);
}

// ----------------------------------------------------------------------------- Mode B

/// Recipient key for Mode B: pure ML-KEM or the hybrid.
enum Recipient {
    MlKem(GeneratedKey),
    Hybrid(GeneratedKey),
}

impl Recipient {
    fn algorithm(&self) -> &'static str {
        match self {
            Recipient::MlKem(_) => "ML-KEM-768",
            Recipient::Hybrid(_) => hybrid::X25519_MLKEM768,
        }
    }
    fn public(&self) -> &[u8] {
        match self {
            Recipient::MlKem(g) | Recipient::Hybrid(g) => &g.public,
        }
    }
}

fn kem_ctx<'a>(f: &'a StoredField, kem_algorithm: &'a str, pk: &'a [u8]) -> KemDekContext<'a> {
    KemDekContext {
        org_id: f.org_id.as_deref(),
        key_label: &f.key_label,
        key_version: f.key_version,
        kem_algorithm,
        recipient_public_key: pk,
        kem_ciphertext: f.kem_ciphertext.as_deref().unwrap(),
    }
}

/// Mode B write by a party holding only the recipient's public key and its own signing key.
fn protect_b(p: &Spy, r: &Recipient, signer: &Authenticator, plaintext: &[u8]) -> StoredField {
    let mut f = template();
    let (kem_ciphertext, dek) = match r {
        Recipient::MlKem(g) => {
            let e = p.kem_encapsulate("ML-KEM-768", &g.public).unwrap();
            f.kem_ciphertext = Some(e.ciphertext.clone());
            let dek = derive_dek_handle(
                p,
                &[&e.shared_secret],
                &kem_ctx(&f, r.algorithm(), r.public()),
                "AES-256-CTR",
            );
            (e.ciphertext, dek.unwrap())
        }
        Recipient::Hybrid(g) => {
            let e = hybrid::encapsulate(p, p, &g.public).unwrap();
            f.kem_ciphertext = Some(e.ciphertext.clone());
            let dek = derive_dek_handle(
                p,
                &e.shared_secret.ikm(),
                &kem_ctx(&f, r.algorithm(), r.public()),
                "AES-256-CTR",
            );
            (e.ciphertext, dek.unwrap())
        }
    };
    assert_eq!(f.kem_ciphertext.as_deref(), Some(kem_ciphertext.as_slice()));
    f.iv = p.random_bytes(16).unwrap();
    f.ciphertext = p.encrypt("AES-256-CTR", &dek, &f.iv, plaintext).unwrap();
    f.tag = signer.tag(p, &f.signed_input());
    f
}

/// Mode B read: verify first, then decapsulate, derive the data key, and decrypt.
fn open_b(p: &Spy, r: &Recipient, signer: &Authenticator, f: &StoredField) -> Result<Vec<u8>, ()> {
    if !signer.check(p, &f.signed_input(), &f.tag) {
        return Err(());
    }
    let kc = f.kem_ciphertext.as_deref().ok_or(())?;
    let ctx = kem_ctx(f, r.algorithm(), r.public());
    let dek = match r {
        Recipient::MlKem(g) => {
            let z = p
                .kem_decapsulate("ML-KEM-768", &g.handle, kc)
                .map_err(|_| ())?;
            derive_dek_handle(p, &[&z], &ctx, "AES-256-CTR")
        }
        Recipient::Hybrid(g) => {
            let z = hybrid::decapsulate(p, p, &g.handle, kc).map_err(|_| ())?;
            derive_dek_handle(p, &z.ikm(), &ctx, "AES-256-CTR")
        }
    }
    .map_err(|_| ())?;
    p.decrypt("AES-256-CTR", &dek, &f.iv, &f.ciphertext)
        .map(|v| v.to_vec())
        .map_err(|_| ())
}

fn mode_b(recipient: Recipient) {
    let p = Spy::new();
    let signer = Authenticator::new(&p, "ML-DSA-65");
    let plaintext = b"account 1234-5678";

    let stored = protect_b(&p, &recipient, &signer, plaintext);
    assert_eq!(open_b(&p, &recipient, &signer, &stored).unwrap(), plaintext);
    let (decaps, decrypts) = (p.decapsulations(), p.decrypts());
    assert_eq!(decrypts, 1);

    for (what, t) in tampered(&stored) {
        assert_eq!(open_b(&p, &recipient, &signer, &t), Err(()), "{what}");
        assert_eq!(p.decapsulations(), decaps, "decapsulated after '{what}'");
        assert_eq!(p.decrypts(), decrypts, "decrypted after '{what}'");
    }
}

#[test]
fn mode_b_ml_kem_768_encrypt_then_sign_verify_before_decapsulate() {
    let p = Spy::new();
    mode_b(Recipient::MlKem(p.generate_key("ML-KEM-768").unwrap()));
}

#[test]
fn mode_b_hybrid_encrypt_then_sign_verify_before_decapsulate() {
    let p = Spy::new();
    mode_b(Recipient::Hybrid(hybrid::generate(&p, &p).unwrap()));
}
