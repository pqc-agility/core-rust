//! Reference vectors for the C ABI's sans-I/O form (`spec/conformance/vectors/core-operations-v1.json`).
//!
//! Every language package's native backend must give the same output as the Rust core for the
//! same input, keys, and steps in the same order. These vectors fix that output: each case is a
//! sequence of `Core` operations (JSON request in, JSON response or error out) together with a
//! tape of the randomness the operations used, so the outputs are reproducible byte for byte.
//!
//! The tape holds three kinds of entries, consumed in order:
//!
//! * `random`: the bytes of each `random_bytes` call (IVs, nonces, salts);
//! * `encapsulations`: for each KEM encapsulation, the algorithm, the SHA-256 of the public key,
//!   the ciphertext, and the shared secret;
//! * `signatures`: for each signature, the algorithm, the SHA-256 of the signed message, the
//!   context, and the signature.
//!
//! A replayed encapsulation or signature is returned only when the public key or message hashes
//! to the recorded value, so an implementation that signs or encapsulates anything else fails.
//! Handle identifiers (`keys_id`, `file_state_id`, `verified_id`) are opaque: the vectors write
//! them as `${name}` and implementations substitute their own.
//!
//! `cargo test -p pqc-agility-ffi --features kat --test core_vectors` checks the vectors;
//! with `PQCA_WRITE_VECTORS=1` it writes them anew (new keys and randomness).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    missing_docs
)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility::CoreHandle;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::memory::generate_key_material;
use pqc_agility_core::provider::{
    CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle, ProviderError,
    ProviderInfo, ProviderResult, SECRET,
};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;
use serde_json::{Value, json};
use zeroize::Zeroizing;

// ----------------------------------------------------------------------------- the tape

/// An algorithm and three byte strings: for an encapsulation the public key's SHA-256, the
/// ciphertext, and the shared secret; for a signature the message's SHA-256, the context, and the
/// signature.
type Entry = (String, Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Default)]
struct Tape {
    random: VecDeque<Vec<u8>>,
    encapsulations: VecDeque<Entry>,
    signatures: VecDeque<Entry>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

impl Tape {
    fn to_json(&self) -> Value {
        json!({
            "random": self.random.iter().map(|r| hex(r)).collect::<Vec<_>>(),
            "encapsulations": self.encapsulations.iter().map(|(a, pk, ct, ss)| json!({
                "algorithm": a, "public_key_sha256": hex(pk), "ciphertext": hex(ct),
                "shared_secret": hex(ss)})).collect::<Vec<_>>(),
            "signatures": self.signatures.iter().map(|(a, m, ctx, sig)| json!({
                "algorithm": a, "message_sha256": hex(m), "context": hex(ctx),
                "signature": hex(sig)})).collect::<Vec<_>>(),
        })
    }

    fn from_json(v: &Value) -> Self {
        let s = |e: &Value, k: &str| e[k].as_str().unwrap().to_owned();
        Self {
            random: v["random"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| unhex(r.as_str().unwrap()))
                .collect(),
            encapsulations: v["encapsulations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    (
                        s(e, "algorithm"),
                        unhex(&s(e, "public_key_sha256")),
                        unhex(&s(e, "ciphertext")),
                        unhex(&s(e, "shared_secret")),
                    )
                })
                .collect(),
            signatures: v["signatures"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    (
                        s(e, "algorithm"),
                        unhex(&s(e, "message_sha256")),
                        unhex(&s(e, "context")),
                        unhex(&s(e, "signature")),
                    )
                })
                .collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.random.is_empty() && self.encapsulations.is_empty() && self.signatures.is_empty()
    }
}

// ----------------------------------------------------------------------------- the provider

/// Wraps a provider: in record mode it delegates and writes the tape; in replay mode it answers
/// randomness, encapsulations, and signatures from the tape. Everything else is delegated.
struct Taped {
    inner: Box<dyn CryptoProvider>,
    tape: Arc<Mutex<Tape>>,
    record: bool,
}

fn replay_error(what: &'static str) -> ProviderError {
    ProviderError::InvalidInput(what)
}

impl Taped {
    fn sha256(&self, data: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.digest("SHA-256", data)
    }
}

impl CryptoProvider for Taped {
    fn info(&self) -> ProviderInfo {
        self.inner.info()
    }
    fn supports(&self, algorithm: &str) -> bool {
        self.inner.supports(algorithm)
    }
    fn is_validated(&self, algorithm: &str) -> bool {
        self.inner.is_validated(algorithm)
    }
    fn supports_signature_context(&self, algorithm: &str) -> bool {
        self.inner.supports_signature_context(algorithm)
    }
    fn random_bytes(&self, length: usize) -> ProviderResult<Vec<u8>> {
        let mut tape = self.tape.lock().unwrap();
        if self.record {
            let r = self.inner.random_bytes(length)?;
            tape.random.push_back(r.clone());
            return Ok(r);
        }
        let r = tape
            .random
            .pop_front()
            .ok_or(replay_error("tape: no randomness left"))?;
        if r.len() != length {
            return Err(replay_error("tape: randomness of another length"));
        }
        Ok(r)
    }
    fn generate_key(&self, algorithm: &str) -> ProviderResult<GeneratedKey> {
        self.inner.generate_key(algorithm)
    }
    fn import_key(&self, algorithm: &str, material: &[u8]) -> ProviderResult<KeyHandle> {
        self.inner.import_key(algorithm, material)
    }
    fn export_key(&self, key: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>> {
        self.inner.export_key(key)
    }
    fn encrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        plaintext: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        self.inner.encrypt(algorithm, key, iv, plaintext)
    }
    fn decrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        self.inner.decrypt(algorithm, key, iv, ciphertext)
    }
    fn mac(&self, algorithm: &str, key: &KeyHandle, data: &[u8]) -> ProviderResult<Vec<u8>> {
        self.inner.mac(algorithm, key, data)
    }
    fn mac_verify(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool> {
        self.inner.mac_verify(algorithm, key, data, tag)
    }
    fn hash(&self, algorithm: &str) -> ProviderResult<Box<dyn IncrementalHash>> {
        self.inner.hash(algorithm)
    }
    fn hkdf(
        &self,
        algorithm: &str,
        ikm: &[&KeyHandle],
        salt: &[u8],
        info: &[u8],
        output_algorithm: &str,
        length: usize,
    ) -> ProviderResult<KeyHandle> {
        self.inner
            .hkdf(algorithm, ikm, salt, info, output_algorithm, length)
    }
    fn wrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        key: &KeyHandle,
    ) -> ProviderResult<Vec<u8>> {
        self.inner.wrap_key(algorithm, kek, key)
    }
    fn unwrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        wrapped: &[u8],
        key_algorithm: &str,
    ) -> ProviderResult<KeyHandle> {
        self.inner
            .unwrap_key(algorithm, kek, wrapped, key_algorithm)
    }
    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation> {
        let pk_hash = self.sha256(public_key)?;
        if self.record {
            let e = self.inner.kem_encapsulate(algorithm, public_key)?;
            let ss = self.inner.export_key(&e.shared_secret)?;
            self.tape.lock().unwrap().encapsulations.push_back((
                algorithm.to_owned(),
                pk_hash,
                e.ciphertext.clone(),
                ss.to_vec(),
            ));
            return Ok(e);
        }
        let (a, pk, ct, ss) = self
            .tape
            .lock()
            .unwrap()
            .encapsulations
            .pop_front()
            .ok_or(replay_error("tape: no encapsulation left"))?;
        if a != algorithm || pk != pk_hash {
            return Err(replay_error("tape: encapsulation to another key"));
        }
        Ok(Encapsulation {
            ciphertext: ct,
            shared_secret: self.inner.import_key(SECRET, &ss)?,
        })
    }
    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        ciphertext: &[u8],
    ) -> ProviderResult<KeyHandle> {
        self.inner
            .kem_decapsulate(algorithm, private_key, ciphertext)
    }
    fn sign(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        message: &[u8],
        context: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        let m = self.sha256(message)?;
        if self.record {
            let sig = self.inner.sign(algorithm, private_key, message, context)?;
            self.tape.lock().unwrap().signatures.push_back((
                algorithm.to_owned(),
                m,
                context.to_vec(),
                sig.clone(),
            ));
            return Ok(sig);
        }
        let (a, rm, ctx, sig) = self
            .tape
            .lock()
            .unwrap()
            .signatures
            .pop_front()
            .ok_or(replay_error("tape: no signature left"))?;
        if a != algorithm || rm != m || ctx != context {
            return Err(replay_error("tape: signature over another message"));
        }
        Ok(sig)
    }
    fn verify(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> ProviderResult<bool> {
        self.inner
            .verify(algorithm, public_key, message, signature, context)
    }
}

fn plain_chain() -> Arc<ProviderChain> {
    Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ))
}

fn taped_chain(tape: &Arc<Mutex<Tape>>, record: bool) -> Arc<ProviderChain> {
    let wrap = |inner: Box<dyn CryptoProvider>| -> Arc<dyn CryptoProvider> {
        Arc::new(Taped {
            inner,
            tape: tape.clone(),
            record,
        })
    };
    Arc::new(ProviderChain::new(
        vec![
            wrap(Box::new(AwsLcProvider::new().unwrap())),
            wrap(Box::new(RustCryptoProvider::new())),
        ],
        false,
    ))
}

// ----------------------------------------------------------------------------- recording

/// Replaces every string equal to a captured identifier by `${name}`.
fn abstract_ids(v: &Value, ids: &HashMap<String, String>) -> Value {
    match v {
        Value::String(s) => match ids.get(s) {
            Some(name) => Value::String(format!("${{{name}}}")),
            None => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(|x| abstract_ids(x, ids)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), abstract_ids(x, ids)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// Expands `$repeat:<hex byte>:<count>` strings into the base64 of that many bytes, so limit
/// cases stay small in the vectors file.
fn expand(v: &Value) -> Value {
    match v {
        Value::String(s) if s.starts_with("$repeat:") => {
            let mut parts = s.splitn(3, ':').skip(1);
            let byte = u8::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let count: usize = parts.next().unwrap().parse().unwrap();
            Value::String(B64.encode(vec![byte; count]))
        }
        Value::Array(a) => Value::Array(a.iter().map(expand).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), expand(x))).collect()),
        _ => v.clone(),
    }
}

/// Base64 strings longer than this are recorded as `$sha256:<hex>:<length>` of their bytes.
const LONG: usize = 64 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&plain_chain()
        .provider(0)
        .unwrap()
        .digest("SHA-256", bytes)
        .unwrap())
}

/// Replaces long base64 strings by the SHA-256 and length of their bytes.
fn shorten(v: &Value) -> Value {
    match v {
        Value::String(s) if s.len() > LONG => match B64.decode(s) {
            Ok(bytes) => Value::String(format!("$sha256:{}:{}", sha256_hex(&bytes), bytes.len())),
            Err(_) => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(shorten).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), shorten(x))).collect()),
        _ => v.clone(),
    }
}

/// Runs one case's steps against a core handle and writes them down.
struct Recorder {
    core: CoreHandle,
    steps: Vec<Value>,
    ids: HashMap<String, String>,
}

impl Recorder {
    fn call(&mut self, operation: &str, request: Value) -> Result<Value, (String, String)> {
        let result = self
            .core
            .call(operation, &expand(&request).to_string())
            .map(|s| serde_json::from_str::<Value>(&s).unwrap())
            .map_err(|e| (e.reason, e.message));
        let mut step =
            json!({"operation": operation, "request": abstract_ids(&request, &self.ids)});
        match &result {
            Ok(response) => {
                // Opaque identifiers returned by this step are captured under their field name.
                if let Value::Object(o) = response {
                    for key in ["keys_id", "file_state_id", "verified_id"] {
                        if let Some(Value::String(id)) = o.get(key) {
                            let name = format!("{key}_{}", self.ids.len() + 1);
                            self.ids.insert(id.clone(), name);
                        }
                    }
                }
                step["response"] = shorten(&abstract_ids(response, &self.ids));
            }
            Err((reason, message)) => {
                step["error"] = json!({"reason": reason, "message": message});
            }
        }
        self.steps.push(step);
        result
    }

    fn ok(&mut self, operation: &str, request: Value) -> Value {
        self.call(operation, request)
            .unwrap_or_else(|e| panic!("{operation}: {e:?}"))
    }

    fn err(&mut self, operation: &str, request: Value) -> String {
        match self.call(operation, request) {
            Ok(v) => panic!("{operation} should fail: {v}"),
            Err((reason, _)) => reason,
        }
    }
}

// ----------------------------------------------------------------------------- the cases

const CONFIG: &str = r#"{"config_version": 1, "profile": "development", "io": "native"}"#;
const ORG: &str = "0190f1a2-0000-7000-8000-00000000000a";
const ROW: &str = "0190f1a2-0000-7000-8000-000000000001";

fn b64(b: &[u8]) -> String {
    B64.encode(b)
}

fn with(mut v: Value, extra: Value) -> Value {
    if let (Value::Object(a), Value::Object(b)) = (&mut v, extra) {
        a.extend(b);
    }
    v
}

fn binding(label: &str, version: u32) -> Value {
    json!({"org_id": ORG, "key_label": label, "key_version": version})
}

/// Key material for one case, generated once when the vectors are written.
fn key(chain: &ProviderChain, algorithm: &str) -> (String, String) {
    let (secret, public) = generate_key_material(chain, algorithm).unwrap();
    (b64(&secret), b64(&public))
}

/// Flips one bit of a base64 value.
fn flip(b64_value: &Value, at: usize) -> Value {
    let mut b = B64.decode(b64_value.as_str().unwrap()).unwrap();
    let i = at % b.len();
    b[i] ^= 0x01;
    json!(B64.encode(b))
}

type CaseFn = fn(&mut Recorder, &ProviderChain);

/// Mode A: symmetric encryption, a MAC, and blind indexes.
fn field_mode_a(r: &mut Recorder, keygen: &ProviderChain) {
    for (cipher, mac, bi) in [
        ("AES-256-CTR", "HMAC-SHA512", "HMAC-SHA256"),
        ("AES-256-CTR", "HMAC-SHA384", "HMAC-SHA512"),
    ] {
        let (enc, _) = key(keygen, cipher);
        let (auth, _) = key(keygen, mac);
        let (index, _) = key(keygen, bi);
        let keys = r.ok(
            "import_field_keys",
            json!({
                "encryption": {"binding": binding("patients", 1), "status": "active",
                               "cipher": cipher, "mode": "symmetric", "key_b64": enc},
                "authentication": {"binding": binding("patients", 1), "status": "active",
                                   "algorithm": mac, "secret_b64": auth},
                "blind_index": [{"binding": binding("patients", 1), "status": "active",
                                 "algorithm": bi, "key_b64": index}],
            }),
        );
        let id = keys["keys_id"].clone();
        let field =
            json!({"keys_id": id, "table": "patients", "column": "mrn", "record_pk": [ROW]});
        for plaintext in [
            &b""[..],
            b"MRN-0001",
            "Ünïcode ✓".as_bytes(),
            &[0u8; 1000][..],
        ] {
            let v = r.ok(
                "protect_field",
                with(
                    field.clone(),
                    json!({"plaintext_b64": b64(plaintext), "normalized_for_index": "mrn-0001"}),
                ),
            );
            r.ok(
                "open_field",
                with(field.clone(), json!({"value": v.clone()})),
            );
            let mut bad = v.clone();
            bad["signature_b64"] = flip(&v["signature_b64"], 3);
            r.err("open_field", with(field.clone(), json!({"value": bad})));
            if !plaintext.is_empty() {
                let mut bad = v.clone();
                bad["ciphertext_b64"] = flip(&v["ciphertext_b64"], 20);
                r.err("open_field", with(field.clone(), json!({"value": bad})));
            }
            let other = with(field.clone(), json!({"column": "name"}));
            r.err("open_field", with(other, json!({"value": v.clone()})));
        }
        // With a row version, a value from an older row version is refused.
        let v = r.ok(
            "protect_field",
            with(
                field.clone(),
                json!({"plaintext_b64": b64(b"x"), "row_version": 7}),
            ),
        );
        r.ok(
            "open_field",
            with(field.clone(), json!({"row_version": 7, "value": v.clone()})),
        );
        r.err(
            "open_field",
            with(field.clone(), json!({"row_version": 8, "value": v})),
        );
        r.ok(
            "blind_indexes",
            json!({"keys_id": id, "table": "patients", "column": "mrn", "normalized": "mrn-0001"}),
        );
        r.ok("release_keys", json!({"keys_id": id}));
    }
}

/// Mode B: a KEM per value, signed with a signature algorithm.
fn field_mode_b(r: &mut Recorder, keygen: &ProviderChain) {
    for (kem, sig) in [
        ("ML-KEM-768", "ML-DSA-65"),
        ("ML-KEM-1024", "ML-DSA-87"),
        ("X25519MLKEM768", "MLDSA65-Ed25519-SHA512"),
        ("ML-KEM-1024", "MLDSA87-ECDSA-P384-SHA512"),
        ("ML-KEM-1024", "MLDSA87-Ed448-SHAKE256"),
        ("ML-KEM-768", "SLH-DSA-SHA2-128s"),
    ] {
        let (kem_sk, kem_pk) = key(keygen, kem);
        let (ds_sk, ds_pk) = key(keygen, sig);
        let keys = |private: bool| {
            let mut enc = json!({"binding": binding("claims", 2), "status": "active",
                                 "cipher": "AES-256-CTR", "mode": "kem", "algorithm": kem,
                                 "public_key_b64": kem_pk});
            if private {
                enc["private_key_b64"] = json!(kem_sk);
            }
            json!({"encryption": enc,
                   "authentication": {"binding": binding("claims", 2), "status": "active",
                                      "algorithm": sig, "secret_b64": ds_sk,
                                      "public_key_b64": ds_pk}})
        };
        let writer = r.ok("import_field_keys", keys(false))["keys_id"].clone();
        let reader = r.ok("import_field_keys", keys(true))["keys_id"].clone();
        let field = |id: &Value| json!({"keys_id": id, "table": "claims", "column": "diagnosis", "record_pk": [ROW, "2"]});
        let v = r.ok(
            "protect_field",
            with(
                field(&writer),
                json!({"plaintext_b64": b64(b"J45.909 asthma")}),
            ),
        );
        r.err(
            "open_field",
            with(field(&writer), json!({"value": v.clone()})),
        );
        r.ok(
            "open_field",
            with(field(&reader), json!({"value": v.clone()})),
        );
        let mut bad = v.clone();
        bad["ciphertext_b64"] = flip(&v["ciphertext_b64"], 5);
        r.err("open_field", with(field(&reader), json!({"value": bad})));
        let mut bad = v.clone();
        bad["signature_b64"] = flip(&v["signature_b64"], 9);
        r.err("open_field", with(field(&reader), json!({"value": bad})));
    }
}

/// Log fields.
fn log_fields(r: &mut Recorder, keygen: &ProviderChain) {
    let (enc, _) = key(keygen, "AES-256-CTR");
    let (auth, _) = key(keygen, "HMAC-SHA512");
    let id = r.ok(
        "import_field_keys",
        json!({
            "encryption": {"binding": binding("logs", 1), "status": "active",
                           "cipher": "AES-256-CTR", "mode": "symmetric", "key_b64": enc},
            "authentication": {"binding": binding("logs", 1), "status": "active",
                               "algorithm": "HMAC-SHA512", "secret_b64": auth},
        }),
    )["keys_id"]
        .clone();
    let ctx = json!({"keys_id": id, "log_stream": "api", "field_name": "email",
                     "log_event_id": "0190f1a2-0000-7000-8000-0000000000e1"});
    let v = r.ok(
        "protect_log_field",
        with(ctx.clone(), json!({"plaintext_b64": b64(b"a@b.example")})),
    );
    r.ok(
        "open_log_field",
        with(ctx.clone(), json!({"value": v.clone()})),
    );
    let mut other = ctx.clone();
    other["field_name"] = json!("phone");
    r.err("open_log_field", with(other, json!({"value": v.clone()})));
    let mut other = ctx;
    other["log_event_id"] = json!("0190f1a2-0000-7000-8000-0000000000e2");
    r.err("open_log_field", with(other, json!({"value": v})));
}

fn mode_a_keys(r: &mut Recorder, keygen: &ProviderChain, label: &str, status: &str) -> Value {
    let (enc, _) = key(keygen, "AES-256-CTR");
    let (auth, _) = key(keygen, "HMAC-SHA512");
    let (index, _) = key(keygen, "HMAC-SHA256");
    r.ok(
        "import_field_keys",
        json!({
            "encryption": {"binding": binding(label, 1), "status": status,
                           "cipher": "AES-256-CTR", "mode": "symmetric", "key_b64": enc},
            "authentication": {"binding": binding(label, 1), "status": status,
                               "algorithm": "HMAC-SHA512", "secret_b64": auth},
            "blind_index": [{"binding": binding(label, 1), "status": status,
                             "algorithm": "HMAC-SHA256", "key_b64": index}],
        }),
    )["keys_id"]
        .clone()
}

/// Mode C: the value is encrypted with the data subject's key, verified before that key is used.
fn subject_fields(r: &mut Recorder, keygen: &ProviderChain) {
    let purpose = mode_a_keys(r, keygen, "patients", "active");
    let (subject_key, _) = key(keygen, "AES-256-CTR");
    let (other_key, _) = key(keygen, "AES-256-CTR");
    let subject = json!({"data_subject_id": "0190f1a2-0000-7000-8000-0000000000d4",
                         "subject_key_id": "0190f1a2-0000-7000-8000-0000000000d5"});
    let field = with(
        json!({"keys_id": purpose, "table": "patients", "column": "mrn", "record_pk": [ROW]}),
        subject.clone(),
    );
    let v = r.ok(
        "protect_subject_field",
        with(
            field.clone(),
            json!({"subject_key_b64": subject_key, "plaintext_b64": b64(b"diagnosis"),
                   "normalized_for_index": "diagnosis"}),
        ),
    );
    let verified = r.ok(
        "verify_subject_field",
        with(field.clone(), json!({"value": v.clone()})),
    );
    let id = verified["verified_id"].clone();
    r.err(
        "decrypt_subject_field",
        json!({"verified_id": id, "subject_key_b64": other_key}),
    );
    let verified = r.ok(
        "verify_subject_field",
        with(field.clone(), json!({"value": v.clone()})),
    );
    let id = verified["verified_id"].clone();
    r.ok(
        "decrypt_subject_field",
        json!({"verified_id": id, "subject_key_b64": subject_key}),
    );
    r.err(
        "decrypt_subject_field",
        json!({"verified_id": id, "subject_key_b64": subject_key}),
    );
    let mut bad = v.clone();
    bad["signature_b64"] = flip(&v["signature_b64"], 0);
    r.err(
        "verify_subject_field",
        with(field.clone(), json!({"value": bad})),
    );
    let mut other = field.clone();
    other["subject_key_id"] = json!("0190f1a2-0000-7000-8000-0000000000d6");
    r.err(
        "verify_subject_field",
        with(other, json!({"value": v.clone()})),
    );
    let mut other = field;
    other["data_subject_id"] = json!("0190f1a2-0000-7000-8000-0000000000d7");
    r.err("verify_subject_field", with(other, json!({"value": v})));
}

/// Wire envelopes between two organizations: seal, parse, open, and every refusal.
fn wire_envelopes(r: &mut Recorder, keygen: &ProviderChain) {
    let sender = "0190f1a2-0000-7000-8000-0000000000a1";
    let receiver = "0190f1a2-0000-7000-8000-0000000000b2";
    for (kem, sig) in [
        ("ML-KEM-768", "ML-DSA-65"),
        ("X25519MLKEM768", "MLDSA65-Ed25519-SHA512"),
        ("ML-KEM-1024", "MLDSA87-ECDSA-P384-SHA512"),
    ] {
        let sb = json!({"org_id": sender, "key_label": "payments-sign", "key_version": 1});
        let rb = json!({"org_id": receiver, "key_label": "payments-in", "key_version": 2});
        let (ds_sk, ds_pk) = key(keygen, sig);
        let (kem_sk, kem_pk) = key(keygen, kem);
        let signer = |secret: bool| {
            let mut a = json!({"binding": sb, "status": "active", "algorithm": sig,
                               "public_key_b64": ds_pk});
            if secret {
                a["secret_b64"] = json!(ds_sk);
            }
            a
        };
        let recipient = |private: bool| {
            let mut e = json!({"binding": rb, "status": "active", "cipher": "AES-256-CTR",
                               "mode": "kem", "algorithm": kem, "public_key_b64": kem_pk});
            if private {
                e["private_key_b64"] = json!(kem_sk);
            }
            e
        };
        let send = r.ok(
            "import_wire_keys",
            json!({"signer": signer(true), "recipient": recipient(false)}),
        )["keys_id"]
            .clone();
        let recv = r.ok(
            "import_wire_keys",
            json!({"signer": signer(false), "recipient": recipient(true)}),
        )["keys_id"]
            .clone();
        let now: u64 = 1_790_000_000_000;
        let header = json!({"channel": "b2b", "sender_org_id": sender, "receiver_org_id": receiver,
            "signer_key_label": "payments-sign", "signer_key_version": 1,
            "recipient_key_label": "payments-in", "recipient_key_version": 2,
            "message_id": "0190f1a2-0000-7000-8000-0000000000c3", "endpoint": "POST /v1/payments",
            "timestamp_epoch_ms": now.to_string()});
        let sealed = r.ok(
            "seal_wire",
            json!({"keys_id": send, "header": header, "payload_b64": b64(b"{\"amount\":\"10.00\"}")}),
        );
        let env = sealed["envelope"].as_str().unwrap().to_owned();
        r.ok("parse_wire", json!({"envelope": env}));
        let open = |keys: &Value, envelope: &str, extra: Value| {
            with(
                json!({"keys_id": keys, "envelope": envelope, "receiver_org_id": receiver,
                       "channel": "b2b", "now_epoch_ms": now + 1000, "window_ms": 300_000,
                       "endpoint": "POST /v1/payments"}),
                extra,
            )
        };
        r.ok("open_wire", open(&recv, &env, json!({})));
        r.err(
            "open_wire",
            open(&recv, &env, json!({"message_id_seen": true})),
        );
        r.err(
            "open_wire",
            open(&recv, &env, json!({"now_epoch_ms": now + 600_000})),
        );
        r.err(
            "open_wire",
            open(&recv, &env, json!({"endpoint": "POST /v1/refunds"})),
        );
        r.err(
            "open_wire",
            open(&recv, &env, json!({"channel": "internal"})),
        );
        r.err(
            "open_wire",
            open(
                &recv,
                &env,
                json!({"receiver_org_id": "0190f1a2-0000-7000-8000-0000000000b3"}),
            ),
        );
        r.err("open_wire", open(&send, &env, json!({})));
        let mut tampered: Value = serde_json::from_str(&env).unwrap();
        tampered["ciphertext"] = flip(&tampered["ciphertext"], 0);
        r.err("open_wire", open(&recv, &tampered.to_string(), json!({})));
        let doubled = format!(
            "{{\"message_id\":\"forged\",{}",
            env.strip_prefix('{').unwrap()
        );
        r.err("open_wire", open(&recv, &doubled, json!({})));
        r.err("parse_wire", json!({"envelope": "{}"}));
        r.err("parse_wire", json!({"envelope": "not json"}));
    }
}

/// Files: sealing, opening whole and by range, stream verification, and tampering.
fn files(r: &mut Recorder, keygen: &ProviderChain) {
    let plaintext: Vec<u8> = (0u8..80).collect();
    let mode_a = mode_a_keys(r, keygen, "documents", "active");
    let (kem_sk, kem_pk) = key(keygen, "ML-KEM-768");
    let (ds_sk, ds_pk) = key(keygen, "ML-DSA-65");
    let mode_b = r.ok(
        "import_field_keys",
        json!({
            "encryption": {"binding": binding("documents", 2), "status": "active",
                           "cipher": "AES-256-CTR", "mode": "kem", "algorithm": "ML-KEM-768",
                           "public_key_b64": kem_pk, "private_key_b64": kem_sk},
            "authentication": {"binding": binding("documents", 2), "status": "active",
                               "algorithm": "ML-DSA-65", "secret_b64": ds_sk,
                               "public_key_b64": ds_pk}}),
    )["keys_id"]
        .clone();
    let d = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
    for keys in [mode_a, mode_b] {
        let start = r.ok(
            "seal_file_start",
            json!({"keys_id": keys, "file_id": "0190f1a2-0000-7000-8000-0000000000f1",
                   "chunk_size": 32}),
        );
        let id = start["file_state_id"].clone();
        let prefix = d(&start["prefix_b64"]);
        let mut body = Vec::new();
        let chunks: Vec<&[u8]> = plaintext.chunks(32).collect();
        for (i, c) in chunks.iter().enumerate() {
            let out = r.ok(
                "seal_file_chunk",
                json!({"file_state_id": id, "plaintext_b64": b64(c),
                       "is_final": i + 1 == chunks.len()}),
            );
            body.extend(d(&out["ciphertext_b64"]));
        }
        let fin = r.ok("seal_file_finish", json!({"file_state_id": id}));
        let suffix = d(&fin["suffix_b64"]);
        let mut object = prefix.clone();
        object.extend(&body);
        object.extend(&suffix);
        let plen = r.ok("file_prefix_length", json!({"head_b64": b64(&object[..8])}))["length"]
            .as_u64()
            .unwrap() as usize;
        let tail = &object[object.len() - 8..];
        let flen: usize = r.ok("file_footer_length", json!({"tail_b64": b64(tail)}))["length"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(plen, prefix.len());
        let footer = object[object.len() - 8 - flen..object.len() - 8].to_vec();
        let open = r.ok(
            "open_file_start",
            json!({"keys_id": keys, "prefix_b64": b64(&prefix), "footer_b64": b64(&footer)}),
        );
        let oid = open["file_state_id"].clone();
        for (i, c) in body.chunks(32).enumerate() {
            r.ok(
                "open_file_chunk",
                json!({"file_state_id": oid, "index": i, "ciphertext_b64": b64(c)}),
            );
        }
        r.ok(
            "file_chunks_for_range",
            json!({"file_state_id": oid, "offset": 40, "length": 30}),
        );
        r.ok(
            "file_chunk_location",
            json!({"file_state_id": oid, "index": 2}),
        );
        let mut bad = body[64..].to_vec();
        bad[0] ^= 1;
        r.err(
            "open_file_chunk",
            json!({"file_state_id": oid, "index": 2, "ciphertext_b64": b64(&bad)}),
        );
        r.err(
            "open_file_chunk",
            json!({"file_state_id": oid, "index": 1, "ciphertext_b64": b64(&body[64..])}),
        );
        let mut bad_footer = footer.clone();
        bad_footer[3] ^= 1;
        r.err(
            "open_file_start",
            json!({"keys_id": keys, "prefix_b64": b64(&prefix), "footer_b64": b64(&bad_footer)}),
        );
        let v = r.ok(
            "verify_file_start",
            json!({"keys_id": keys, "prefix_b64": b64(&prefix)}),
        );
        let vid = v["file_state_id"].clone();
        let parts: Vec<&[u8]> = body.chunks(32).collect();
        for (i, c) in parts.iter().enumerate() {
            r.ok(
                "verify_file_chunk",
                json!({"file_state_id": vid, "ciphertext_b64": b64(c),
                       "is_final": i + 1 == parts.len()}),
            );
        }
        r.ok(
            "verify_file_finish",
            json!({"file_state_id": vid, "footer_b64": b64(&footer)}),
        );
        r.err(
            "seal_file_chunk",
            json!({"file_state_id": oid, "plaintext_b64": b64(b"x")}),
        );
        r.ok("file_close", json!({"file_state_id": oid}));
        r.ok("file_close", json!({"file_state_id": oid}));
    }
}

/// Single primitives (the provider form), for every algorithm the core serves.
fn primitives(r: &mut Recorder, keygen: &ProviderChain) {
    for alg in ["SHA-256", "SHA-384", "SHA-512"] {
        for data in [&b""[..], b"abc", &[0x61u8; 1000][..]] {
            r.ok("digest", json!({"algorithm": alg, "data_b64": b64(data)}));
        }
    }
    for alg in ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512", "KMAC256"] {
        let (k, _) = key(keygen, alg);
        let t = r.ok(
            "mac",
            json!({"algorithm": alg, "key_b64": k, "data_b64": b64(b"data")}),
        );
        r.ok(
            "mac_verify",
            json!({"algorithm": alg, "key_b64": k, "data_b64": b64(b"data"), "tag_b64": t["tag_b64"]}),
        );
        r.ok(
            "mac_verify",
            json!({"algorithm": alg, "key_b64": k, "data_b64": b64(b"datA"), "tag_b64": t["tag_b64"]}),
        );
    }
    let (k, _) = key(keygen, "AES-256-CTR");
    let iv = b64(&[7u8; 16]);
    let c = r.ok(
        "encrypt",
        json!({"algorithm": "AES-256-CTR", "key_b64": k, "iv_b64": iv, "data_b64": b64(b"plaintext")}),
    );
    r.ok(
        "decrypt",
        json!({"algorithm": "AES-256-CTR", "key_b64": k, "iv_b64": iv, "data_b64": c["data_b64"]}),
    );
    for alg in ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"] {
        let (sk, pk) = key(keygen, alg);
        let e = r.ok(
            "kem_encapsulate",
            json!({"algorithm": alg, "public_key_b64": pk}),
        );
        r.ok(
            "kem_decapsulate",
            json!({"algorithm": alg, "private_key_b64": sk, "ciphertext_b64": e["ciphertext_b64"]}),
        );
    }
    for alg in [
        "ML-DSA-65",
        "ML-DSA-87",
        "MLDSA65-Ed25519-SHA512",
        "MLDSA87-ECDSA-P384-SHA512",
        "MLDSA87-Ed448-SHAKE256",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-256s",
    ] {
        let (sk, pk) = key(keygen, alg);
        let msg = b64(b"canonical signed input");
        let s = r.ok(
            "sign",
            json!({"algorithm": alg, "private_key_b64": sk, "message_b64": msg}),
        );
        r.ok(
            "verify",
            json!({"algorithm": alg, "public_key_b64": pk, "message_b64": msg,
                   "signature_b64": s["signature_b64"]}),
        );
        r.ok(
            "verify",
            json!({"algorithm": alg, "public_key_b64": pk, "message_b64": b64(b"another input"),
                   "signature_b64": s["signature_b64"]}),
        );
    }
    r.ok("random_bytes", json!({"length": 32}));
    r.err("random_bytes", json!({"length": 0}));
    for (op, alg) in [
        ("generate_key", "Ed25519"),
        ("generate_key", "X25519"),
        ("generate_key", "RSA-4096"),
        ("generate_key", "SLH-DSA-SHA2-128s"),
        ("generate_key", "MD5"),
        ("digest", "HMAC-SHA256"),
        ("sign", "ML-KEM-768"),
    ] {
        // Only the fields each operation reads, so the algorithm check is what refuses it.
        let request = match op {
            "digest" => json!({"algorithm": alg, "data_b64": ""}),
            "sign" => json!({"algorithm": alg, "private_key_b64": "", "message_b64": ""}),
            _ => json!({"algorithm": alg}),
        };
        r.err(op, request);
    }
}

/// Key statuses, substituted keys, and malformed requests.
fn keys_and_requests(r: &mut Recorder, keygen: &ProviderChain) {
    for status in [
        "verify_decrypt_only",
        "compromised_revoked",
        "disabled",
        "destroyed",
    ] {
        let id = mode_a_keys(r, keygen, "patients", status);
        let field =
            json!({"keys_id": id, "table": "patients", "column": "mrn", "record_pk": [ROW]});
        r.err(
            "protect_field",
            with(field.clone(), json!({"plaintext_b64": b64(b"x")})),
        );
        r.call(
            "blind_indexes",
            json!({"keys_id": id, "table": "patients", "column": "mrn", "normalized": "x"}),
        )
        .ok();
    }
    let (ds_sk, _) = key(keygen, "ML-DSA-65");
    let (_, other_pk) = key(keygen, "ML-DSA-65");
    let (_, kem_pk) = key(keygen, "ML-KEM-768");
    r.err(
        "import_field_keys",
        json!({"encryption": {"binding": binding("claims", 1), "status": "active",
                              "cipher": "AES-256-CTR", "mode": "kem", "algorithm": "ML-KEM-768",
                              "public_key_b64": kem_pk},
               "authentication": {"binding": binding("claims", 1), "status": "active",
                                  "algorithm": "ML-DSA-65", "secret_b64": ds_sk,
                                  "public_key_b64": other_pk}}),
    );
    let id = mode_a_keys(r, keygen, "patients", "active");
    let field = json!({"keys_id": id, "table": "patients", "column": "mrn", "record_pk": [ROW]});
    // A missing or malformed field, and a field the operation does not read.
    for request in [
        field.clone(),
        with(field.clone(), json!({"plaintext_b64": "not base64!"})),
        with(field.clone(), json!({"plaintext_b64": "", "extra": 1})),
    ] {
        r.err("protect_field", request);
    }
    for request in [
        field.clone(),
        with(field.clone(), json!({"value": {}})),
        with(field.clone(), json!({"value": {}, "extra": 1})),
    ] {
        r.err("open_field", request);
    }
    r.err(
        "protect_field",
        json!({"keys_id": "0190f1a2-0000-7000-8000-0000000000ff", "table": "patients",
               "column": "mrn", "record_pk": [ROW], "plaintext_b64": ""}),
    );
    r.err("no_such_operation", json!({}));
    // Limits: names, record keys, and plaintext size, at the limit and one past it.
    let name = |n: usize| "c".repeat(n);
    for n in [128, 129] {
        r.call(
            "protect_field",
            json!({"keys_id": id, "table": "patients", "column": name(n), "record_pk": [ROW],
                   "plaintext_b64": ""}),
        )
        .ok();
    }
    for n in [16, 17] {
        let parts: Vec<String> = (0..n).map(|i| format!("{i}")).collect();
        r.call(
            "protect_field",
            json!({"keys_id": id, "table": "patients", "column": "mrn", "record_pk": parts,
                   "plaintext_b64": ""}),
        )
        .ok();
    }
    for n in [255, 256] {
        r.call(
            "protect_field",
            json!({"keys_id": id, "table": "patients", "column": "mrn", "record_pk": [name(n)],
                   "plaintext_b64": ""}),
        )
        .ok();
    }
    for n in [4 * 1024 * 1024, 4 * 1024 * 1024 + 1] {
        r.call(
            "protect_field",
            with(
                field.clone(),
                json!({"plaintext_b64": format!("$repeat:41:{n}")}),
            ),
        )
        .ok();
    }
}

const CASES: &[(&str, &str, CaseFn)] = &[
    (
        "field-mode-a",
        "Mode A fields: AES-256-CTR with HMAC; blind indexes; tampering; row versions",
        field_mode_a,
    ),
    (
        "field-mode-b",
        "Mode B fields: ML-KEM and hybrid KEMs; ML-DSA, composite, and SLH-DSA signatures",
        field_mode_b,
    ),
    (
        "log-fields",
        "Log fields bound to stream, field name, and event",
        log_fields,
    ),
    (
        "subject-fields",
        "Mode C: verify before the subject key; commitment; single-use verification",
        subject_fields,
    ),
    (
        "wire-envelopes",
        "Wire envelopes: seal, parse, open; replay, time window, context, tampering, duplicate names",
        wire_envelopes,
    ),
    (
        "files",
        "Files: seal, open by chunk and range, stream verification, tampering",
        files,
    ),
    (
        "primitives",
        "Single primitives for every algorithm the core serves; refusals",
        primitives,
    ),
    (
        "keys-and-requests",
        "Key statuses, a substituted signing key, malformed requests, and limits",
        keys_and_requests,
    ),
];

// ----------------------------------------------------------------------------- checking

fn substitute(v: &Value, vars: &HashMap<String, Value>) -> Value {
    match v {
        Value::String(s) if s.starts_with("${") && s.ends_with('}') => vars
            .get(&s[2..s.len() - 1])
            .cloned()
            .unwrap_or_else(|| v.clone()),
        Value::Array(a) => Value::Array(a.iter().map(|x| substitute(x, vars)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), substitute(x, vars)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// Compares a response with the expected one; a `${name}` not yet bound binds the actual value.
fn matches(expected: &Value, actual: &Value, vars: &mut HashMap<String, Value>) -> bool {
    match (expected, actual) {
        (Value::String(s), _) if s.starts_with("${") && s.ends_with('}') => {
            let name = s[2..s.len() - 1].to_owned();
            match vars.get(&name) {
                Some(bound) => bound == actual,
                None => {
                    vars.insert(name, actual.clone());
                    true
                }
            }
        }
        (Value::String(s), Value::String(actual)) if s.starts_with("$sha256:") => B64
            .decode(actual)
            .is_ok_and(|bytes| *s == format!("$sha256:{}:{}", sha256_hex(&bytes), bytes.len())),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| matches(x, y, vars))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, x)| b.get(k).is_some_and(|y| matches(x, y, vars)))
        }
        _ => expected == actual,
    }
}

fn check_case(case: &Value) {
    let id = case["id"].as_str().unwrap();
    let tape = Arc::new(Mutex::new(Tape::from_json(&case["tape"])));
    let core = CoreHandle::open_for_vectors(&case["config"].to_string(), taped_chain(&tape, false))
        .unwrap();
    let mut vars = HashMap::new();
    for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let op = step["operation"].as_str().unwrap();
        let request = expand(&substitute(&step["request"], &vars));
        let result = core.call(op, &request.to_string());
        match (result, step.get("response"), step.get("error")) {
            (Ok(s), Some(expected), None) => {
                let actual: Value = serde_json::from_str(&s).unwrap();
                assert!(
                    matches(expected, &actual, &mut vars),
                    "{id} step {i} ({op}): got {actual}, expected {expected}"
                );
            }
            (Err(e), None, Some(expected)) => {
                assert_eq!(
                    json!({"reason": e.reason, "message": e.message}),
                    *expected,
                    "{id} step {i} ({op})"
                );
            }
            (Ok(s), _, _) => panic!("{id} step {i} ({op}): succeeded with {}", *s),
            (Err(e), _, _) => panic!("{id} step {i} ({op}): failed with {e:?}"),
        }
    }
    assert!(tape.lock().unwrap().is_empty(), "{id}: tape not used up");
}

fn vectors_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/conformance/vectors/core-operations-v1.json")
}

fn write_vectors() {
    let keygen = plain_chain();
    let config: Value = serde_json::from_str(CONFIG).unwrap();
    let mut cases = Vec::new();
    for (id, description, run) in CASES {
        let tape = Arc::new(Mutex::new(Tape::default()));
        let core = CoreHandle::open_for_vectors(CONFIG, taped_chain(&tape, true)).unwrap();
        let mut r = Recorder {
            core,
            steps: Vec::new(),
            ids: HashMap::new(),
        };
        run(&mut r, &keygen);
        let tape = tape.lock().unwrap().to_json();
        cases.push(
            json!({"id": id, "description": description, "config": config,
                          "tape": tape, "steps": r.steps}),
        );
    }
    let doc = json!({
        "format": "pqca-conformance/v1",
        "suite": "core-operations",
        "spec": "Blueprint v8.2, Sections 9.2 to 9.6; interface contracts (Execution Model); docs/language-packages.md",
        "description": "Every operation of the sans-I/O core (C ABI pqca_core_*) as JSON request and response, with the randomness each case used. A native backend replays the tape (randomness, encapsulations, signatures, in order) and must produce every response and error (reason and message) exactly. Strings ${name} are opaque handle identifiers: bind them from the response that returns them, and substitute them in later requests. In requests, \"$repeat:<hex byte>:<count>\" stands for the base64 of that many bytes; in responses, \"$sha256:<hex>:<length>\" stands for a base64 value whose bytes have that SHA-256 and length.",
        "generated_by": "pqc-agility-rust: cargo test -p pqc-agility-ffi --features kat --test core_vectors (PQCA_WRITE_VECTORS=1)",
        "cases": cases,
    });
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(vectors_path(), text).unwrap();
}

#[test]
fn core_operation_vectors() {
    if std::env::var_os("PQCA_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let text = std::fs::read_to_string(vectors_path()).expect("core-operations-v1.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(
        cases.len(),
        CASES.len(),
        "regenerate with PQCA_WRITE_VECTORS=1"
    );
    for case in cases {
        check_case(case);
    }
}
