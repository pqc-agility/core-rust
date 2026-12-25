//! The sans-I/O form of the C ABI (`pqca_core_*`): the host resolves keys with its own I/O
//! (database driver, secrets-store SDK, asynchronous runtime) and the core computes. The handle
//! has no database, network, file, or clock access.
//!
//! * **Key sets:** `import_field_keys` imports one resolved key set (encryption, authentication,
//!   and blind-index keys with their bindings and statuses) into the providers the chain selects
//!   and returns an opaque `keys_id`. Secret material crosses the boundary once; later calls name
//!   the key set. `release_keys` drops it (the material is wiped). Private keys given with their
//!   registered public key are checked against it on import.
//! * **Operations** mirror `ICryptoCore` (contracts, Execution Model): fields, blind indexes, log
//!   fields, Mode C subject fields, and wire envelopes, with the same byte formats, lifecycle
//!   rules (writes need active keys; reads accept active and verify-decrypt-only; lock-step
//!   bindings), and verify-before-decrypt order as the engine form.
//! * **Wire envelopes:** `import_wire_keys` imports the signer key and the recipient key;
//!   `parse_wire` checks an envelope (receiver step 1) and returns its header so the host can
//!   resolve those keys; `open_wire` takes the receiver's context (clock, window, replay state)
//!   and the host records `message_id` / `sequence` only after it succeeds.
//! * **Files** (Blueprint Section 9.4): the host moves the bytes; the core keeps per-file state
//!   under an opaque id. Sealing: `seal_file_start` (prefix), `seal_file_chunk` per chunk,
//!   `seal_file_finish` (suffix and `file_ds`). Opening: `file_prefix_length` and
//!   `file_footer_length` from the object's first and last 8 bytes, then `open_file_start`
//!   (verifies `file_ds` before anything else), `open_file_chunk` (checks the chunk's hash, then
//!   decrypts), and `file_chunks_for_range` / `file_chunk_location` for ranged reads.
//!   Whole-file verification without plaintext: `verify_file_start`, `verify_file_chunk`,
//!   `verify_file_finish`. `file_close` drops any file state. Chunks are at most 8 MiB here, so a
//!   chunk fits in one request.
//! * **Mode C:** `protect_subject_field` takes the unwrapped subject key. Opening is two calls,
//!   so the subject key is unwrapped only after verification: `verify_subject_field` returns a
//!   single-use `verified_id`, and `decrypt_subject_field` takes it with the subject key.
//! * **Values** are returned unencoded (Base64 in JSON); encoding for storage columns is the
//!   host's choice of `output_encoding`.
//!
//! The same handle offers the **provider form**: single primitive operations, so a language
//! package's native backend running `auto` can delegate individual algorithms to the core
//! (`random_bytes`, `generate_key`, `digest`, `mac`, `mac_verify`, `encrypt`, `decrypt`,
//! `kem_encapsulate`, `kem_decapsulate`, `sign`, `verify`). Keys are passed per call in their
//! stored formats. Served: post-quantum, post-quantum hybrid, and composite KEMs and signatures at
//! security category 3 or above (the default floor, Blueprint Section 7.7), AES-256-CTR, the
//! registry's MACs, and SHA-2 hashes. Classical algorithms are served only inside post-quantum
//! hybrids and composites. The `X25519MLKEM768` shared secret is the ML-KEM secret followed by the
//! X25519 secret, the order `KEM_DEK:v1` uses.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CryptoCore, EncryptionKey, EncryptionMode,
    LogContext, ProtectedValue, ResolvedFieldKeys, ResolvedWireKeys, SubjectKeyRef,
    VerifiedSubjectField, WireOpenContext,
};
use pqc_agility_core::files::{FileOpener, FileSealer, FileStreamVerifier, footer_len, prefix_len};
use pqc_agility_core::key_import::import_key_material;
use pqc_agility_core::memory::generate_key_material;
use pqc_agility_core::policy::{nist_security_category, registry_algorithm_type};
use pqc_agility_core::provider::{CryptoProvider, KeyHandle};
use pqc_agility_core::storage::ValueEncodings;
use pqc_agility_core::wire::{Channel, WireEnvelope, WireHeader};
use pqc_agility_core::{composite, hybrid};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    CryptoSettings, FfiError, FfiResult, binding_json, bool_field, cfg, field_context, key_status,
    only_keys, opt_str, opt_u32, parse, str_field, u32_field, wipe_json,
};

/// The provider serving an algorithm, or the two serving a post-quantum hybrid or composite.
enum Served<'a> {
    One(&'a dyn CryptoProvider),
    Two(&'a dyn CryptoProvider, &'a dyn CryptoProvider),
}

/// Most key sets one handle holds at a time (a host releases them or reuses their ids).
const MAX_KEY_SETS: usize = 4096;

/// Largest `random_bytes` request.
const MAX_RANDOM: usize = 1024 * 1024;

/// Minimum security category of KEMs, signatures, and ciphers in the provider form.
const PROVIDER_FLOOR: u8 = 3;

/// Whether the provider form serves `algorithm` for an operation of type `ty`.
fn provider_allows(algorithm: &str, ty: &str) -> FfiResult<()> {
    let refused = |why: &str| {
        Err(FfiError {
            reason: "algorithm_not_served".into(),
            message: format!("{algorithm}: {why}"),
            correlation_id: None,
        })
    };
    match registry_algorithm_type(algorithm) {
        // A name outside the registry is not echoed: it may be a secret put in the wrong field.
        None => Err(FfiError {
            reason: "algorithm_not_served".into(),
            message: "the algorithm is not in the algorithm registry".into(),
            correlation_id: None,
        }),
        Some(t) if t != ty => refused(&format!("is a {t}, not a {ty}")),
        Some("mac" | "hash") => Ok(()),
        Some(_) => match nist_security_category(algorithm) {
            Some(c) if c >= PROVIDER_FLOOR => Ok(()),
            Some(c) => refused(&format!(
                "security category {c} is below the minimum {PROVIDER_FLOOR}"
            )),
            None => refused("served only inside a hybrid or composite"),
        },
    }
}

/// Most verified Mode C values waiting for their subject key; older ones are dropped.
const MAX_VERIFIED: usize = 1024;

/// Most files being sealed, opened, or verified at once.
const MAX_FILES: usize = 256;

/// Largest file chunk through the C ABI (a chunk and its Base64 fit in one request).
const MAX_FFI_CHUNK: u32 = 8 * 1024 * 1024;

/// State of a file between calls.
enum FileState {
    Sealer(FileSealer<Arc<ResolvedFieldKeys>>),
    Opener(Arc<FileOpener<Arc<ResolvedFieldKeys>>>),
    Verifier(FileStreamVerifier<Arc<ResolvedFieldKeys>>),
}

/// An imported key set.
#[derive(Clone)]
enum KeySet {
    Field(Arc<ResolvedFieldKeys>),
    Wire(Arc<ResolvedWireKeys>),
}

/// Verified Mode C values (single use), with their key set, oldest first.
#[derive(Default)]
struct Verified {
    order: VecDeque<String>,
    values: HashMap<String, (Arc<ResolvedFieldKeys>, VerifiedSubjectField)>,
}

/// The core handle.
pub struct CoreHandle {
    chain: Arc<ProviderChain>,
    core: CryptoCore,
    field_keys: Mutex<HashMap<String, KeySet>>,
    verified: Mutex<Verified>,
    files: Mutex<HashMap<String, FileState>>,
    /// `subject_values.accept_v1`: whether Mode C values without a key commitment still open.
    accept_v1_subject_values: bool,
    /// Reference vectors only (feature `kat`): handle ids from a counter instead of the clock
    /// and the provider's randomness, so recorded randomness is used only by the operations.
    #[cfg(feature = "kat")]
    counter_ids: Option<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for CoreHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CoreHandle")
    }
}

fn b64_field(v: &Value, key: &str) -> FfiResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(B64.decode(str_field(v, key)?).map_err(
        |_| FfiError::request(format!("{key} is not Base64")),
    )?))
}

fn opt_b64(v: &Value, key: &str) -> FfiResult<Option<Zeroizing<Vec<u8>>>> {
    match opt_str(v, key)? {
        None => Ok(None),
        Some(_) => b64_field(v, key).map(Some),
    }
}

fn binding(v: &Value) -> FfiResult<Binding> {
    let b = v
        .get("binding")
        .ok_or_else(|| FfiError::request("binding is required"))?;
    Ok(Binding {
        org_id: opt_str(b, "org_id")?.map(str::to_owned),
        key_label: str_field(b, "key_label")?.to_owned(),
        key_version: u32_field(b, "key_version")?,
    })
}

fn object<'a>(v: &'a Value, key: &str) -> FfiResult<&'a Value> {
    v.get(key)
        .filter(|x| x.is_object())
        .ok_or_else(|| FfiError::request(format!("{key} is required")))
}

fn value_to_json(v: &ProtectedValue) -> Value {
    json!({
        "binding": binding_json(&v.binding),
        "ciphertext_b64": B64.encode(&v.stored_ciphertext),
        "signature_b64": B64.encode(&v.signature),
        "blind_index_b64": v.blind_index.as_ref().map(|b| B64.encode(b)),
        "row_version": v.row_version,
    })
}

fn value_from_json(req: &Value) -> FfiResult<ProtectedValue> {
    let v = object(req, "value")?;
    crate::only_value_keys(
        v,
        &[
            "binding",
            "ciphertext_b64",
            "signature_b64",
            "blind_index_b64",
            "row_version",
        ],
    )?;
    if let Some(b) = v.get("binding") {
        crate::only_value_keys(b, &["org_id", "key_label", "key_version"])?;
    }
    let blind_index = opt_b64(v, "blind_index_b64")?.map(|b| b.to_vec());
    Ok(ProtectedValue {
        binding: binding(v)?,
        stored_ciphertext: b64_field(v, "ciphertext_b64")?.to_vec(),
        signature: b64_field(v, "signature_b64")?.to_vec(),
        blind_index,
        row_version: opt_u32(v, "row_version")?,
    })
}

fn plaintext_response(p: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(B64.encode(p));
    Zeroizing::new(format!("{{\"plaintext_b64\":\"{}\"}}", encoded.as_str()))
}

pub(crate) fn opt_u64_any(v: &Value, key: &str) -> FfiResult<Option<u64>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => s
            .parse()
            .map(Some)
            .map_err(|_| FfiError::request(format!("{key} must be an unsigned integer"))),
        Some(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| FfiError::request(format!("{key} must be an unsigned integer"))),
    }
}

pub(crate) fn channel(s: &str) -> FfiResult<Channel> {
    Ok(match s {
        "b2b" => Channel::B2b,
        "ws" => Channel::Ws,
        "wt" => Channel::Wt,
        "webhook" => Channel::Webhook,
        _ => return Err(FfiError::request("channel must be b2b, ws, wt, or webhook")),
    })
}

fn wire_header(req: &Value) -> FfiResult<WireHeader> {
    let h = object(req, "header")?;
    let own = |k: &str| opt_str(h, k).map(|o| o.map(str::to_owned));
    Ok(WireHeader {
        channel: channel(str_field(h, "channel")?)?,
        sender_org_id: str_field(h, "sender_org_id")?.to_owned(),
        receiver_org_id: str_field(h, "receiver_org_id")?.to_owned(),
        signer_key_label: str_field(h, "signer_key_label")?.to_owned(),
        signer_key_version: u32_field(h, "signer_key_version")?,
        recipient_key_label: str_field(h, "recipient_key_label")?.to_owned(),
        recipient_key_version: u32_field(h, "recipient_key_version")?,
        message_id: own("message_id")?,
        endpoint: own("endpoint")?,
        session_id: own("session_id")?,
        stream_id: opt_u64_any(h, "stream_id")?,
        sequence: opt_u64_any(h, "sequence")?,
        timestamp_epoch_ms: opt_u64_any(h, "timestamp_epoch_ms")?
            .ok_or_else(|| FfiError::request("timestamp_epoch_ms is required"))?,
    })
}

fn header_json(h: &WireHeader) -> Value {
    let u = |n: Option<u64>| n.map(|v| v.to_string());
    json!({
        "channel": h.channel.as_str(),
        "sender_org_id": h.sender_org_id,
        "receiver_org_id": h.receiver_org_id,
        "signer_key_label": h.signer_key_label,
        "signer_key_version": h.signer_key_version,
        "recipient_key_label": h.recipient_key_label,
        "recipient_key_version": h.recipient_key_version,
        "message_id": h.message_id,
        "endpoint": h.endpoint,
        "session_id": h.session_id,
        "stream_id": u(h.stream_id),
        "sequence": u(h.sequence),
        "timestamp_epoch_ms": h.timestamp_epoch_ms.to_string(),
    })
}

fn envelope(req: &Value) -> FfiResult<WireEnvelope> {
    WireEnvelope::parse(str_field(req, "envelope")?).map_err(|e| FfiError {
        reason: "envelope_malformed".into(),
        message: format!("{e:?}"),
        correlation_id: None,
    })
}

fn subject_ref(req: &Value) -> FfiResult<(&str, &str)> {
    Ok((
        str_field(req, "data_subject_id")?,
        str_field(req, "subject_key_id")?,
    ))
}

fn log_context(v: &Value) -> FfiResult<LogContext> {
    Ok(LogContext {
        log_stream: str_field(v, "log_stream")?.to_owned(),
        field_name: str_field(v, "field_name")?.to_owned(),
        log_event_id: str_field(v, "log_event_id")?.to_owned(),
    })
}

impl CoreHandle {
    /// Opens the core from a configuration document. Only `config_version`, `profile`, `crypto`,
    /// and `io` are read; `io` must be `native` (the host performs I/O) or absent. Other
    /// sections of a deployment configuration are accepted and left to the host.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        Self::open_with(config_json, None)
    }

    /// Opens a core handle over a given provider chain, with handle ids from a counter. For the
    /// reference vectors only (spec/conformance/vectors/core-operations-v1.json): the chain's
    /// provider replays recorded randomness. Not in release builds.
    #[cfg(feature = "kat")]
    #[doc(hidden)]
    pub fn open_for_vectors(config_json: &str, chain: Arc<ProviderChain>) -> FfiResult<Self> {
        let mut handle = Self::open_with(config_json, Some(chain))?;
        handle.counter_ids = Some(std::sync::atomic::AtomicU64::new(1));
        Ok(handle)
    }

    fn open_with(config_json: &str, chain: Option<Arc<ProviderChain>>) -> FfiResult<Self> {
        let c = parse(config_json).map_err(|_| FfiError::config("config is not JSON"))?;
        only_keys(
            &c,
            "config",
            &[
                "config_version",
                "profile",
                "service_name",
                "crypto",
                "io",
                "database",
                "secrets",
                "key_wrapping",
                "cache",
                "subject_values",
                "audit_checkpoints",
                "provisioning",
            ],
        )?;
        let subject_values = c.get("subject_values").cloned().unwrap_or(Value::Null);
        only_keys(&subject_values, "subject_values", &["accept_v1"])?;
        let accept_v1_subject_values = cfg(bool_field(&subject_values, "accept_v1", true))?;
        if c.get("config_version").and_then(Value::as_u64) != Some(1) {
            return Err(FfiError::config("config_version must be 1"));
        }
        match cfg(opt_str(&c, "profile"))? {
            Some("development" | "production") => {}
            _ => {
                return Err(FfiError::config(
                    "profile must be development or production",
                ));
            }
        }
        match cfg(opt_str(&c, "io"))? {
            None | Some("native") => {}
            Some("rust") => {
                return Err(FfiError::config(
                    "io rust performs I/O inside the library: use the engine form",
                ));
            }
            Some(other) => return Err(FfiError::config(format!("io {other}"))),
        }
        let settings = CryptoSettings::parse(&c)?;
        let chain = match chain {
            Some(chain) => chain,
            None => settings.chain()?,
        };
        Ok(Self {
            core: CryptoCore::new(chain.clone()),
            chain,
            field_keys: Mutex::new(HashMap::new()),
            verified: Mutex::new(Verified::default()),
            files: Mutex::new(HashMap::new()),
            accept_v1_subject_values,
            #[cfg(feature = "kat")]
            counter_ids: None,
        })
    }

    fn provider(&self, name: &str) -> FfiResult<&dyn CryptoProvider> {
        self.chain.by_name(name).ok_or_else(|| FfiError {
            reason: "provider_unavailable".into(),
            message: "provider unavailable".into(),
            correlation_id: None,
        })
    }

    /// The single provider serving `algorithm`, or the two serving a post-quantum hybrid or
    /// composite.
    fn resolve(&self, algorithm: &str) -> FfiResult<Served<'_>> {
        let at = |i: usize| {
            self.chain.provider(i).ok_or_else(|| FfiError {
                reason: "provider_unavailable".into(),
                message: "provider unavailable".into(),
                correlation_id: None,
            })
        };
        Ok(
            match self
                .chain
                .resolve(algorithm)
                .map_err(pqc_agility_core::crypto_core::CryptoError::from)?
            {
                Resolution::Direct(i) => Served::One(at(i)?),
                Resolution::Composed { pq, classical } => Served::Two(at(pq)?, at(classical)?),
            },
        )
    }

    /// Exports a secret handle (a KEM shared secret) from the provider holding it.
    fn export(&self, handle: &KeyHandle) -> FfiResult<Zeroizing<Vec<u8>>> {
        Ok(self
            .provider(handle.provider())?
            .export_key(handle)
            .map_err(pqc_agility_core::crypto_core::CryptoError::from)?)
    }

    fn provider_op(&self, operation: &str, req: &Value) -> FfiResult<Option<Zeroizing<String>>> {
        use pqc_agility_core::crypto_core::CryptoError;
        let alg = || str_field(req, "algorithm");
        let ce = CryptoError::from;
        let out = match operation {
            "random_bytes" => {
                let n = usize::try_from(u32_field(req, "length")?).unwrap_or(usize::MAX);
                if n == 0 || n > MAX_RANDOM {
                    return Err(FfiError::request("length must be between 1 and 1048576"));
                }
                let p = self
                    .chain
                    .provider(0)
                    .ok_or_else(|| FfiError::request("no provider"))?;
                let bytes = Zeroizing::new(p.random_bytes(n).map_err(ce)?);
                let encoded = Zeroizing::new(B64.encode(bytes.as_slice()));
                return Ok(Some(Zeroizing::new(format!(
                    "{{\"bytes_b64\":\"{}\"}}",
                    encoded.as_str()
                ))));
            }
            "generate_key" => {
                let a = alg()?;
                let ty = registry_algorithm_type(a).unwrap_or("unknown");
                provider_allows(a, ty)?;
                if !matches!(ty, "cipher" | "kem" | "signature" | "mac") {
                    return Err(FfiError::request("generate_key needs a key algorithm"));
                }
                let (secret, public) = generate_key_material(&self.chain, a)?;
                let encoded = Zeroizing::new(B64.encode(secret.as_slice()));
                let public = if public.is_empty() {
                    "null".to_owned()
                } else {
                    format!("\"{}\"", B64.encode(&public))
                };
                return Ok(Some(Zeroizing::new(format!(
                    "{{\"secret_b64\":\"{}\",\"public_key_b64\":{public}}}",
                    encoded.as_str()
                ))));
            }
            "digest" => {
                let a = alg()?;
                provider_allows(a, "hash")?;
                let data = b64_field(req, "data_b64")?;
                let Served::One(p) = self.resolve(a)? else {
                    return Err(FfiError::request("hash"));
                };
                json!({ "digest_b64": B64.encode(p.digest(a, &data).map_err(ce)?) }).to_string()
            }
            "mac" | "mac_verify" => {
                let a = alg()?;
                provider_allows(a, "mac")?;
                let key = self.import(a, &b64_field(req, "key_b64")?, None)?;
                let p = self.provider(key.provider())?;
                let data = b64_field(req, "data_b64")?;
                if operation == "mac" {
                    json!({ "tag_b64": B64.encode(p.mac(a, &key, &data).map_err(ce)?) }).to_string()
                } else {
                    let tag = b64_field(req, "tag_b64")?;
                    json!({ "valid": p.mac_verify(a, &key, &data, &tag).map_err(ce)? }).to_string()
                }
            }
            "encrypt" | "decrypt" => {
                let a = alg()?;
                provider_allows(a, "cipher")?;
                let key = self.import(a, &b64_field(req, "key_b64")?, None)?;
                let p = self.provider(key.provider())?;
                let iv = b64_field(req, "iv_b64")?;
                let data = b64_field(req, "data_b64")?;
                let result = if operation == "encrypt" {
                    Zeroizing::new(p.encrypt(a, &key, &iv, &data).map_err(ce)?)
                } else {
                    p.decrypt(a, &key, &iv, &data).map_err(ce)?
                };
                let encoded = Zeroizing::new(B64.encode(result.as_slice()));
                return Ok(Some(Zeroizing::new(format!(
                    "{{\"data_b64\":\"{}\"}}",
                    encoded.as_str()
                ))));
            }
            "kem_encapsulate" => {
                let a = alg()?;
                provider_allows(a, "kem")?;
                let pk = b64_field(req, "public_key_b64")?;
                let (ciphertext, secret) = match self.resolve(a)? {
                    Served::One(p) => {
                        let e = p.kem_encapsulate(a, &pk).map_err(ce)?;
                        (e.ciphertext, self.export(&e.shared_secret)?)
                    }
                    Served::Two(pq, classical) if a == hybrid::X25519_MLKEM768 => {
                        let e = hybrid::encapsulate(pq, classical, &pk).map_err(ce)?;
                        let mut s = Zeroizing::new(Vec::new());
                        for part in e.shared_secret.ikm() {
                            s.extend_from_slice(&self.export(part)?);
                        }
                        (e.ciphertext, s)
                    }
                    Served::Two(..) => return Err(FfiError::request("unsupported KEM")),
                };
                let encoded = Zeroizing::new(B64.encode(secret.as_slice()));
                return Ok(Some(Zeroizing::new(format!(
                    "{{\"ciphertext_b64\":\"{}\",\"shared_secret_b64\":\"{}\"}}",
                    B64.encode(&ciphertext),
                    encoded.as_str()
                ))));
            }
            "kem_decapsulate" => {
                let a = alg()?;
                provider_allows(a, "kem")?;
                let key = self.import(a, &b64_field(req, "private_key_b64")?, None)?;
                let ct = b64_field(req, "ciphertext_b64")?;
                let secret = match self.resolve(a)? {
                    Served::One(p) => self.export(&p.kem_decapsulate(a, &key, &ct).map_err(ce)?)?,
                    Served::Two(pq, classical) if a == hybrid::X25519_MLKEM768 => {
                        let h = hybrid::decapsulate(pq, classical, &key, &ct).map_err(ce)?;
                        let mut s = Zeroizing::new(Vec::new());
                        for part in h.ikm() {
                            s.extend_from_slice(&self.export(part)?);
                        }
                        s
                    }
                    Served::Two(..) => return Err(FfiError::request("unsupported KEM")),
                };
                let encoded = Zeroizing::new(B64.encode(secret.as_slice()));
                return Ok(Some(Zeroizing::new(format!(
                    "{{\"shared_secret_b64\":\"{}\"}}",
                    encoded.as_str()
                ))));
            }
            "sign" => {
                let a = alg()?;
                provider_allows(a, "signature")?;
                let key = self.import(a, &b64_field(req, "private_key_b64")?, None)?;
                let msg = b64_field(req, "message_b64")?;
                let ctx = opt_b64(req, "context_b64")?.unwrap_or_default();
                let sig = match self.resolve(a)? {
                    Served::One(p) => p.sign(a, &key, &msg, &ctx).map_err(ce)?,
                    Served::Two(pq, classical) => {
                        composite::sign(a, pq, classical, &key, &msg, &ctx).map_err(ce)?
                    }
                };
                json!({ "signature_b64": B64.encode(sig) }).to_string()
            }
            "verify" => {
                let a = alg()?;
                provider_allows(a, "signature")?;
                let pk = b64_field(req, "public_key_b64")?;
                let msg = b64_field(req, "message_b64")?;
                let sig = b64_field(req, "signature_b64")?;
                let ctx = opt_b64(req, "context_b64")?.unwrap_or_default();
                let valid = match self.resolve(a)? {
                    Served::One(p) => p.verify(a, &pk, &msg, &sig, &ctx).map_err(ce)?,
                    Served::Two(pq, classical) => {
                        composite::verify(a, pq, classical, &pk, &msg, &sig, &ctx).map_err(ce)?
                    }
                };
                json!({ "valid": valid }).to_string()
            }
            _ => return Ok(None),
        };
        Ok(Some(Zeroizing::new(out)))
    }

    fn import(
        &self,
        algorithm: &str,
        material: &[u8],
        public_key: Option<&[u8]>,
    ) -> FfiResult<KeyHandle> {
        Ok(import_key_material(
            &self.chain,
            algorithm,
            material,
            public_key,
        )?)
    }

    fn encryption_key(&self, v: &Value) -> FfiResult<EncryptionKey> {
        only_keys(
            v,
            "encryption",
            &[
                "binding",
                "status",
                "cipher",
                "mode",
                "key_b64",
                "algorithm",
                "public_key_b64",
                "private_key_b64",
            ],
        )?;
        let cipher = str_field(v, "cipher")?.to_owned();
        let mode = match str_field(v, "mode")? {
            "symmetric" => {
                EncryptionMode::Symmetric(self.import(&cipher, &b64_field(v, "key_b64")?, None)?)
            }
            "kem" => {
                let algorithm = str_field(v, "algorithm")?.to_owned();
                let public_key = b64_field(v, "public_key_b64")?.to_vec();
                let private_key = match opt_b64(v, "private_key_b64")? {
                    Some(m) => Some(self.import(&algorithm, &m, Some(&public_key))?),
                    None => None,
                };
                EncryptionMode::Kem {
                    algorithm,
                    public_key,
                    private_key,
                }
            }
            _ => {
                return Err(FfiError::request(
                    "encryption.mode must be symmetric or kem",
                ));
            }
        };
        Ok(EncryptionKey {
            binding: binding(v)?,
            status: key_status(str_field(v, "status")?)?,
            cipher,
            mode,
        })
    }

    fn authentication_key(&self, v: &Value) -> FfiResult<AuthenticationKey> {
        only_keys(
            v,
            "authentication",
            &[
                "binding",
                "status",
                "algorithm",
                "secret_b64",
                "public_key_b64",
            ],
        )?;
        let algorithm = str_field(v, "algorithm")?.to_owned();
        let public_key = opt_b64(v, "public_key_b64")?.map(|p| p.to_vec());
        let secret = match opt_b64(v, "secret_b64")? {
            Some(m) => Some(self.import(&algorithm, &m, public_key.as_deref())?),
            None => None,
        };
        if secret.is_none() && public_key.is_none() {
            return Err(FfiError::request(
                "authentication needs secret_b64, public_key_b64, or both",
            ));
        }
        Ok(AuthenticationKey {
            binding: binding(v)?,
            status: key_status(str_field(v, "status")?)?,
            algorithm,
            secret,
            public_key,
        })
    }

    fn blind_index_keys(&self, req: &Value) -> FfiResult<Vec<BlindIndexKey>> {
        let Some(list) = req.get("blind_index") else {
            return Ok(Vec::new());
        };
        let list = list
            .as_array()
            .ok_or_else(|| FfiError::request("blind_index must be an array"))?;
        if list.len() > 64 {
            return Err(FfiError::request("too many blind_index keys"));
        }
        list.iter()
            .map(|v| {
                only_keys(
                    v,
                    "blind_index",
                    &["binding", "status", "algorithm", "key_b64"],
                )?;
                let algorithm = str_field(v, "algorithm")?.to_owned();
                Ok(BlindIndexKey {
                    binding: binding(v)?,
                    status: key_status(str_field(v, "status")?)?,
                    key: self.import(&algorithm, &b64_field(v, "key_b64")?, None)?,
                    algorithm,
                })
            })
            .collect()
    }

    fn key_set(&self, req: &Value) -> FfiResult<KeySet> {
        let id = str_field(req, "keys_id")?;
        self.field_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
            .ok_or_else(|| FfiError {
                reason: "key_not_found".into(),
                message: "unknown keys_id (released or never imported)".into(),
                correlation_id: None,
            })
    }

    fn keys(&self, req: &Value) -> FfiResult<Arc<ResolvedFieldKeys>> {
        match self.key_set(req)? {
            KeySet::Field(k) => Ok(k),
            KeySet::Wire(_) => Err(FfiError::request("keys_id names wire keys, not field keys")),
        }
    }

    fn wire_keys(&self, req: &Value) -> FfiResult<Arc<ResolvedWireKeys>> {
        match self.key_set(req)? {
            KeySet::Wire(k) => Ok(k),
            KeySet::Field(_) => Err(FfiError::request("keys_id names field keys, not wire keys")),
        }
    }

    fn new_id(&self) -> FfiResult<String> {
        #[cfg(feature = "kat")]
        if let Some(counter) = &self.counter_ids {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(format!("00000000-0000-7000-8000-{n:012x}"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        self.chain
            .new_uuid_v7(now)
            .ok_or_else(|| FfiError::request("random number generator unavailable"))
    }

    fn hold(&self, set: KeySet) -> FfiResult<String> {
        let id = self.new_id()?;
        let mut map = self
            .field_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_KEY_SETS {
            return Err(FfiError::request(
                "too many key sets held; release unused ones",
            ));
        }
        map.insert(id.clone(), set);
        Ok(id)
    }

    fn import_wire_keys(&self, req: &Value) -> FfiResult<String> {
        only_keys(req, "request", &["signer", "recipient"])
            .map_err(|e| FfiError::request(e.message))?;
        let keys = ResolvedWireKeys {
            signer: Arc::new(self.authentication_key(object(req, "signer")?)?),
            recipient: Arc::new(self.encryption_key(object(req, "recipient")?)?),
        };
        self.hold(KeySet::Wire(Arc::new(keys)))
    }

    fn file_not_found() -> FfiError {
        FfiError {
            reason: "file_not_found".into(),
            message: "unknown file id (finished, closed, or never started)".into(),
            correlation_id: None,
        }
    }

    fn hold_file(&self, state: FileState) -> FfiResult<String> {
        let id = self.new_id()?;
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        if files.len() >= MAX_FILES {
            return Err(FfiError::request(
                "too many files in progress; finish or close some",
            ));
        }
        files.insert(id.clone(), state);
        Ok(id)
    }

    /// Runs `f` on a sealer or verifier held under `id` (they change with each chunk).
    fn with_file<T>(
        &self,
        id: &str,
        f: impl FnOnce(&mut FileState) -> FfiResult<T>,
    ) -> FfiResult<T> {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let state = files.get_mut(id).ok_or_else(Self::file_not_found)?;
        f(state)
    }

    fn opener(&self, id: &str) -> FfiResult<Arc<FileOpener<Arc<ResolvedFieldKeys>>>> {
        match self
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
        {
            Some(FileState::Opener(o)) => Ok(o.clone()),
            _ => Err(Self::file_not_found()),
        }
    }

    fn take_file(&self, id: &str) -> FfiResult<FileState> {
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
            .ok_or_else(Self::file_not_found)
    }

    fn file_op(&self, operation: &str, req: &Value) -> FfiResult<Option<Zeroizing<String>>> {
        let id = || str_field(req, "file_state_id");
        let wrong = || FfiError::request("file_state_id names another kind of file operation");
        let out = match operation {
            "file_prefix_length" => {
                let head = b64_field(req, "head_b64")?;
                json!({ "length": prefix_len(&head)? }).to_string()
            }
            "file_footer_length" => {
                let tail = b64_field(req, "tail_b64")?;
                json!({ "length": footer_len(&tail)?.to_string() }).to_string()
            }
            "seal_file_start" => {
                let keys = self.keys(req)?;
                let chunk_size = u32_field(req, "chunk_size")?;
                if chunk_size > MAX_FFI_CHUNK {
                    return Err(FfiError::request(
                        "chunk_size is at most 8 MiB through the C ABI",
                    ));
                }
                let sealer = self
                    .core
                    .seal_file(keys, str_field(req, "file_id")?, chunk_size)?;
                let prefix = sealer.prefix()?;
                let id = self.hold_file(FileState::Sealer(sealer))?;
                json!({ "file_state_id": id, "prefix_b64": B64.encode(prefix) }).to_string()
            }
            "seal_file_chunk" => {
                let plaintext = b64_field(req, "plaintext_b64")?;
                let is_final = crate::bool_field(req, "is_final", false)?;
                let ct = self.with_file(id()?, |st| match st {
                    FileState::Sealer(s) => Ok(s.seal_chunk(&plaintext, is_final)?),
                    _ => Err(wrong()),
                })?;
                json!({ "ciphertext_b64": B64.encode(ct) }).to_string()
            }
            "seal_file_finish" => {
                let FileState::Sealer(sealer) = self.take_file(id()?)? else {
                    return Err(wrong());
                };
                let f = sealer.finish()?;
                json!({
                    "suffix_b64": B64.encode(&f.suffix),
                    "file_id": f.file_id,
                    "binding": binding_json(&f.binding),
                    "file_signature_b64": B64.encode(&f.file_signature),
                    "chunk_count": f.chunk_count.to_string(),
                    "plaintext_length": f.plaintext_length.to_string(),
                })
                .to_string()
            }
            "open_file_start" => {
                let keys = self.keys(req)?;
                let opener = self.core.open_file(
                    keys,
                    &b64_field(req, "prefix_b64")?,
                    &b64_field(req, "footer_b64")?,
                )?;
                let info = json!({
                    "file_id": opener.file_id(),
                    "binding": binding_json(opener.binding()),
                    "chunk_count": opener.chunk_count().to_string(),
                    "chunk_size": opener.chunk_size(),
                    "plaintext_length": opener.plaintext_length().to_string(),
                });
                let id = self.hold_file(FileState::Opener(Arc::new(opener)))?;
                let mut info = info;
                if let Some(m) = info.as_object_mut() {
                    m.insert("file_state_id".into(), json!(id));
                }
                info.to_string()
            }
            "open_file_chunk" => {
                let opener = self.opener(id()?)?;
                let index = opt_u64_any(req, "index")?
                    .ok_or_else(|| FfiError::request("index is required"))?;
                let ct = b64_field(req, "ciphertext_b64")?;
                return Ok(Some(plaintext_response(&opener.open_chunk(index, &ct)?)));
            }
            "file_chunk_location" => {
                let opener = self.opener(id()?)?;
                let index = opt_u64_any(req, "index")?
                    .ok_or_else(|| FfiError::request("index is required"))?;
                let (offset, length) = opener.chunk_location(index)?;
                json!({ "offset": offset.to_string(), "length": length.to_string() }).to_string()
            }
            "file_chunks_for_range" => {
                let opener = self.opener(id()?)?;
                let (first, last) = opener.chunks_for_range(
                    opt_u64_any(req, "offset")?.unwrap_or(0),
                    opt_u64_any(req, "length")?
                        .ok_or_else(|| FfiError::request("length is required"))?,
                )?;
                json!({ "first": first.to_string(), "last": last.to_string() }).to_string()
            }
            "verify_file_start" => {
                let keys = self.keys(req)?;
                let v = self
                    .core
                    .verify_file_stream(keys, &b64_field(req, "prefix_b64")?)?;
                let chunk_size = v.chunk_size();
                let id = self.hold_file(FileState::Verifier(v))?;
                json!({ "file_state_id": id, "chunk_size": chunk_size }).to_string()
            }
            "verify_file_chunk" => {
                let ct = b64_field(req, "ciphertext_b64")?;
                let is_final = crate::bool_field(req, "is_final", false)?;
                self.with_file(id()?, |st| match st {
                    FileState::Verifier(v) => Ok(v.update(&ct, is_final)?),
                    _ => Err(wrong()),
                })?;
                "{}".to_owned()
            }
            "verify_file_finish" => {
                let FileState::Verifier(v) = self.take_file(id()?)? else {
                    return Err(wrong());
                };
                v.finish(&b64_field(req, "footer_b64")?)?;
                json!({ "valid": true }).to_string()
            }
            "file_close" => {
                let closed = self
                    .files
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id()?)
                    .is_some();
                json!({ "closed": closed }).to_string()
            }
            _ => return Ok(None),
        };
        Ok(Some(Zeroizing::new(out)))
    }

    fn subject_key(&self, req: &Value, keys: &ResolvedFieldKeys) -> FfiResult<KeyHandle> {
        self.import(
            &keys.encryption.cipher,
            &b64_field(req, "subject_key_b64")?,
            None,
        )
    }

    fn import_field_keys(&self, req: &Value) -> FfiResult<String> {
        only_keys(
            req,
            "request",
            &["encryption", "authentication", "blind_index"],
        )
        .map_err(|e| FfiError::request(e.message))?;
        let keys = ResolvedFieldKeys {
            encryption: self.encryption_key(object(req, "encryption")?)?,
            authentication: self.authentication_key(object(req, "authentication")?)?,
            blind_index: self.blind_index_keys(req)?,
            encodings: ValueEncodings::default(),
        };
        self.hold(KeySet::Field(Arc::new(keys)))
    }

    /// Runs an operation; returns the response JSON (wiped on drop: it may hold plaintext). The
    /// parsed request, which may hold key material or plaintext, is wiped afterwards.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        if let Some(out) = crate::operations::gate(crate::operations::CORE, operation)? {
            return Ok(out);
        }
        let mut req = parse(request_json)?;
        let result =
            crate::operations::check_fields(crate::operations::CORE_FIELDS, operation, &req)
                .and_then(|()| self.dispatch(operation, &req));
        wipe_json(&mut req);
        result
    }

    fn dispatch(&self, operation: &str, req: &Value) -> FfiResult<Zeroizing<String>> {
        let out = match operation {
            "import_field_keys" => json!({ "keys_id": self.import_field_keys(req)? }).to_string(),
            "import_wire_keys" => json!({ "keys_id": self.import_wire_keys(req)? }).to_string(),
            "parse_wire" => json!({ "header": header_json(&envelope(req)?.header) }).to_string(),
            "seal_wire" => {
                let keys = self.wire_keys(req)?;
                let payload = b64_field(req, "payload_b64")?;
                let env = self.core.seal_wire(&keys, &wire_header(req)?, &payload)?;
                json!({ "envelope": env.to_json() }).to_string()
            }
            "open_wire" => {
                let keys = self.wire_keys(req)?;
                let env = envelope(req)?;
                let ctx = WireOpenContext {
                    receiver_org_id: str_field(req, "receiver_org_id")?.to_owned(),
                    channel: channel(str_field(req, "channel")?)?,
                    now_epoch_ms: opt_u64_any(req, "now_epoch_ms")?
                        .ok_or_else(|| FfiError::request("now_epoch_ms is required"))?,
                    window_ms: opt_u64_any(req, "window_ms")?
                        .ok_or_else(|| FfiError::request("window_ms is required"))?,
                    last_sequence: opt_u64_any(req, "last_sequence")?,
                    message_id_seen: crate::bool_field(req, "message_id_seen", false)?,
                    endpoint: opt_str(req, "endpoint")?.map(str::to_owned),
                };
                let o = self.core.open_wire(&keys, &env, &ctx)?;
                let encoded = Zeroizing::new(B64.encode(o.payload.as_slice()));
                let head = json!({
                    "sender_org_id": o.sender_org_id,
                    "message_id": o.message_id,
                    "sequence": o.sequence.map(|v| v.to_string()),
                })
                .to_string();
                // {"sender_org_id":..,"message_id":..,"sequence":..,"payload_b64":".."}
                let head = head.strip_suffix('}').unwrap_or(&head);
                return Ok(Zeroizing::new(format!(
                    "{head},\"payload_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "protect_subject_field" => {
                let keys = self.keys(req)?;
                let subject_key = self.subject_key(req, &keys)?;
                let (data_subject_id, subject_key_id) = subject_ref(req)?;
                let plaintext = b64_field(req, "plaintext_b64")?;
                let v = self.core.protect_subject_field(
                    &keys,
                    &subject_key,
                    SubjectKeyRef {
                        data_subject_id,
                        subject_key_id,
                    },
                    &field_context(req)?,
                    &plaintext,
                    opt_str(req, "normalized_for_index")?,
                )?;
                value_to_json(&v).to_string()
            }
            "verify_subject_field" => {
                let keys = self.keys(req)?;
                let (data_subject_id, subject_key_id) = subject_ref(req)?;
                let verified = self.core.verify_subject_field(
                    &keys,
                    SubjectKeyRef {
                        data_subject_id,
                        subject_key_id,
                    },
                    &field_context(req)?,
                    &value_from_json(req)?,
                )?;
                // As in the engine: with accept_v1 false, a value without the key commitment is
                // refused here, so no host can decrypt it with a swapped subject key.
                if !verified.is_committed() && !self.accept_v1_subject_values {
                    return Err(FfiError {
                        reason: "subject_value_uncommitted".into(),
                        message: "value without a subject key commitment (subject_values.accept_v1 is false)".into(),
                        correlation_id: None,
                    });
                }
                let id = self.new_id()?;
                let mut v = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
                while v.order.len() >= MAX_VERIFIED {
                    if let Some(old) = v.order.pop_front() {
                        v.values.remove(&old);
                    }
                }
                v.order.push_back(id.clone());
                let committed = verified.is_committed();
                v.values.insert(id.clone(), (keys, verified));
                json!({ "verified_id": id, "committed": committed }).to_string()
            }
            "decrypt_subject_field" => {
                let id = str_field(req, "verified_id")?;
                let entry = {
                    let mut v = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
                    v.order.retain(|x| x != id);
                    v.values.remove(id)
                };
                let (keys, verified) = entry.ok_or_else(|| FfiError {
                    reason: "not_verified".into(),
                    message: "unknown verified_id (used, dropped, or never verified)".into(),
                    correlation_id: None,
                })?;
                let subject_key = self.subject_key(req, &keys)?;
                return Ok(plaintext_response(
                    &self
                        .core
                        .decrypt_verified_subject_field(&keys, verified, &subject_key)?,
                ));
            }
            "release_keys" => {
                let id = str_field(req, "keys_id")?;
                let released = self
                    .field_keys
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id)
                    .is_some();
                json!({ "released": released }).to_string()
            }
            "protect_field" => {
                let keys = self.keys(req)?;
                let ctx = field_context(req)?;
                let plaintext = b64_field(req, "plaintext_b64")?;
                let v = self.core.protect_field(
                    &keys,
                    &ctx,
                    &plaintext,
                    opt_str(req, "normalized_for_index")?,
                )?;
                value_to_json(&v).to_string()
            }
            "open_field" => {
                let keys = self.keys(req)?;
                let ctx = field_context(req)?;
                let v = value_from_json(req)?;
                return Ok(plaintext_response(&self.core.open_field(&keys, &ctx, &v)?));
            }
            "blind_indexes" => {
                let keys = self.keys(req)?;
                let values = self.core.blind_indexes(
                    &keys.blind_index,
                    str_field(req, "table")?,
                    str_field(req, "column")?,
                    str_field(req, "normalized")?,
                )?;
                let encoded: Vec<String> = values.iter().map(|b| B64.encode(b)).collect();
                json!({ "blind_indexes_b64": encoded }).to_string()
            }
            "protect_log_field" => {
                let keys = self.keys(req)?;
                let plaintext = b64_field(req, "plaintext_b64")?;
                let v = self
                    .core
                    .protect_log_field(&keys, &log_context(req)?, &plaintext)?;
                value_to_json(&v).to_string()
            }
            "open_log_field" => {
                let keys = self.keys(req)?;
                let v = value_from_json(req)?;
                return Ok(plaintext_response(&self.core.open_log_field(
                    &keys,
                    &log_context(req)?,
                    &v,
                )?));
            }
            other => {
                if let Some(out) = self.file_op(other, req)? {
                    return Ok(out);
                }
                return self
                    .provider_op(other, req)?
                    .ok_or_else(|| crate::unknown_operation(other));
            }
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use pqc_agility_core::memory::generate_key_material;

    const CONFIG: &str = r#"{"config_version": 1, "profile": "development", "io": "native"}"#;

    fn b64(b: &[u8]) -> String {
        B64.encode(b)
    }

    fn material(core: &CoreHandle, alg: &str) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
        generate_key_material(&core.chain, alg).unwrap()
    }

    fn binding(version: u32) -> Value {
        json!({"org_id": "0190f1a2-0000-7000-8000-00000000000a", "key_label": "patients", "key_version": version})
    }

    fn call(core: &CoreHandle, op: &str, req: &Value) -> Result<Value, FfiError> {
        core.call(op, &req.to_string())
            .map(|s| serde_json::from_str(&s).unwrap())
    }

    fn keys_id(core: &CoreHandle, req: &Value) -> String {
        call(core, "import_field_keys", req).unwrap()["keys_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Mode A key set: AES-256-CTR, HMAC-SHA512, and an HMAC-SHA256 blind-index key.
    fn mode_a(core: &CoreHandle, status: &str) -> Value {
        let (enc, _) = material(core, "AES-256-CTR");
        let (mac, _) = material(core, "HMAC-SHA512");
        let (bi, _) = material(core, "HMAC-SHA256");
        json!({
            "encryption": {"binding": binding(1), "status": status, "cipher": "AES-256-CTR",
                           "mode": "symmetric", "key_b64": b64(&enc)},
            "authentication": {"binding": binding(1), "status": status, "algorithm": "HMAC-SHA512",
                               "secret_b64": b64(&mac)},
            "blind_index": [{"binding": binding(1), "status": status, "algorithm": "HMAC-SHA256",
                             "key_b64": b64(&bi)}],
        })
    }

    fn field(keys_id: &str) -> Value {
        json!({"keys_id": keys_id, "table": "patients", "column": "mrn",
               "record_pk": ["0190f1a2-0000-7000-8000-000000000001"]})
    }

    fn with(mut v: Value, extra: Value) -> Value {
        if let (Value::Object(a), Value::Object(b)) = (&mut v, extra) {
            a.extend(b);
        }
        v
    }

    #[test]
    fn configuration() {
        assert!(CoreHandle::open(CONFIG).is_ok());
        let e =
            CoreHandle::open(r#"{"config_version": 1, "profile": "development", "io": "rust"}"#)
                .unwrap_err();
        assert!(e.message.contains("engine form"), "{e:?}");
        assert!(CoreHandle::open(r#"{"config_version": 1, "profile": "x"}"#).is_err());
        assert!(
            CoreHandle::open(r#"{"config_version": 1, "profile": "development", "oops": 1}"#)
                .is_err()
        );
    }

    #[test]
    fn reports_and_handles_its_operations() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let r = call(&core, "operations", &json!({})).unwrap();
        let abi = format!(
            "{}.{}",
            crate::abi::PQCA_ABI_MAJOR,
            crate::abi::PQCA_ABI_MINOR
        );
        assert_eq!(r["abi"], abi.as_str());
        assert_eq!(r["operations"], json!(crate::operations::CORE));
        for op in crate::operations::CORE {
            if let Err(e) = call(&core, op, &json!({})) {
                assert_ne!(e.message, format!("unknown operation {op}"), "{op}");
            }
        }
        let e = call(&core, "not_an_operation", &json!({})).unwrap_err();
        assert_eq!(
            (e.reason.as_str(), e.message.as_str()),
            ("invalid_request", "unknown operation not_an_operation")
        );
        // Text that does not look like an operation name is not echoed.
        for op in [
            "PQCA-CANARY-1",
            "00112233445566778899aabbccddeeff",
            "a".repeat(41).as_str(),
            "",
        ] {
            let e = call(&core, op, &json!({})).unwrap_err();
            assert_eq!(e.message, "unknown operation (name not shown)", "{op}");
        }
        let e = call(
            &core,
            "digest",
            &json!({"algorithm": "SECRET-CANARY", "data_b64": ""}),
        )
        .unwrap_err();
        assert_eq!(e.reason, "algorithm_not_served");
        assert!(!e.message.contains("SECRET-CANARY"), "{}", e.message);
    }

    #[test]
    fn mode_a_fields_blind_indexes_and_lifecycle() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let id = keys_id(&core, &mode_a(&core, "active"));
        assert!(pqc_agility_core::ids::is_canonical_uuid(&id));

        let v = call(
            &core,
            "protect_field",
            &with(
                field(&id),
                json!({"plaintext_b64": b64(b"MRN-0001"), "normalized_for_index": "mrn-0001"}),
            ),
        )
        .unwrap();
        let opened = call(
            &core,
            "open_field",
            &with(field(&id), json!({"value": v.clone()})),
        )
        .unwrap();
        assert_eq!(opened["plaintext_b64"], b64(b"MRN-0001"));
        let bi = call(
            &core,
            "blind_indexes",
            &json!({"keys_id": id, "table": "patients", "column": "mrn", "normalized": "mrn-0001"}),
        )
        .unwrap();
        assert_eq!(bi["blind_indexes_b64"][0], v["blind_index_b64"]);

        // Tampering, another row, and another binding are refused before decryption.
        let mut tampered = v.clone();
        let mut ct = B64
            .decode(tampered["ciphertext_b64"].as_str().unwrap())
            .unwrap();
        if let Some(last) = ct.last_mut() {
            *last ^= 1;
        }
        tampered["ciphertext_b64"] = json!(b64(&ct));
        let e = call(
            &core,
            "open_field",
            &with(field(&id), json!({"value": tampered})),
        )
        .unwrap_err();
        assert_eq!(e.reason, "mac_invalid");
        // A key the library does not write, in the value or its binding, is refused.
        for (outer, inner) in [(true, false), (false, true)] {
            let mut extra = v.clone();
            if outer {
                extra["note"] = json!("x");
            }
            if inner {
                extra["binding"]["note"] = json!("x");
            }
            let e = call(
                &core,
                "open_field",
                &with(field(&id), json!({"value": extra})),
            )
            .unwrap_err();
            assert_eq!(e.reason, "value_malformed");
        }
        let mut other_row = field(&id);
        other_row["record_pk"] = json!(["0190f1a2-0000-7000-8000-000000000002"]);
        assert!(
            call(
                &core,
                "open_field",
                &with(other_row, json!({"value": v.clone()}))
            )
            .is_err()
        );
        let mut rebound = v.clone();
        rebound["binding"] = binding(2);
        let e = call(
            &core,
            "open_field",
            &with(field(&id), json!({"value": rebound})),
        )
        .unwrap_err();
        assert_eq!(e.reason, "binding_mismatch");

        // Verify-decrypt-only keys read but do not write.
        let old = keys_id(&core, &mode_a(&core, "verify_decrypt_only"));
        let e = call(
            &core,
            "protect_field",
            &with(field(&old), json!({"plaintext_b64": b64(b"x")})),
        )
        .unwrap_err();
        assert_eq!(e.reason, "key_status_not_usable");

        // Released key sets are gone.
        let released = call(&core, "release_keys", &json!({"keys_id": id})).unwrap();
        assert_eq!(released["released"], true);
        let e = call(&core, "open_field", &with(field(&id), json!({"value": v}))).unwrap_err();
        assert_eq!(e.reason, "key_not_found");
        let again = call(&core, "release_keys", &json!({"keys_id": id})).unwrap();
        assert_eq!(again["released"], false);
    }

    #[test]
    fn mode_b_writer_cannot_read_and_substituted_keys_are_refused() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let (kem_sk, kem_pk) = material(&core, "ML-KEM-768");
        let (ds_sk, ds_pk) = material(&core, "ML-DSA-65");
        let keys = |private: Option<&[u8]>| {
            let mut enc = json!({"binding": binding(1), "status": "active", "cipher": "AES-256-CTR",
                                 "mode": "kem", "algorithm": "ML-KEM-768",
                                 "public_key_b64": b64(&kem_pk)});
            if let Some(p) = private {
                enc["private_key_b64"] = json!(b64(p));
            }
            json!({"encryption": enc,
                   "authentication": {"binding": binding(1), "status": "active",
                                      "algorithm": "ML-DSA-65", "secret_b64": b64(&ds_sk),
                                      "public_key_b64": b64(&ds_pk)}})
        };
        let writer = keys_id(&core, &keys(None));
        let reader = keys_id(&core, &keys(Some(&kem_sk)));
        let v = call(
            &core,
            "protect_field",
            &with(field(&writer), json!({"plaintext_b64": b64(b"secret")})),
        )
        .unwrap();
        assert!(
            call(
                &core,
                "open_field",
                &with(field(&writer), json!({"value": v.clone()}))
            )
            .is_err()
        );
        let opened = call(
            &core,
            "open_field",
            &with(field(&reader), json!({"value": v})),
        )
        .unwrap();
        assert_eq!(opened["plaintext_b64"], b64(b"secret"));

        // A signing key that does not match its registered public key is refused on import.
        let (_, other_pk) = material(&core, "ML-DSA-65");
        let mut bad = keys(None);
        bad["authentication"]["public_key_b64"] = json!(b64(&other_pk));
        let e = call(&core, "import_field_keys", &bad).unwrap_err();
        assert_eq!(e.reason, "fingerprint_mismatch");
    }

    #[test]
    fn log_fields_and_bad_requests() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let id = keys_id(&core, &mode_a(&core, "active"));
        let ctx = json!({"keys_id": id, "log_stream": "api", "field_name": "email",
                         "log_event_id": "0190f1a2-0000-7000-8000-0000000000e1"});
        let v = call(
            &core,
            "protect_log_field",
            &with(ctx.clone(), json!({"plaintext_b64": b64(b"a@b.example")})),
        )
        .unwrap();
        let opened = call(
            &core,
            "open_log_field",
            &with(ctx.clone(), json!({"value": v.clone()})),
        )
        .unwrap();
        assert_eq!(opened["plaintext_b64"], b64(b"a@b.example"));
        let mut other = ctx;
        other["field_name"] = json!("phone");
        assert!(call(&core, "open_log_field", &with(other, json!({"value": v}))).is_err());

        assert!(call(&core, "no_such_operation", &json!({})).is_err());
        assert!(core.call("protect_field", "not json").is_err());
        let mut unknown = mode_a(&core, "active");
        unknown["extra"] = json!(1);
        assert!(call(&core, "import_field_keys", &unknown).is_err());
    }

    fn b64d(v: &Value) -> Vec<u8> {
        B64.decode(v.as_str().unwrap()).unwrap()
    }

    #[test]
    fn provider_form_kems() {
        let core = CoreHandle::open(CONFIG).unwrap();
        for (alg, secret_len) in [
            ("ML-KEM-768", 32),
            ("ML-KEM-1024", 32),
            ("X25519MLKEM768", 64),
        ] {
            let k = call(&core, "generate_key", &json!({"algorithm": alg})).unwrap();
            let e = call(
                &core,
                "kem_encapsulate",
                &json!({"algorithm": alg, "public_key_b64": k["public_key_b64"]}),
            )
            .unwrap();
            let d = call(
                &core,
                "kem_decapsulate",
                &json!({"algorithm": alg,
                "private_key_b64": k["secret_b64"], "ciphertext_b64": e["ciphertext_b64"]}),
            )
            .unwrap();
            assert_eq!(e["shared_secret_b64"], d["shared_secret_b64"], "{alg}");
            assert_eq!(b64d(&d["shared_secret_b64"]).len(), secret_len, "{alg}");
        }
    }

    #[test]
    fn provider_form_signatures_macs_ciphers_hashes() {
        let core = CoreHandle::open(CONFIG).unwrap();
        for alg in [
            "ML-DSA-65",
            "ML-DSA-87",
            "MLDSA65-Ed25519-SHA512",
            "MLDSA87-ECDSA-P384-SHA512",
        ] {
            let k = call(&core, "generate_key", &json!({"algorithm": alg})).unwrap();
            let msg = b64(b"canonical signed input");
            let s = call(
                &core,
                "sign",
                &json!({"algorithm": alg,
                "private_key_b64": k["secret_b64"], "message_b64": msg}),
            )
            .unwrap();
            let ok = call(
                &core,
                "verify",
                &json!({"algorithm": alg, "public_key_b64": k["public_key_b64"],
                "message_b64": msg, "signature_b64": s["signature_b64"]}),
            )
            .unwrap();
            assert_eq!(ok["valid"], true, "{alg}");
            let bad = call(
                &core,
                "verify",
                &json!({"algorithm": alg, "public_key_b64": k["public_key_b64"],
                "message_b64": b64(b"another input"), "signature_b64": s["signature_b64"]}),
            )
            .unwrap();
            assert_eq!(bad["valid"], false, "{alg}");
        }

        let key = call(&core, "generate_key", &json!({"algorithm": "HMAC-SHA256"})).unwrap();
        let t = call(
            &core,
            "mac",
            &json!({"algorithm": "HMAC-SHA256",
            "key_b64": key["secret_b64"], "data_b64": b64(b"data")}),
        )
        .unwrap();
        let v = call(
            &core,
            "mac_verify",
            &json!({"algorithm": "HMAC-SHA256", "key_b64": key["secret_b64"],
            "data_b64": b64(b"data"), "tag_b64": t["tag_b64"]}),
        )
        .unwrap();
        assert_eq!(v["valid"], true);
        let v = call(
            &core,
            "mac_verify",
            &json!({"algorithm": "HMAC-SHA256", "key_b64": key["secret_b64"],
            "data_b64": b64(b"other"), "tag_b64": t["tag_b64"]}),
        )
        .unwrap();
        assert_eq!(v["valid"], false);

        let key = call(&core, "generate_key", &json!({"algorithm": "AES-256-CTR"})).unwrap();
        assert!(key["public_key_b64"].is_null());
        let iv = b64(&[7u8; 16]);
        let c = call(
            &core,
            "encrypt",
            &json!({"algorithm": "AES-256-CTR", "key_b64": key["secret_b64"],
            "iv_b64": iv, "data_b64": b64(b"plaintext")}),
        )
        .unwrap();
        let p = call(
            &core,
            "decrypt",
            &json!({"algorithm": "AES-256-CTR", "key_b64": key["secret_b64"],
            "iv_b64": iv, "data_b64": c["data_b64"]}),
        )
        .unwrap();
        assert_eq!(b64d(&p["data_b64"]), b"plaintext");

        let d = call(
            &core,
            "digest",
            &json!({"algorithm": "SHA-256", "data_b64": b64(b"abc")}),
        )
        .unwrap();
        let hex: String = b64d(&d["digest_b64"])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let r = call(&core, "random_bytes", &json!({"length": 32})).unwrap();
        assert_eq!(b64d(&r["bytes_b64"]).len(), 32);
        assert!(call(&core, "random_bytes", &json!({"length": 0})).is_err());
    }

    #[test]
    fn provider_form_refuses_what_it_does_not_serve() {
        let core = CoreHandle::open(CONFIG).unwrap();
        for (op, alg, why) in [
            ("generate_key", "Ed25519", "inside a hybrid"),
            ("generate_key", "X25519", "inside a hybrid"),
            ("generate_key", "RSA-4096", "inside a hybrid"),
            ("generate_key", "XCHACHA20", "inside a hybrid"),
            ("generate_key", "SLH-DSA-SHA2-128s", "below the minimum"),
            ("generate_key", "MD5", "not in the algorithm registry"),
            ("digest", "HMAC-SHA256", "not a hash"),
            ("sign", "ML-KEM-768", "not a signature"),
        ] {
            // Only the fields each operation reads, so the algorithm check is what refuses it.
            let request = match op {
                "digest" => json!({"algorithm": alg, "data_b64": ""}),
                "sign" => json!({"algorithm": alg, "private_key_b64": "", "message_b64": ""}),
                _ => json!({"algorithm": alg}),
            };
            let e = call(&core, op, &request).unwrap_err();
            assert_eq!(e.reason, "algorithm_not_served", "{alg}");
            assert!(e.message.contains(why), "{alg}: {}", e.message);
        }
    }

    #[test]
    fn wire_envelopes_mode_b() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let sender = "0190f1a2-0000-7000-8000-0000000000a1";
        let receiver = "0190f1a2-0000-7000-8000-0000000000b2";
        let sb = json!({"org_id": sender, "key_label": "payments-sign", "key_version": 1});
        let rb = json!({"org_id": receiver, "key_label": "payments-in", "key_version": 2});
        let (ds_sk, ds_pk) = material(&core, "ML-DSA-65");
        let (kem_sk, kem_pk) = material(&core, "ML-KEM-768");
        let signer = |secret: bool| {
            let mut a = json!({"binding": sb, "status": "active", "algorithm": "ML-DSA-65",
                               "public_key_b64": b64(&ds_pk)});
            if secret {
                a["secret_b64"] = json!(b64(&ds_sk));
            }
            a
        };
        let recipient = |private: bool| {
            let mut e = json!({"binding": rb, "status": "active", "cipher": "AES-256-CTR", "mode": "kem",
                               "algorithm": "ML-KEM-768", "public_key_b64": b64(&kem_pk)});
            if private {
                e["private_key_b64"] = json!(b64(&kem_sk));
            }
            e
        };
        let send_keys = call(
            &core,
            "import_wire_keys",
            &json!({"signer": signer(true), "recipient": recipient(false)}),
        )
        .unwrap()["keys_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let recv_keys = call(
            &core,
            "import_wire_keys",
            &json!({"signer": signer(false), "recipient": recipient(true)}),
        )
        .unwrap()["keys_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let now: u64 = 1_790_000_000_000;
        let header = json!({"channel": "b2b", "sender_org_id": sender, "receiver_org_id": receiver,
            "signer_key_label": "payments-sign", "signer_key_version": 1,
            "recipient_key_label": "payments-in", "recipient_key_version": 2,
            "message_id": "0190f1a2-0000-7000-8000-0000000000c3", "endpoint": "POST /v1/payments",
            "timestamp_epoch_ms": now.to_string()});
        let sealed = call(
            &core,
            "seal_wire",
            &json!({"keys_id": send_keys, "header": header,
            "payload_b64": b64(b"{\"amount\":\"10.00\"}")}),
        )
        .unwrap();
        let env = sealed["envelope"].as_str().unwrap().to_owned();

        let parsed = call(&core, "parse_wire", &json!({"envelope": env})).unwrap();
        assert_eq!(parsed["header"]["signer_key_label"], "payments-sign");
        assert_eq!(parsed["header"]["recipient_key_version"], 2);

        let open = |keys: &str, envelope: &str, extra: Value| {
            call(
                &core,
                "open_wire",
                &with(
                    json!({"keys_id": keys, "envelope": envelope,
                "receiver_org_id": receiver, "channel": "b2b", "now_epoch_ms": now + 1000,
                "window_ms": 300_000, "endpoint": "POST /v1/payments"}),
                    extra,
                ),
            )
        };
        let o = open(&recv_keys, &env, json!({})).unwrap();
        assert_eq!(
            B64.decode(o["payload_b64"].as_str().unwrap()).unwrap(),
            b"{\"amount\":\"10.00\"}"
        );
        assert_eq!(o["sender_org_id"], sender);
        assert_eq!(o["message_id"], "0190f1a2-0000-7000-8000-0000000000c3");

        let reason = |r: Result<Value, FfiError>| r.unwrap_err().reason;
        assert_eq!(
            reason(open(&recv_keys, &env, json!({"message_id_seen": true}))),
            "replay_detected"
        );
        assert_eq!(
            reason(open(
                &recv_keys,
                &env,
                json!({"now_epoch_ms": now + 600_000})
            )),
            "stale_timestamp"
        );
        assert_eq!(
            reason(open(
                &recv_keys,
                &env,
                json!({"endpoint": "POST /v1/refunds"})
            )),
            "context_mismatch"
        );
        let mut tampered: Value = serde_json::from_str(&env).unwrap();
        let mut ct = B64
            .decode(tampered["ciphertext"].as_str().unwrap())
            .unwrap();
        if let Some(b) = ct.first_mut() {
            *b ^= 1;
        }
        tampered["ciphertext"] = json!(B64.encode(&ct));
        assert_eq!(
            reason(open(&recv_keys, &tampered.to_string(), json!({}))),
            "signature_invalid"
        );
        // A field given twice is refused, whichever copy is genuine: another reader of the same
        // text could act on the other value.
        let parsed: Value = serde_json::from_str(&env).unwrap();
        for field_name in ["receiver_org_id", "message_id", "ciphertext"] {
            let genuine = parsed[field_name].to_string();
            let original = format!("\"{field_name}\":{genuine}");
            assert!(env.contains(&original), "{field_name}");
            for (first, second) in [
                ("\"forged\"", genuine.as_str()),
                (genuine.as_str(), "\"forged\""),
            ] {
                // `first` added at the start, `second` in the original place.
                let rest = env.strip_prefix('{').unwrap().replacen(
                    &original,
                    &format!("\"{field_name}\":{second}"),
                    1,
                );
                let doubled = format!("{{\"{field_name}\":{first},{rest}");
                assert_eq!(
                    reason(open(&recv_keys, &doubled, json!({}))),
                    "envelope_malformed",
                    "{field_name}"
                );
            }
        }
        // A request with a name twice is refused before anything else.
        let e = core
            .call("parse_wire", r#"{"envelope": "{}", "envelope": "{}"}"#)
            .unwrap_err();
        assert_eq!(e.reason, "invalid_request");
        // The sender's key set cannot open (no decapsulation key); field operations refuse wire keys.
        assert!(open(&send_keys, &env, json!({})).is_err());
        assert!(
            call(
                &core,
                "open_field",
                &with(field(&recv_keys), json!({"value": {}}))
            )
            .is_err()
        );
        assert_eq!(
            reason(call(&core, "parse_wire", &json!({"envelope": "{}"}))),
            "envelope_malformed"
        );
    }

    #[test]
    fn mode_c_subject_fields_verify_before_the_subject_key() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let purpose = keys_id(&core, &mode_a(&core, "active"));
        let (subject_key, _) = material(&core, "AES-256-CTR");
        let subject = json!({"data_subject_id": "0190f1a2-0000-7000-8000-0000000000d4",
                             "subject_key_id": "0190f1a2-0000-7000-8000-0000000000d5"});
        let v = call(
            &core,
            "protect_subject_field",
            &with(
                with(field(&purpose), subject.clone()),
                json!({"subject_key_b64": b64(&subject_key), "plaintext_b64": b64(b"diagnosis")}),
            ),
        )
        .unwrap();

        let verified = call(
            &core,
            "verify_subject_field",
            &with(
                with(field(&purpose), subject.clone()),
                json!({"value": v.clone()}),
            ),
        )
        .unwrap();
        let id = verified["verified_id"].as_str().unwrap().to_owned();
        let opened = call(
            &core,
            "decrypt_subject_field",
            &json!({"verified_id": id, "subject_key_b64": b64(&subject_key)}),
        )
        .unwrap();
        assert_eq!(opened["plaintext_b64"], b64(b"diagnosis"));
        // Single use.
        let e = call(
            &core,
            "decrypt_subject_field",
            &json!({"verified_id": id, "subject_key_b64": b64(&subject_key)}),
        )
        .unwrap_err();
        assert_eq!(e.reason, "not_verified");

        // A tampered value, or one bound to another subject key, never yields a verified_id.
        let mut tampered = v.clone();
        tampered["signature_b64"] = json!(b64(&[0u8; 64]));
        assert!(
            call(
                &core,
                "verify_subject_field",
                &with(
                    with(field(&purpose), subject.clone()),
                    json!({"value": tampered})
                )
            )
            .is_err()
        );
        let mut other = subject;
        other["subject_key_id"] = json!("0190f1a2-0000-7000-8000-0000000000d6");
        assert!(
            call(
                &core,
                "verify_subject_field",
                &with(with(field(&purpose), other), json!({"value": v}))
            )
            .is_err()
        );
    }

    /// `subject_values.accept_v1 = false` is enforced here too, not only in the engine: a value
    /// written before the key commitment (DB_FIELD_SUBJECT:v1) never yields a verified_id.
    #[test]
    fn uncommitted_subject_values_follow_accept_v1() {
        use pqc_agility_core::crypto_core::SUBJECT_KEY_COMMITMENT_LEN;
        use pqc_agility_core::signed_inputs::{DbField, DbSubjectField, KeyBinding, Payload};
        let strict = r#"{"config_version": 1, "profile": "development", "io": "native",
                        "subject_values": {"accept_v1": false}}"#;
        for (config, accepted) in [(CONFIG, true), (strict, false)] {
            let core = CoreHandle::open(config).unwrap();
            let keys = mode_a(&core, "active");
            let mac_key = b64d(&keys["authentication"]["secret_b64"]);
            let purpose = keys_id(&core, &keys);
            let (subject_key, _) = material(&core, "AES-256-CTR");
            let (ds, sk) = (
                "0190f1a2-0000-7000-8000-0000000000d4",
                "0190f1a2-0000-7000-8000-0000000000d5",
            );
            let subject = json!({"data_subject_id": ds, "subject_key_id": sk});
            let v2 = call(
                &core,
                "protect_subject_field",
                &with(
                    with(field(&purpose), subject.clone()),
                    json!({"subject_key_b64": b64(&subject_key), "plaintext_b64": b64(b"diagnosis")}),
                ),
            )
            .unwrap();
            // The same value as written before the commitment: iv || ciphertext, signed as v1.
            let stored = b64d(&v2["ciphertext_b64"]);
            let rest = &stored[SUBJECT_KEY_COMMITMENT_LEN..];
            let (iv, ciphertext) = rest.split_at(16);
            let record_pk = vec!["0190f1a2-0000-7000-8000-000000000001".to_owned()];
            let input = DbSubjectField {
                field: DbField {
                    key: KeyBinding {
                        org_id: Some("0190f1a2-0000-7000-8000-00000000000a"),
                        key_label: "patients",
                        key_version: 1,
                    },
                    table: "patients",
                    column: "mrn",
                    record_pk: &record_pk,
                    row_version: None,
                    payload: Payload {
                        kem_ciphertext: None,
                        iv,
                        ciphertext,
                    },
                },
                data_subject_id: ds,
                subject_key_id: sk,
                commitment: None,
            }
            .signed_input()
            .unwrap();
            let Resolution::Direct(i) = core.chain.resolve("HMAC-SHA512").unwrap() else {
                panic!("HMAC is served directly");
            };
            let p = core.chain.provider(i).unwrap();
            let mac = p
                .mac(
                    "HMAC-SHA512",
                    &p.import_key("HMAC-SHA512", &mac_key).unwrap(),
                    &input,
                )
                .unwrap();
            let mut v1 = v2.clone();
            v1["ciphertext_b64"] = json!(b64(rest));
            v1["signature_b64"] = json!(b64(&mac));
            let r = call(
                &core,
                "verify_subject_field",
                &with(with(field(&purpose), subject), json!({"value": v1})),
            );
            if accepted {
                assert_eq!(r.unwrap()["committed"], json!(false));
            } else {
                assert_eq!(r.unwrap_err().reason, "subject_value_uncommitted");
            }
        }
    }

    fn s(v: &Value, k: &str) -> String {
        v.get(k).and_then(Value::as_str).unwrap().to_owned()
    }

    fn u(v: &Value, k: &str) -> u64 {
        v.get(k).and_then(Value::as_str).unwrap().parse().unwrap()
    }

    /// Seals `plaintext` in 32-byte chunks; returns the whole object as the host would store it.
    fn seal_object(core: &CoreHandle, keys: &str, plaintext: &[u8]) -> Vec<u8> {
        let start = call(
            core,
            "seal_file_start",
            &json!({"keys_id": keys,
            "file_id": "0190f1a2-0000-7000-8000-0000000000f1", "chunk_size": 32}),
        )
        .unwrap();
        let id = s(&start, "file_state_id");
        let mut object = b64d(&start["prefix_b64"]);
        let chunks: Vec<&[u8]> = plaintext.chunks(32).collect();
        for (i, c) in chunks.iter().enumerate() {
            let r = call(
                core,
                "seal_file_chunk",
                &json!({"file_state_id": id,
                "plaintext_b64": b64(c), "is_final": i + 1 == chunks.len()}),
            )
            .unwrap();
            object.extend(b64d(&r["ciphertext_b64"]));
        }
        let fin = call(core, "seal_file_finish", &json!({"file_state_id": id})).unwrap();
        assert_eq!(u(&fin, "plaintext_length"), plaintext.len() as u64);
        object.extend(b64d(&fin["suffix_b64"]));
        object
    }

    /// Splits an object into (prefix, body, footer) the way a host does with ranged reads.
    fn split(core: &CoreHandle, object: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let head = object.get(..8).unwrap();
        let tail = object.get(object.len() - 8..).unwrap();
        let plen =
            call(core, "file_prefix_length", &json!({"head_b64": b64(head)})).unwrap()["length"]
                .as_u64()
                .unwrap() as usize;
        let flen = u(
            &call(core, "file_footer_length", &json!({"tail_b64": b64(tail)})).unwrap(),
            "length",
        ) as usize;
        let footer_start = object.len() - 8 - flen;
        (
            object.get(..plen).unwrap().to_vec(),
            object.get(plen..footer_start).unwrap().to_vec(),
            object.get(footer_start..object.len() - 8).unwrap().to_vec(),
        )
    }

    #[test]
    fn files_seal_open_ranges_and_stream_verification() {
        let core = CoreHandle::open(CONFIG).unwrap();
        let plaintext: Vec<u8> = (0u8..80).collect(); // chunks of 32, 32, 16
        let (kem_sk, kem_pk) = material(&core, "ML-KEM-768");
        let (ds_sk, ds_pk) = material(&core, "ML-DSA-65");
        let mode_b = json!({
            "encryption": {"binding": binding(1), "status": "active", "cipher": "AES-256-CTR", "mode": "kem",
                           "algorithm": "ML-KEM-768", "public_key_b64": b64(&kem_pk),
                           "private_key_b64": b64(&kem_sk)},
            "authentication": {"binding": binding(1), "status": "active", "algorithm": "ML-DSA-65",
                               "secret_b64": b64(&ds_sk), "public_key_b64": b64(&ds_pk)}});
        for set in [mode_a(&core, "active"), mode_b] {
            let keys = keys_id(&core, &set);
            let object = seal_object(&core, &keys, &plaintext);
            let (prefix, body, footer) = split(&core, &object);

            let open = call(
                &core,
                "open_file_start",
                &json!({"keys_id": keys,
                "prefix_b64": b64(&prefix), "footer_b64": b64(&footer)}),
            )
            .unwrap();
            assert_eq!(u(&open, "chunk_count"), 3);
            let id = s(&open, "file_state_id");
            let mut out = Vec::new();
            for (i, c) in body.chunks(32).enumerate() {
                let p = call(
                    &core,
                    "open_file_chunk",
                    &json!({"file_state_id": id, "index": i,
                    "ciphertext_b64": b64(c)}),
                )
                .unwrap();
                out.extend(b64d(&p["plaintext_b64"]));
            }
            assert_eq!(out, plaintext);

            // Ranged read: bytes 40..70 are in chunks 1 and 2, at the offsets the opener reports.
            let r = call(
                &core,
                "file_chunks_for_range",
                &json!({"file_state_id": id,
                "offset": 40, "length": 30}),
            )
            .unwrap();
            assert_eq!((u(&r, "first"), u(&r, "last")), (1, 2));
            let loc = call(
                &core,
                "file_chunk_location",
                &json!({"file_state_id": id, "index": 2}),
            )
            .unwrap();
            let (off, len) = (u(&loc, "offset") as usize, u(&loc, "length") as usize);
            assert_eq!(len, 16);
            let chunk2 = object.get(off..off + len).unwrap();
            let p = call(
                &core,
                "open_file_chunk",
                &json!({"file_state_id": id, "index": 2,
                "ciphertext_b64": b64(chunk2)}),
            )
            .unwrap();
            assert_eq!(b64d(&p["plaintext_b64"]), plaintext.get(64..).unwrap());

            // A modified chunk is refused before decryption; a modified footer at the start.
            let mut bad = chunk2.to_vec();
            bad[0] ^= 1;
            let e = call(
                &core,
                "open_file_chunk",
                &json!({"file_state_id": id, "index": 2,
                "ciphertext_b64": b64(&bad)}),
            )
            .unwrap_err();
            assert_eq!(e.reason, "signature_invalid");
            let mut bad_footer = footer.clone();
            bad_footer[3] ^= 1;
            assert!(
                call(
                    &core,
                    "open_file_start",
                    &json!({"keys_id": keys,
                "prefix_b64": b64(&prefix), "footer_b64": b64(&bad_footer)})
                )
                .is_err()
            );

            // Whole-file verification, no plaintext.
            let v = call(
                &core,
                "verify_file_start",
                &json!({"keys_id": keys, "prefix_b64": b64(&prefix)}),
            )
            .unwrap();
            let vid = s(&v, "file_state_id");
            let parts: Vec<&[u8]> = body.chunks(32).collect();
            for (i, c) in parts.iter().enumerate() {
                call(
                    &core,
                    "verify_file_chunk",
                    &json!({"file_state_id": vid,
                    "ciphertext_b64": b64(c), "is_final": i + 1 == parts.len()}),
                )
                .unwrap();
            }
            let ok = call(
                &core,
                "verify_file_finish",
                &json!({"file_state_id": vid,
                "footer_b64": b64(&footer)}),
            )
            .unwrap();
            assert_eq!(ok["valid"], true);

            // State kinds are not interchangeable; closing drops state.
            assert!(
                call(
                    &core,
                    "seal_file_chunk",
                    &json!({"file_state_id": id,
                "plaintext_b64": b64(b"x")})
                )
                .is_err()
            );
            assert_eq!(
                call(&core, "file_close", &json!({"file_state_id": id})).unwrap()["closed"],
                true
            );
            let e = call(
                &core,
                "open_file_chunk",
                &json!({"file_state_id": id, "index": 0,
                "ciphertext_b64": b64(b"x")}),
            )
            .unwrap_err();
            assert_eq!(e.reason, "file_not_found");
        }
        let keys = keys_id(&core, &mode_a(&core, "active"));
        assert!(
            call(
                &core,
                "seal_file_start",
                &json!({"keys_id": keys,
            "file_id": "0190f1a2-0000-7000-8000-0000000000f2", "chunk_size": 16 * 1024 * 1024})
            )
            .is_err()
        );
    }

    #[test]
    fn requests_are_wiped() {
        let mut v = json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});
        wipe_json(&mut v);
        assert_eq!(v, json!({"a": "", "b": ["", {"c": ""}], "n": 1}));
    }
}
