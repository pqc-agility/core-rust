//! The sans-I/O form of the C ABI (`pqca_core_*`): the host resolves keys with its own I/O
//! (database driver, secrets-store SDK, asynchronous runtime) and the core computes. The handle
//! has no database, network, file, or clock access.
//!
//! * **Key sets:** `import_field_keys` imports one resolved key set (encryption, authentication,
//!   and blind-index keys with their bindings and statuses) into the providers the chain selects
//!   and returns an opaque `keys_id`. Secret material crosses the boundary once; later calls name
//!   the key set. `release_keys` drops it (the material is wiped). Private keys given with their
//!   registered public key are checked against it on import.
//! * **Operations** mirror `ICryptoCore` (contracts, Execution Model): fields, blind indexes, and
//!   log fields, with the same byte formats, lifecycle rules (writes need active keys; reads
//!   accept active and verify-decrypt-only; lock-step bindings), and verify-before-decrypt order
//!   as the engine form.
//! * **Values** are returned unencoded (Base64 in JSON); encoding for storage columns is the
//!   host's choice of `output_encoding`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{
    AuthenticationKey, Binding, BlindIndexKey, CryptoCore, EncryptionKey, EncryptionMode,
    LogContext, ProtectedValue, ResolvedFieldKeys,
};
use pqc_agility_core::key_import::import_key_material;
use pqc_agility_core::provider::KeyHandle;
use pqc_agility_core::storage::ValueEncodings;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    CryptoSettings, FfiError, FfiResult, binding_json, cfg, field_context, key_status, only_keys,
    opt_str, opt_u32, parse, str_field, u32_field, wipe_json,
};

/// Most key sets one handle holds at a time (a host releases them or reuses their ids).
const MAX_KEY_SETS: usize = 4096;

/// The core handle.
pub struct CoreHandle {
    chain: Arc<ProviderChain>,
    core: CryptoCore,
    field_keys: Mutex<HashMap<String, Arc<ResolvedFieldKeys>>>,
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
                "provisioning",
            ],
        )?;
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
        let chain = CryptoSettings::parse(&c)?.chain()?;
        Ok(Self {
            core: CryptoCore::new(chain.clone()),
            chain,
            field_keys: Mutex::new(HashMap::new()),
        })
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

    fn keys(&self, req: &Value) -> FfiResult<Arc<ResolvedFieldKeys>> {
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
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let id = self
            .chain
            .new_uuid_v7(now)
            .ok_or_else(|| FfiError::request("random number generator unavailable"))?;
        let mut map = self
            .field_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_KEY_SETS {
            return Err(FfiError::request(
                "too many key sets held; release unused ones",
            ));
        }
        map.insert(id.clone(), Arc::new(keys));
        Ok(id)
    }

    /// Runs an operation; returns the response JSON (wiped on drop: it may hold plaintext). The
    /// parsed request, which may hold key material or plaintext, is wiped afterwards.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        let mut req = parse(request_json)?;
        let result = self.dispatch(operation, &req);
        wipe_json(&mut req);
        result
    }

    fn dispatch(&self, operation: &str, req: &Value) -> FfiResult<Zeroizing<String>> {
        let out = match operation {
            "import_field_keys" => json!({ "keys_id": self.import_field_keys(req)? }).to_string(),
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
            other => return Err(FfiError::request(format!("unknown operation {other}"))),
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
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

    #[test]
    fn requests_are_wiped() {
        let mut v = json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});
        wipe_json(&mut v);
        assert_eq!(v, json!({"a": "", "b": ["", {"c": ""}], "n": 1}));
    }
}
