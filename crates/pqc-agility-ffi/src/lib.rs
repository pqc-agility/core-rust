//! C ABI of the PQC Agility library, for language bindings (Blueprint Section 6.4; contracts
//! Section 1). The C declarations are in `include/pqc_agility.h`; [`abi`] implements them.
//!
//! This module is the safe layer behind the ABI: configuration, the handles, and the
//! operations, all as JSON text in and out. The C boundary only converts pointers and strings.
//!
//! * **Engine** ([`EngineHandle`]): the blocking engine over a Rust store adapter (PostgreSQL or
//!   MySQL/MariaDB) for one service: fields, per-data-subject fields, messages
//!   between organizations, public keys, and rotation batches.
//! * **Provisioning** ([`ProvisioningHandle`]): key versions, field policies, profiles,
//!   counterparties, the live CBOM (CycloneDX 1.6), the audit chain, and rotation jobs.
//! * **Erasure** ([`ErasureHandle`]): retention rules, legal holds, and erasure requests, under
//!   the erasure operator's database user.
//! * **Core** ([`CoreHandle`]): the sans-I/O core.
//!
//! Operations are selected by name, so new ones never change the C ABI. Byte strings (plaintext)
//! are Base64 in JSON. Database credentials are read from the environment (`{prefix}_PASSWORD_FILE`
//! or `{prefix}_PASSWORD`, see the store adapters' `from_env`), never from configuration strings.
//! Errors carry a reason code and a message without secrets or personal data.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::crypto_core::{Binding, CryptoError, FieldContext, KeyStatus};
use pqc_agility_core::engine::{Engine, StoreError};
use pqc_agility_core::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, FieldPolicySpec, KeyVersionRequest,
    ProvisioningError,
};
use pqc_agility_core::storage::StoredValue;
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub mod abi;
pub mod core_form;
mod erasure;
pub mod registry;
mod rotation;

pub use core_form::CoreHandle;
pub use erasure::ErasureHandle;
pub use operations::operations_of;
pub(crate) use pqca::CryptoSettings;

/// Library version.
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// An error crossing the ABI: a stable reason code and a message without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiError {
    /// Reason code (e.g., `invalid_config`, `invalid_request`, `key_not_found`).
    pub reason: String,
    /// Description for logs.
    pub message: String,
    /// Correlation identifier of a cryptographic failure, when known.
    pub correlation_id: Option<String>,
}

impl FfiError {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            reason: reason.to_owned(),
            message: message.into(),
            correlation_id: None,
        }
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new("invalid_config", message)
    }

    fn request(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }

    /// The error as JSON (`{"reason", "message", "correlation_id"}`).
    pub fn to_json(&self) -> String {
        json!({
            "reason": self.reason,
            "message": self.message,
            "correlation_id": self.correlation_id,
        })
        .to_string()
    }
}

impl From<CryptoError> for FfiError {
    fn from(e: CryptoError) -> Self {
        Self {
            reason: e.reason().as_str().to_owned(),
            message: format!("operation failed: {}", e.reason().as_str()),
            correlation_id: e.correlation_id(),
        }
    }
}

impl From<StoreError> for FfiError {
    fn from(e: StoreError) -> Self {
        Self::new(e.kind().reason().as_str(), e.message())
    }
}

impl From<ProvisioningError> for FfiError {
    fn from(e: ProvisioningError) -> Self {
        let reason = match &e {
            ProvisioningError::Invalid(_) => "invalid_request",
            ProvisioningError::NotFound(_) => "not_found",
            ProvisioningError::Transition(_) => "transition_not_allowed",
            ProvisioningError::SameActor => "same_actor",
            ProvisioningError::Algorithm(_) => "algorithm_not_allowed",
            ProvisioningError::Policy(_) => "policy_refused",
            ProvisioningError::Store(s) => s.kind().reason().as_str(),
        };
        Self::new(reason, e.to_string())
    }
}

impl From<pqca::Error> for FfiError {
    fn from(e: pqca::Error) -> Self {
        Self::new(&e.reason, e.message)
    }
}

/// Result type of the safe layer.
pub type FfiResult<T> = Result<T, FfiError>;

// ----------------------------------------------------------------------------- JSON helpers

/// The operations of each handle: the only names its `call` accepts, besides `operations`, which
/// returns `{"abi": "MAJOR.MINOR", "operations": [...]}`. A name the code handles but this list
/// lacks is refused, so the list cannot fall behind the code; a test calls every listed name.
pub mod operations {
    use serde_json::json;
    use zeroize::Zeroizing;

    use crate::{FfiResult, abi, unknown_operation};

    /// The engine handle.
    pub const ENGINE: &[&str] = &[
        "protect_field",
        "open_field",
        "blind_index_query",
        "protect_subject_field",
        "open_subject_field",
        "seal_wire",
        "open_wire",
        "public_keys",
        "invalidate_counterparty",
        "clear_wire_cache",
        "rotate_batch",
        "validate_batch",
        "count_subject_values",
    ];
    /// The provisioning handle.
    pub const PROVISIONING: &[&str] = &[
        "add_key_version",
        "change_key_status",
        "upsert_field_policy",
        "assign_profile",
        "evaluate_policy",
        "list_actions",
        "set_action_state",
        "verify_audit_chain",
        "write_checkpoint",
        "checkpoints",
        "generate_checkpoint_key",
        "export_cbom",
        "register_counterparty",
        "set_counterparty_status",
        "import_counterparty_keys",
        "upsert_wire_channel_policy",
        "plan_rotation",
        "approve_rotation",
        "start_rotation",
        "cancel_rotation",
        "record_checks",
        "complete_validation",
        "cut_over",
    ];
    /// The erasure handle.
    pub const ERASURE: &[&str] = &[
        "set_retention",
        "record_trigger",
        "release_retention",
        "set_legal_hold",
        "release_legal_hold",
        "request_erasure",
        "process_due",
        "cancel_request",
        "reinstate",
    ];
    /// The core handle.
    pub const CORE: &[&str] = &[
        "import_field_keys",
        "import_wire_keys",
        "release_keys",
        "protect_field",
        "open_field",
        "blind_indexes",
        "protect_log_field",
        "open_log_field",
        "protect_subject_field",
        "verify_subject_field",
        "decrypt_subject_field",
        "parse_wire",
        "seal_wire",
        "open_wire",
        "file_prefix_length",
        "file_footer_length",
        "seal_file_start",
        "seal_file_chunk",
        "seal_file_finish",
        "open_file_start",
        "open_file_chunk",
        "file_chunk_location",
        "file_chunks_for_range",
        "verify_file_start",
        "verify_file_chunk",
        "verify_file_finish",
        "file_close",
        "random_bytes",
        "generate_key",
        "digest",
        "mac",
        "mac_verify",
        "encrypt",
        "decrypt",
        "kem_encapsulate",
        "kem_decapsulate",
        "sign",
        "verify",
    ];

    /// The request fields each operation reads, by handle kind. A request with any other field is
    /// refused before the operation runs (`invalid_request`, "request: unknown key {name}", the
    /// smallest unknown name by bytes), as the deployment configuration and the key imports are.
    pub(crate) const ENGINE_FIELDS: &[(&str, &[&str])] = &[
        (
            "protect_field",
            &[
                "table",
                "column",
                "record_pk",
                "row_version",
                "plaintext_b64",
                "org_id",
            ],
        ),
        (
            "open_field",
            &["table", "column", "record_pk", "row_version", "value"],
        ),
        ("blind_index_query", &["table", "column", "value", "org_id"]),
        (
            "protect_subject_field",
            &[
                "table",
                "column",
                "record_pk",
                "row_version",
                "plaintext_b64",
                "data_subject_id",
                "org_id",
            ],
        ),
        (
            "open_subject_field",
            &[
                "table",
                "column",
                "record_pk",
                "row_version",
                "value",
                "data_subject_id",
            ],
        ),
        (
            "seal_wire",
            &[
                "payload_b64",
                "channel",
                "org_id",
                "counterparty_id",
                "internal_receiver_org_id",
                "message_id",
                "endpoint",
                "session_id",
                "stream_id",
                "sequence",
            ],
        ),
        ("open_wire", &["channel", "org_id", "endpoint", "envelope"]),
        ("public_keys", &["org_id", "key_label", "key_version"]),
        ("invalidate_counterparty", &["counterparty_id"]),
        ("clear_wire_cache", &[]),
        (
            "rotate_batch",
            &[
                "layout",
                "target_env_prefix",
                "table",
                "column",
                "org_id",
                "target_version",
                "after",
                "limit",
            ],
        ),
        (
            "validate_batch",
            &[
                "layout",
                "target_env_prefix",
                "table",
                "column",
                "org_id",
                "target_version",
                "after",
                "limit",
                "report",
            ],
        ),
        (
            "count_subject_values",
            &[
                "layout",
                "target_env_prefix",
                "table",
                "column",
                "org_id",
                "after",
                "limit",
            ],
        ),
    ];
    pub(crate) const PROVISIONING_FIELDS: &[(&str, &[&str])] = &[
        (
            "add_key_version",
            &[
                "actor",
                "org_id",
                "key_label",
                "encryption_algorithm",
                "kem_algorithm",
                "ds_algorithm",
                "blind_index_algorithm",
                "subject_kek",
            ],
        ),
        (
            "change_key_status",
            &[
                "actor",
                "org_id",
                "key_label",
                "key_version",
                "status",
                "reason",
            ],
        ),
        (
            "upsert_field_policy",
            &[
                "actor",
                "service_name",
                "table_name",
                "column_name",
                "classification",
                "key_label",
                "data_subject_scope",
                "blind_index_mode",
                "normalization_rule",
                "compound_columns",
                "active",
            ],
        ),
        (
            "assign_profile",
            &[
                "actor",
                "org_id",
                "counterparty_id",
                "profile_name",
                "effective_from",
            ],
        ),
        ("evaluate_policy", &["actor", "as_of"]),
        (
            "list_actions",
            &["states", "org_id", "key_label", "after", "limit"],
        ),
        (
            "set_action_state",
            &["actor", "action_id", "state", "reason"],
        ),
        ("verify_audit_chain", &["checkpoints", "include_stored"]),
        ("write_checkpoint", &[]),
        ("checkpoints", &[]),
        ("generate_checkpoint_key", &[]),
        ("export_cbom", &["include_tenants", "include_nodes"]),
        (
            "register_counterparty",
            &["actor", "org_id", "partner_org_id", "display_name"],
        ),
        (
            "set_counterparty_status",
            &["actor", "counterparty_id", "status", "reason"],
        ),
        (
            "import_counterparty_keys",
            &[
                "actor",
                "counterparty_id",
                "key_label",
                "key_version",
                "encryption",
                "signature",
            ],
        ),
        (
            "upsert_wire_channel_policy",
            &[
                "actor",
                "org_id",
                "counterparty_id",
                "channel",
                "direction",
                "signer_key_label",
                "recipient_key_label",
                "replay_window_seconds",
                "enabled",
            ],
        ),
        (
            "plan_rotation",
            &[
                "actor",
                "org_id",
                "key_label",
                "from_version",
                "to_version",
                "source_replica_ref",
                "target_database_ref",
            ],
        ),
        ("approve_rotation", &["actor", "job_id"]),
        ("start_rotation", &["actor", "job_id"]),
        ("cancel_rotation", &["actor", "job_id"]),
        (
            "record_checks",
            &["actor", "job_id", "table_name", "checks"],
        ),
        ("complete_validation", &["actor", "job_id"]),
        ("cut_over", &["actor", "job_id", "reason"]),
    ];
    pub(crate) const ERASURE_FIELDS: &[(&str, &[&str])] = &[
        (
            "set_retention",
            &[
                "actor",
                "org_id",
                "data_subject_id",
                "key_label",
                "basis_ref",
                "rule",
            ],
        ),
        (
            "record_trigger",
            &[
                "actor",
                "org_id",
                "data_subject_id",
                "trigger_name",
                "occurred_on",
            ],
        ),
        (
            "release_retention",
            &[
                "actor",
                "org_id",
                "data_subject_id",
                "key_label",
                "basis_ref",
            ],
        ),
        (
            "set_legal_hold",
            &["actor", "org_id", "data_subject_id", "reason"],
        ),
        (
            "release_legal_hold",
            &["actor", "org_id", "data_subject_id"],
        ),
        (
            "request_erasure",
            &[
                "actor",
                "org_id",
                "data_subject_id",
                "key_label",
                "request_ref",
                "today",
            ],
        ),
        ("process_due", &["actor", "today", "limit"]),
        ("cancel_request", &["actor", "request_id", "reason"]),
        (
            "reinstate",
            &["actor", "org_id", "data_subject_id", "key_label"],
        ),
    ];
    pub(crate) const CORE_FIELDS: &[(&str, &[&str])] = &[
        (
            "import_field_keys",
            &["encryption", "authentication", "blind_index"],
        ),
        ("import_wire_keys", &["signer", "recipient"]),
        ("release_keys", &["keys_id"]),
        (
            "protect_field",
            &[
                "keys_id",
                "table",
                "column",
                "record_pk",
                "row_version",
                "plaintext_b64",
                "normalized_for_index",
            ],
        ),
        (
            "open_field",
            &[
                "keys_id",
                "table",
                "column",
                "record_pk",
                "row_version",
                "value",
            ],
        ),
        (
            "blind_indexes",
            &["keys_id", "table", "column", "normalized"],
        ),
        (
            "protect_log_field",
            &[
                "keys_id",
                "log_stream",
                "field_name",
                "log_event_id",
                "plaintext_b64",
            ],
        ),
        (
            "open_log_field",
            &[
                "keys_id",
                "log_stream",
                "field_name",
                "log_event_id",
                "value",
            ],
        ),
        (
            "protect_subject_field",
            &[
                "keys_id",
                "subject_key_b64",
                "data_subject_id",
                "subject_key_id",
                "table",
                "column",
                "record_pk",
                "row_version",
                "plaintext_b64",
                "normalized_for_index",
            ],
        ),
        (
            "verify_subject_field",
            &[
                "keys_id",
                "data_subject_id",
                "subject_key_id",
                "table",
                "column",
                "record_pk",
                "row_version",
                "value",
            ],
        ),
        ("decrypt_subject_field", &["verified_id", "subject_key_b64"]),
        ("parse_wire", &["envelope"]),
        ("seal_wire", &["keys_id", "payload_b64", "header"]),
        (
            "open_wire",
            &[
                "keys_id",
                "envelope",
                "receiver_org_id",
                "channel",
                "now_epoch_ms",
                "window_ms",
                "last_sequence",
                "message_id_seen",
                "endpoint",
            ],
        ),
        ("file_prefix_length", &["head_b64"]),
        ("file_footer_length", &["tail_b64"]),
        ("seal_file_start", &["keys_id", "file_id", "chunk_size"]),
        (
            "seal_file_chunk",
            &["file_state_id", "plaintext_b64", "is_final"],
        ),
        ("seal_file_finish", &["file_state_id"]),
        ("open_file_start", &["keys_id", "prefix_b64", "footer_b64"]),
        (
            "open_file_chunk",
            &["file_state_id", "index", "ciphertext_b64"],
        ),
        ("file_chunk_location", &["file_state_id", "index"]),
        (
            "file_chunks_for_range",
            &["file_state_id", "offset", "length"],
        ),
        ("verify_file_start", &["keys_id", "prefix_b64"]),
        (
            "verify_file_chunk",
            &["file_state_id", "ciphertext_b64", "is_final"],
        ),
        ("verify_file_finish", &["file_state_id", "footer_b64"]),
        ("file_close", &["file_state_id"]),
        ("random_bytes", &["length"]),
        ("generate_key", &["algorithm"]),
        ("digest", &["algorithm", "data_b64"]),
        ("mac", &["algorithm", "key_b64", "data_b64"]),
        (
            "mac_verify",
            &["algorithm", "key_b64", "data_b64", "tag_b64"],
        ),
        ("encrypt", &["algorithm", "key_b64", "iv_b64", "data_b64"]),
        ("decrypt", &["algorithm", "key_b64", "iv_b64", "data_b64"]),
        ("kem_encapsulate", &["algorithm", "public_key_b64"]),
        (
            "kem_decapsulate",
            &["algorithm", "private_key_b64", "ciphertext_b64"],
        ),
        (
            "sign",
            &["algorithm", "private_key_b64", "message_b64", "context_b64"],
        ),
        (
            "verify",
            &[
                "algorithm",
                "public_key_b64",
                "message_b64",
                "signature_b64",
                "context_b64",
            ],
        ),
    ];

    /// The request fields `operation` of a handle kind (`engine`, `provisioning`, `erasure`,
    /// `core`) reads.
    #[must_use]
    pub fn request_fields(kind: &str, operation: &str) -> Option<&'static [&'static str]> {
        let table = match kind {
            "engine" => ENGINE_FIELDS,
            "provisioning" => PROVISIONING_FIELDS,
            "erasure" => ERASURE_FIELDS,
            "core" => CORE_FIELDS,
            _ => return None,
        };
        table
            .iter()
            .find(|(op, _)| *op == operation)
            .map(|(_, f)| *f)
    }

    /// Refuses a request object with a field `operation` does not read. Other JSON values are
    /// left to the operation, which refuses them as before.
    pub(crate) fn check_fields(
        table: &[(&str, &[&str])],
        operation: &str,
        req: &serde_json::Value,
    ) -> FfiResult<()> {
        let allowed = table
            .iter()
            .find(|(op, _)| *op == operation)
            .map_or(&[][..], |(_, f)| *f);
        if let serde_json::Value::Object(m) = req
            && let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str()))
        {
            return Err(crate::FfiError::request(format!(
                "request: unknown key {k}"
            )));
        }
        Ok(())
    }

    /// The operations of a handle kind (`engine`, `provisioning`, `erasure`, `core`).
    #[must_use]
    pub fn operations_of(kind: &str) -> Option<&'static [&'static str]> {
        match kind {
            "engine" => Some(ENGINE),
            "provisioning" => Some(PROVISIONING),
            "erasure" => Some(ERASURE),
            "core" => Some(CORE),
            _ => None,
        }
    }

    /// Answers `operations`, refuses a name not in `list`, and lets a listed name through.
    pub(crate) fn gate(list: &[&str], operation: &str) -> FfiResult<Option<Zeroizing<String>>> {
        if operation == "operations" {
            let abi = format!("{}.{}", abi::PQCA_ABI_MAJOR, abi::PQCA_ABI_MINOR);
            return Ok(Some(Zeroizing::new(
                json!({ "abi": abi, "operations": list }).to_string(),
            )));
        }
        if list.contains(&operation) {
            Ok(None)
        } else {
            Err(unknown_operation(operation))
        }
    }
}

/// Error message for an operation name that is not served. Text the caller passed is echoed only
/// when it looks like an operation name (lowercase letters and `_`, at most 40 characters), so a
/// key or other secret put in the wrong field never reaches an error message or a log.
fn unknown_operation(name: &str) -> FfiError {
    let shown = !name.is_empty()
        && name.len() <= 40
        && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    FfiError::request(if shown {
        format!("unknown operation {name}")
    } else {
        "unknown operation (name not shown)".to_owned()
    })
}

fn parse(json: &str) -> FfiResult<Value> {
    if json.len() > pqc_agility_core::limits::MAX_WIRE_ENVELOPE {
        return Err(FfiError::request("request too large"));
    }
    pqc_agility_core::json::from_str_strict(json).map_err(|e| match e {
        pqc_agility_core::json::StrictJsonError::DuplicateKey => {
            FfiError::request("a name appears twice in one object of the request")
        }
        pqc_agility_core::json::StrictJsonError::Syntax => FfiError::request("request is not JSON"),
    })
}

/// Wipes every string in a parsed request (requests may carry key material or plaintext).
fn wipe_json(v: &mut Value) {
    use zeroize::Zeroize as _;
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_json),
        Value::Object(m) => m.values_mut().for_each(wipe_json),
        _ => {}
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> FfiResult<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| FfiError::request(format!("{key} is required")))
}

fn opt_str<'a>(v: &'a Value, key: &str) -> FfiResult<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(FfiError::request(format!("{key} must be a string"))),
    }
}

fn opt_u32(v: &Value, key: &str) -> FfiResult<Option<u32>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| FfiError::request(format!("{key} must be an unsigned integer"))),
    }
}

fn u32_field(v: &Value, key: &str) -> FfiResult<u32> {
    opt_u32(v, key)?.ok_or_else(|| FfiError::request(format!("{key} is required")))
}

fn bool_field(v: &Value, key: &str, default: bool) -> FfiResult<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(FfiError::request(format!("{key} must be a boolean"))),
    }
}

fn strings(v: &Value, key: &str) -> FfiResult<Vec<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| FfiError::request(format!("{key} must hold strings")))
            })
            .collect(),
        Some(_) => Err(FfiError::request(format!("{key} must be an array"))),
    }
}

fn field_context(v: &Value) -> FfiResult<FieldContext> {
    let record_pk = strings(v, "record_pk")?;
    if record_pk.is_empty() {
        return Err(FfiError::request("record_pk is required"));
    }
    Ok(FieldContext {
        table: str_field(v, "table")?.to_owned(),
        column: str_field(v, "column")?.to_owned(),
        record_pk,
        row_version: opt_u32(v, "row_version")?,
    })
}

fn stored_to_json(s: &StoredValue) -> Value {
    json!({
        "org_id": s.binding.org_id,
        "key_label": s.binding.key_label,
        "key_version": s.binding.key_version,
        "ciphertext": s.ciphertext,
        "signature": s.signature,
        "blind_index": s.blind_index,
        "row_version": s.row_version,
    })
}

/// Refuses a stored value (or its binding) with a key the library does not write: the stored form
/// is exactly what protect returned, so anything else is a changed value. The key is not echoed.
fn only_value_keys(v: &Value, allowed: &[&str]) -> FfiResult<()> {
    if let Value::Object(m) = v
        && m.keys().any(|k| !allowed.contains(&k.as_str()))
    {
        return Err(FfiError::new(
            "value_malformed",
            "the stored value has a key the library does not write",
        ));
    }
    Ok(())
}

fn stored_from_json(v: &Value) -> FfiResult<StoredValue> {
    only_value_keys(
        v,
        &[
            "org_id",
            "key_label",
            "key_version",
            "ciphertext",
            "signature",
            "blind_index",
            "row_version",
        ],
    )?;
    Ok(StoredValue {
        binding: Binding {
            org_id: opt_str(v, "org_id")?.map(str::to_owned),
            key_label: str_field(v, "key_label")?.to_owned(),
            key_version: u32_field(v, "key_version")?,
        },
        ciphertext: str_field(v, "ciphertext")?.to_owned(),
        signature: str_field(v, "signature")?.to_owned(),
        blind_index: opt_str(v, "blind_index")?.map(str::to_owned),
        row_version: opt_u32(v, "row_version")?,
    })
}

fn binding_json(b: &Binding) -> Value {
    json!({ "org_id": b.org_id, "key_label": b.key_label, "key_version": b.key_version })
}

// ----------------------------------------------------------------------------- configuration

/// Rejects keys a section does not define (the schema's `additionalProperties: false`).
fn only_keys(v: &Value, section: &str, allowed: &[&str]) -> FfiResult<()> {
    match v {
        Value::Object(m) => {
            if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
                return Err(FfiError::config(format!("{section}: unknown key {k}")));
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err(FfiError::config(format!("{section} must be an object"))),
    }
}

fn cfg<T>(r: FfiResult<T>) -> FfiResult<T> {
    r.map_err(|e| FfiError::config(e.message))
}

// ----------------------------------------------------------------------------- engine

/// The runtime handle: the blocking engine of one service.
pub struct EngineHandle {
    engine: Engine,
    /// The configuration, to bind rotation layouts (it holds no secrets).
    config: String,
    targets: rotation::Targets,
}

impl std::fmt::Debug for EngineHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngineHandle")
    }
}

impl EngineHandle {
    /// Opens the engine from a deployment configuration
    /// (`spec/interfaces/schemas/deployment-config-v1.schema.json`; `service_name` required).
    pub fn open(config_json: &str) -> FfiResult<Self> {
        use pqca::FromConfig as _;
        Ok(Self {
            engine: Engine::from_config(config_json)?,
            config: config_json.to_owned(),
            targets: rotation::Targets::default(),
        })
    }

    /// Runs an operation; returns the response JSON. Responses holding plaintext are wrapped in
    /// [`Zeroizing`] so they are wiped when dropped.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        if let Some(out) = operations::gate(operations::ENGINE, operation)? {
            return Ok(out);
        }
        let mut req = parse(request_json)?;
        let result = operations::check_fields(operations::ENGINE_FIELDS, operation, &req)
            .and_then(|()| self.dispatch(operation, &req));
        wipe_json(&mut req);
        result
    }

    fn dispatch(&self, operation: &str, req: &Value) -> FfiResult<Zeroizing<String>> {
        let out = match operation {
            "protect_field" => {
                let ctx = field_context(req)?;
                let plaintext = Zeroizing::new(
                    B64.decode(str_field(req, "plaintext_b64")?)
                        .map_err(|_| FfiError::request("plaintext_b64 is not Base64"))?,
                );
                let v = self
                    .engine
                    .protect_field(&ctx, &plaintext, opt_str(req, "org_id")?)?;
                stored_to_json(&self.engine.to_stored(&v)?).to_string()
            }
            "open_field" => {
                let ctx = field_context(req)?;
                let stored = stored_from_json(
                    req.get("value")
                        .ok_or_else(|| FfiError::request("value is required"))?,
                )?;
                let pv = self.engine.from_stored(&stored)?;
                let plaintext = self.engine.open_field(&ctx, &pv)?;
                let encoded = Zeroizing::new(B64.encode(plaintext.as_slice()));
                return Ok(Zeroizing::new(format!(
                    "{{\"plaintext_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "protect_subject_field" => {
                let ctx = field_context(req)?;
                let plaintext = Zeroizing::new(
                    B64.decode(str_field(req, "plaintext_b64")?)
                        .map_err(|_| FfiError::request("plaintext_b64 is not Base64"))?,
                );
                let v = self.engine.protect_subject_field(
                    &ctx,
                    &plaintext,
                    str_field(req, "data_subject_id")?,
                    opt_str(req, "org_id")?,
                )?;
                stored_to_json(&self.engine.to_stored(&v)?).to_string()
            }
            "open_subject_field" => {
                let ctx = field_context(req)?;
                let stored = stored_from_json(
                    req.get("value")
                        .ok_or_else(|| FfiError::request("value is required"))?,
                )?;
                let pv = self.engine.from_stored(&stored)?;
                let plaintext = self.engine.open_subject_field(
                    &ctx,
                    &pv,
                    str_field(req, "data_subject_id")?,
                )?;
                let encoded = Zeroizing::new(B64.encode(plaintext.as_slice()));
                return Ok(Zeroizing::new(format!(
                    "{{\"plaintext_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "seal_wire" => {
                let payload = Zeroizing::new(
                    B64.decode(str_field(req, "payload_b64")?)
                        .map_err(|_| FfiError::request("payload_b64 is not Base64"))?,
                );
                let own = |k: &str| opt_str(req, k).map(|o| o.map(str::to_owned));
                let send = pqc_agility_core::engine::WireSendRequest {
                    channel: core_form::channel(str_field(req, "channel")?)?,
                    org_id: str_field(req, "org_id")?.to_owned(),
                    counterparty_id: own("counterparty_id")?,
                    internal_receiver_org_id: own("internal_receiver_org_id")?,
                    message_id: own("message_id")?,
                    endpoint: own("endpoint")?,
                    session_id: own("session_id")?,
                    stream_id: core_form::opt_u64_any(req, "stream_id")?,
                    sequence: core_form::opt_u64_any(req, "sequence")?,
                };
                json!({ "envelope": self.engine.seal_wire(&send, &payload)? }).to_string()
            }
            "open_wire" => {
                let rx = pqc_agility_core::engine::WireReceiveContext {
                    channel: core_form::channel(str_field(req, "channel")?)?,
                    org_id: str_field(req, "org_id")?.to_owned(),
                    endpoint: opt_str(req, "endpoint")?.map(str::to_owned),
                };
                let o = self.engine.open_wire(str_field(req, "envelope")?, &rx)?;
                let encoded = Zeroizing::new(B64.encode(o.payload.as_slice()));
                let head = json!({
                    "sender_org_id": o.sender_org_id,
                    "message_id": o.message_id,
                    "sequence": o.sequence.map(|v| v.to_string()),
                })
                .to_string();
                let head = head.strip_suffix('}').unwrap_or(&head);
                return Ok(Zeroizing::new(format!(
                    "{head},\"payload_b64\":\"{}\"}}",
                    encoded.as_str()
                )));
            }
            "public_keys" => {
                let b = Binding {
                    org_id: opt_str(req, "org_id")?.map(str::to_owned),
                    key_label: str_field(req, "key_label")?.to_owned(),
                    key_version: u32_field(req, "key_version")?,
                };
                let keys = self.engine.public_keys(&b)?;
                let encryption = keys.encryption.map_or(Value::Null, |e| {
                    json!({
                        "cipher": e.cipher,
                        "kem_algorithm": e.kem_algorithm,
                        "public_key_b64": B64.encode(e.public_key),
                    })
                });
                let signature = keys.signature.map(|s| {
                    json!({
                        "algorithm": s.algorithm,
                        "public_key_b64": B64.encode(s.public_key),
                    })
                });
                json!({
                    "binding": binding_json(&b),
                    "encryption": encryption,
                    "signature": signature,
                })
                .to_string()
            }
            "invalidate_counterparty" => {
                self.engine
                    .invalidate_counterparty(str_field(req, "counterparty_id")?);
                "{}".to_owned()
            }
            "clear_wire_cache" => {
                self.engine.clear_wire_cache();
                "{}".to_owned()
            }
            "blind_index_query" => {
                let values = self.engine.blind_index_query_values(
                    str_field(req, "table")?,
                    str_field(req, "column")?,
                    str_field(req, "value")?,
                    opt_str(req, "org_id")?,
                )?;
                json!({ "blind_indexes": values }).to_string()
            }
            other => {
                match rotation::engine_call(&self.engine, &self.config, &self.targets, other, req)?
                {
                    Some(out) => out,
                    None => return Err(unknown_operation(other)),
                }
            }
        };
        Ok(Zeroizing::new(out))
    }
}

// ----------------------------------------------------------------------------- provisioning

/// The provisioning handle (provisioning or policy administration credential).
pub struct ProvisioningHandle {
    inner: pqca::Provisioning,
    checkpoints: pqca::AuditCheckpoints,
}

impl std::fmt::Debug for ProvisioningHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProvisioningHandle")
    }
}

macro_rules! both {
    ($self:expr, $p:ident => $e:expr) => {
        match &$self.inner {
            pqca::Provisioning::Postgres($p) => $e,
            pqca::Provisioning::MySql($p) => $e,
        }
    };
}

fn actor(req: &Value) -> FfiResult<ActorContext> {
    let a = req
        .get("actor")
        .ok_or_else(|| FfiError::request("actor is required"))?;
    let actor = ActorContext {
        actor_id: str_field(a, "actor_id")?.to_owned(),
        request_ref: opt_str(a, "request_ref")?.map(str::to_owned),
        correlation_id: str_field(a, "correlation_id")?.to_owned(),
    };
    actor.check()?;
    Ok(actor)
}

fn key_status(s: &str) -> FfiResult<KeyStatus> {
    Ok(match s {
        "active" => KeyStatus::Active,
        "verify_decrypt_only" => KeyStatus::VerifyDecryptOnly,
        "compromised_revoked" => KeyStatus::CompromisedRevoked,
        "disabled" => KeyStatus::Disabled,
        "destroyed" => KeyStatus::Destroyed,
        _ => return Err(FfiError::request("unknown key status")),
    })
}

impl ProvisioningHandle {
    /// Opens the provisioning service from a deployment configuration. The production setting
    /// follows `profile`; `provisioning` sets policy enforcement, key destruction, and the
    /// inventory window.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        Ok(Self {
            checkpoints: pqca::AuditCheckpoints::from_config(config_json)?,
            inner: pqca::Provisioning::from_config(config_json)?,
        })
    }

    /// Runs an operation; returns the response JSON.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        if let Some(out) = operations::gate(operations::PROVISIONING, operation)? {
            return Ok(out);
        }
        let req = parse(request_json)?;
        operations::check_fields(operations::PROVISIONING_FIELDS, operation, &req)?;
        let out = match operation {
            "add_key_version" => {
                let r = KeyVersionRequest {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    encryption_algorithm: str_field(&req, "encryption_algorithm")?.to_owned(),
                    kem_algorithm: opt_str(&req, "kem_algorithm")?.map(str::to_owned),
                    ds_algorithm: str_field(&req, "ds_algorithm")?.to_owned(),
                    blind_index_algorithm: opt_str(&req, "blind_index_algorithm")?
                        .map(str::to_owned),
                    subject_kek: bool_field(&req, "subject_kek", false)?,
                };
                let a = actor(&req)?;
                let b = both!(self, p => p.add_key_version(&r, &a))?;
                binding_json(&b).to_string()
            }
            "change_key_status" => {
                let b = Binding {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    key_version: u32_field(&req, "key_version")?,
                };
                let status = key_status(str_field(&req, "status")?)?;
                let reason = str_field(&req, "reason")?;
                let a = actor(&req)?;
                both!(self, p => p.change_key_status(&b, status, reason, &a))?;
                "{}".to_owned()
            }
            "register_counterparty" => {
                let a = actor(&req)?;
                let id = both!(self, p => p.register_counterparty(
                    opt_str(&req, "org_id")?,
                    str_field(&req, "partner_org_id")?,
                    str_field(&req, "display_name")?,
                    &a,
                ))?;
                json!({ "counterparty_id": id }).to_string()
            }
            "set_counterparty_status" => {
                let a = actor(&req)?;
                both!(self, p => p.set_counterparty_status(
                    str_field(&req, "counterparty_id")?,
                    str_field(&req, "status")?,
                    str_field(&req, "reason")?,
                    &a,
                ))?;
                "{}".to_owned()
            }
            "import_counterparty_keys" => {
                let b64 = |v: &Value, k: &str| -> FfiResult<Vec<u8>> {
                    B64.decode(str_field(v, k)?)
                        .map_err(|_| FfiError::request(format!("{k} is not Base64")))
                };
                let encryption = match req.get("encryption").filter(|v| !v.is_null()) {
                    Some(e) => Some((
                        str_field(e, "cipher")?.to_owned(),
                        str_field(e, "kem_algorithm")?.to_owned(),
                        b64(e, "public_key_b64")?,
                    )),
                    None => None,
                };
                let signature = match req.get("signature").filter(|v| !v.is_null()) {
                    Some(sg) => Some((
                        str_field(sg, "algorithm")?.to_owned(),
                        b64(sg, "public_key_b64")?,
                    )),
                    None => None,
                };
                let r = pqc_agility_core::provisioning::CounterpartyKeyImport {
                    counterparty_id: str_field(&req, "counterparty_id")?.to_owned(),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    key_version: u32_field(&req, "key_version")?,
                    encryption,
                    signature,
                };
                let a = actor(&req)?;
                both!(self, p => p.import_counterparty_keys(&r, &a))?;
                "{}".to_owned()
            }
            "upsert_wire_channel_policy" => {
                let spec = pqc_agility_core::provisioning::WirePolicySpec {
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    counterparty_id: opt_str(&req, "counterparty_id")?.map(str::to_owned),
                    channel: str_field(&req, "channel")?.to_owned(),
                    direction: str_field(&req, "direction")?.to_owned(),
                    signer_key_label: str_field(&req, "signer_key_label")?.to_owned(),
                    recipient_key_label: str_field(&req, "recipient_key_label")?.to_owned(),
                    replay_window_seconds: opt_u32(&req, "replay_window_seconds")?.unwrap_or(300),
                    enabled: bool_field(&req, "enabled", true)?,
                };
                let a = actor(&req)?;
                both!(self, p => p.upsert_wire_channel_policy(&spec, &a))?;
                "{}".to_owned()
            }
            "upsert_field_policy" => {
                let spec = FieldPolicySpec {
                    service_name: str_field(&req, "service_name")?.to_owned(),
                    table_name: str_field(&req, "table_name")?.to_owned(),
                    column_name: str_field(&req, "column_name")?.to_owned(),
                    classification: str_field(&req, "classification")?.to_owned(),
                    key_label: str_field(&req, "key_label")?.to_owned(),
                    data_subject_scope: bool_field(&req, "data_subject_scope", false)?,
                    blind_index_mode: opt_str(&req, "blind_index_mode")?
                        .unwrap_or("none")
                        .to_owned(),
                    normalization_rule: opt_str(&req, "normalization_rule")?.map(str::to_owned),
                    compound_columns: strings(&req, "compound_columns")?,
                    active: bool_field(&req, "active", true)?,
                };
                let a = actor(&req)?;
                both!(self, p => p.upsert_field_policy(&spec, &a))?;
                "{}".to_owned()
            }
            "assign_profile" => {
                let subject = match (opt_str(&req, "org_id")?, opt_str(&req, "counterparty_id")?) {
                    (None, None) => AssignmentSubject::Default,
                    (Some(org), None) => AssignmentSubject::Tenant(org.to_owned()),
                    (org, Some(cp)) => AssignmentSubject::Counterparty {
                        org_id: org.map(str::to_owned),
                        counterparty_id: cp.to_owned(),
                    },
                };
                let a = actor(&req)?;
                let id = both!(self, p => p.assign_profile(
                    &subject,
                    str_field(&req, "profile_name")?,
                    str_field(&req, "effective_from")?,
                    &a,
                ))?;
                json!({ "assignment_id": id }).to_string()
            }
            "evaluate_policy" => {
                let a = actor(&req)?;
                let r = both!(self, p => p.evaluate_policy(str_field(&req, "as_of")?, &a))?;
                json!({
                    "proposed": r.proposed,
                    "already_open": r.already_open,
                    "unassigned_orgs": r.unassigned_orgs,
                    "out_of_band": r.out_of_band,
                    "inventory_observations": r.inventory_observations,
                    "closed": r.closed,
                })
                .to_string()
            }
            "list_actions" => {
                let states = match req.get("states") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(list)) => list
                        .iter()
                        .map(|s| {
                            s.as_str().map(str::to_owned).ok_or_else(|| {
                                FfiError::request("states must be a list of strings")
                            })
                        })
                        .collect::<FfiResult<_>>()?,
                    Some(_) => return Err(FfiError::request("states must be a list of strings")),
                };
                let filter = ActionFilter {
                    states,
                    org_id: opt_str(&req, "org_id")?.map(str::to_owned),
                    key_label: opt_str(&req, "key_label")?.map(str::to_owned),
                    after: opt_str(&req, "after")?.map(str::to_owned),
                    limit: opt_u32(&req, "limit")?.unwrap_or(ActionFilter::default().limit),
                };
                let list = both!(self, p => p.list_actions(&filter))?;
                let actions: Vec<Value> = list
                    .into_iter()
                    .map(|a| {
                        json!({
                            "action_id": a.action_id,
                            "org_id": a.org_id,
                            "key_label": a.key_label,
                            "key_version": a.key_version,
                            "finding_type": a.finding_type,
                            "severity": a.severity,
                            "description": a.description,
                            "proposed_change": a.proposed_change,
                            "external_due_date": a.external_due_date,
                            "internal_due_date": a.internal_due_date,
                            "state": a.state,
                            "state_reason": a.state_reason,
                            "created": a.created,
                        })
                    })
                    .collect();
                json!({ "actions": actions }).to_string()
            }
            "set_action_state" => {
                let a = actor(&req)?;
                both!(self, p => p.set_action_state(
                    str_field(&req, "action_id")?,
                    str_field(&req, "state")?,
                    str_field(&req, "reason")?,
                    &a,
                ))?;
                "{}".to_owned()
            }
            "export_cbom" => {
                let options = pqc_agility_core::cbom::CbomOptions {
                    include_tenants: bool_field(&req, "include_tenants", false)?,
                    include_nodes: bool_field(&req, "include_nodes", false)?,
                };
                both!(self, p => p.export_cbom(options))?
            }
            "verify_audit_chain" => {
                // Checkpoints to check: the copies the caller kept outside the database, and
                // optionally the stored rows; signatures under the configured trusted keys.
                let mut list = Vec::new();
                if let Some(given) = req.get("checkpoints").filter(|v| !v.is_null()) {
                    for c in given
                        .as_array()
                        .ok_or_else(|| FfiError::request("checkpoints must be a list"))?
                    {
                        list.push(
                            pqca::checkpoint::AuditCheckpoint::from_json(c)
                                .map_err(FfiError::request)?,
                        );
                    }
                }
                if bool_field(&req, "include_stored", false)? {
                    list.extend(both!(self, p => p.checkpoints())?);
                }
                let n = both!(self, p => p.verify_audit_chain_with(&list, self.checkpoints.trusted_keys()))?;
                json!({ "events": n, "checkpoints_checked": list.len() }).to_string()
            }
            "write_checkpoint" => {
                let signer = self.checkpoints.signer()?;
                both!(self, p => p.write_checkpoint(signer.as_ref()))?
                    .to_json()
                    .to_string()
            }
            "checkpoints" => {
                let list = both!(self, p => p.checkpoints())?;
                json!({ "checkpoints": list.iter().map(pqca::checkpoint::AuditCheckpoint::to_json).collect::<Vec<_>>() })
                    .to_string()
            }
            "generate_checkpoint_key" => self.checkpoints.generate_key()?.to_string(),
            other => match rotation::provisioning_call(&self.inner, other, &req)? {
                Some(out) => out,
                None => return Err(unknown_operation(other)),
            },
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn every_operation_lists_its_request_fields() {
        for kind in ["engine", "provisioning", "erasure", "core"] {
            let ops = operations::operations_of(kind).unwrap();
            for op in ops {
                assert!(
                    operations::request_fields(kind, op).is_some(),
                    "{kind} {op}"
                );
            }
            let table = match kind {
                "engine" => operations::ENGINE_FIELDS,
                "provisioning" => operations::PROVISIONING_FIELDS,
                "erasure" => operations::ERASURE_FIELDS,
                _ => operations::CORE_FIELDS,
            };
            assert_eq!(table.len(), ops.len(), "{kind}");
            for (op, fields) in table {
                let mut f = fields.to_vec();
                f.sort_unstable();
                f.dedup();
                assert_eq!(f.len(), fields.len(), "{kind} {op} names a field twice");
            }
        }
    }

    #[test]
    fn an_unknown_request_field_is_refused_before_the_operation_runs() {
        let req = serde_json::json!({ "length": 16, "zeta": 1, "beta": 2 });
        let e =
            operations::check_fields(operations::CORE_FIELDS, "random_bytes", &req).unwrap_err();
        assert_eq!(e.reason, "invalid_request");
        assert_eq!(e.message, "request: unknown key beta");
        let ok = serde_json::json!({ "length": 16 });
        operations::check_fields(operations::CORE_FIELDS, "random_bytes", &ok).unwrap();
        let e = operations::check_fields(operations::ENGINE_FIELDS, "clear_wire_cache", &ok)
            .unwrap_err();
        assert_eq!(e.message, "request: unknown key length");
    }

    fn err<T: std::fmt::Debug>(r: FfiResult<T>) -> FfiError {
        r.unwrap_err()
    }

    fn base() -> Value {
        json!({
            "config_version": 1,
            "profile": "development",
            "service_name": "crm",
            "database": {"kind": "postgresql", "env_prefix": "PQCA_FFI_UNSET"},
            "secrets": {"kind": "dev_database"},
        })
    }

    fn reason_and_message(c: &Value) -> (String, String) {
        let e = err(EngineHandle::open(&c.to_string()));
        (e.reason, e.message)
    }

    #[test]
    fn configuration_is_checked_before_connecting() {
        assert_eq!(err(EngineHandle::open("not json")).reason, "invalid_config");
        // A valid configuration reaches the connection step: the missing environment is reported
        // as the caller's input to fix.
        assert_eq!(reason_and_message(&base()).0, "invalid_input");
        let refused = |edit: &dyn Fn(&mut Value), needle: &str| {
            let mut c = base();
            edit(&mut c);
            let (reason, message) = reason_and_message(&c);
            assert_eq!(reason, "invalid_config", "{message}");
            assert!(message.contains(needle), "{needle}: {message}");
        };
        refused(&|c| c["profile"] = json!("production"), "development");
        refused(&|c| c["config_version"] = json!(2), "config_version");
        refused(
            &|c| c["providers"] = json!(["aws-lc"]),
            "unknown key providers",
        );
        refused(
            &|c| c["database"]["password"] = json!("x"),
            "unknown key password",
        );
        refused(
            &|c| c["database"]["kind"] = json!("oracle"),
            "database.kind",
        );
        refused(
            &|c| c["database"]["env_prefix"] = json!("lower"),
            "env_prefix",
        );
        refused(
            &|c| c["database"]["authentication"] = json!("iam_token"),
            "not available",
        );
        refused(
            &|c| c["database"]["authentication"] = json!("vault_dynamic"),
            "database.credentials is required",
        );
        refused(
            &|c| c["database"]["credentials"] = json!({"env_prefix": "X", "role": "r"}),
            "only used with vault_dynamic",
        );
        refused(
            &|c| {
                c["database"]["authentication"] = json!("vault_dynamic");
                c["database"]["credentials"] =
                    json!({"env_prefix": "PQCA_FFI_UNSET_DBCREDS", "role": "pqca-runtime"});
            },
            "ADDR is required",
        );
        refused(
            &|c| {
                c["database"]["kind"] = json!("mysql");
                c["database"]["authentication"] = json!("vault_dynamic");
                c["database"]["credentials"] = json!({"env_prefix": "X", "role": "r"});
            },
            "ADDR is required",
        );
        refused(
            &|c| c["crypto"] = json!({"backend": "native"}),
            "language packages",
        );
        refused(
            &|c| c["crypto"] = json!({"provider_order": ["native"]}),
            "provider_order",
        );
        refused(
            &|c| c["crypto"] = json!({"algorithm_backends": {"ML-DSA-65": "native"}}),
            "ML-DSA-65",
        );
        refused(
            &|c| c["crypto"] = json!({"core_providers": ["nope"]}),
            "unknown provider",
        );
        refused(
            &|c| {
                c["crypto"] = json!({"core_providers": ["aws-lc"], "required_algorithms": ["SLH-DSA-SHA2-192s"]})
            },
            "SLH-DSA",
        );
        refused(&|c| c["io"] = json!("native"), "sans-I/O");
        // AWS Secrets Manager is available: without its environment, the missing region is reported.
        refused(
            &|c| {
                c["secrets"] =
                    json!({"kind": "aws_secrets_manager", "env_prefix": "PQCA_FFI_UNSET_AWS"})
            },
            "REGION is required",
        );
        refused(
            &|c| c["secrets"] = json!({"kind": "aws_secrets_manager", "env_prefix": "PQCA_AWS", "name_prefix": "bad prefix"}),
            "name_prefix",
        );
        // Vault KV is available: without its environment, the missing address is reported.
        refused(
            &|c| c["secrets"] = json!({"kind": "vault_kv", "env_prefix": "PQCA_FFI_UNSET_VAULT"}),
            "ADDR is required",
        );
        refused(
            &|c| c["secrets"] = json!({"kind": "vault_kv", "env_prefix": "PQCA_FFI_UNSET_VAULT", "mount": "../sys"}),
            "secrets.mount",
        );
        refused(
            &|c| c["key_wrapping"] = json!({"kind": "aws_kms", "env_prefix": "PQCA_FFI_UNSET_KMS"}),
            "REGION is required",
        );
        refused(
            &|c| {
                c["key_wrapping"] =
                    json!({"kind": "vault_transit", "env_prefix": "PQCA_FFI_UNSET_TRANSIT"})
            },
            "ADDR is required",
        );
        refused(
            &|c| c["key_wrapping"] = json!({"kind": "hsm"}),
            "key_wrapping.kind hsm",
        );
        refused(
            &|c| c["cache"] = json!({"key_ttl_seconds": 100_000}),
            "key_ttl_seconds",
        );
        refused(
            &|c| c["provisioning"] = json!({"surprise": true}),
            "unknown key surprise",
        );
        let mut c = base();
        c.as_object_mut().unwrap().remove("service_name");
        assert!(reason_and_message(&c).1.contains("service_name"));
    }

    /// The spec's deployment examples: invalid ones are refused as configuration errors; valid
    /// ones either reach the connection step or are refused only for options this build lacks.
    #[test]
    fn spec_deployment_examples() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/interfaces/examples/deployment");
        let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap();
        let mut seen = 0;
        for entry in std::fs::read_dir(dir.join("invalid")).unwrap() {
            let e = err(EngineHandle::open(&read(&entry.unwrap().path())));
            assert_eq!(e.reason, "invalid_config", "{e:?}");
            seen += 1;
        }
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let e = err(EngineHandle::open(&read(&path)));
            let accepted = e.reason.starts_with("store_")
                || e.reason == "invalid_input"
                || e.message.contains("not available in this build")
                || e.message.contains("sans-I/O");
            assert!(accepted, "{}: {e:?}", path.display());
            seen += 1;
        }
        assert!(seen >= 7);
    }

    #[test]
    fn errors_are_json_without_secrets() {
        let e = FfiError::request("table is required");
        let v: Value = serde_json::from_str(&e.to_json()).unwrap();
        assert_eq!(v["reason"], "invalid_request");
        let c: FfiError =
            CryptoError::new(pqc_agility_core::crypto_core::Reason::KeyNotFound).into();
        assert_eq!(c.reason, "key_not_found");
    }

    #[test]
    fn request_helpers() {
        let v = json!({"table": "t", "column": "c", "record_pk": ["1"], "row_version": 2});
        let ctx = field_context(&v).unwrap();
        assert_eq!((ctx.record_pk.len(), ctx.row_version), (1, Some(2)));
        assert!(field_context(&json!({"table": "t", "column": "c", "record_pk": []})).is_err());
        let s = StoredValue {
            binding: Binding {
                org_id: None,
                key_label: "k".into(),
                key_version: 3,
            },
            ciphertext: "a".into(),
            signature: "b".into(),
            blind_index: None,
            row_version: Some(1),
        };
        assert_eq!(stored_from_json(&stored_to_json(&s)).unwrap(), s);
        let mut extra = stored_to_json(&s);
        extra["note"] = json!("x");
        assert_eq!(
            stored_from_json(&extra).unwrap_err().reason,
            "value_malformed"
        );
        assert!(opt_u32(&json!({"x": -1}), "x").is_err());
    }
}
