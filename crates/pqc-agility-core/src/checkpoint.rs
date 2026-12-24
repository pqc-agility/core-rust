//! Signed audit checkpoints (`AUDIT_CHECKPOINT:v1`, interface contracts Section 4.5).
//!
//! The audit hash chain (Section 4.4) detects a changed event, but someone who can write to the
//! database can rebuild the whole chain after a change. A checkpoint records the chain at one
//! point (event count, last `row_hash`, last event) and is signed with an ML-DSA-65 key the
//! database cannot use (AWS KMS, OpenBao Transit, or a key file kept elsewhere). A rebuilt chain
//! then fails against any earlier checkpoint. The verifier takes the public keys from
//! configuration, never from the database.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::audit::GENESIS;
use crate::chain::{ProviderChain, Resolution};
use crate::encoding::{Field, canonical};
use crate::engine::StoreError;
use crate::provider::KeyHandle;
use crate::provisioning::{AUDIT_CHAIN, hex};

/// The signature algorithm of checkpoints.
pub const CHECKPOINT_ALGORITHM: &str = "ML-DSA-65";

/// Longest `signer_key_id` (the `audit_checkpoints` column).
pub const MAX_SIGNER_KEY_ID: usize = 512;

/// Format tag of a checkpoint key file.
pub const KEY_FILE_FORMAT: &str = "pqca-checkpoint-key/v1";

/// One signed checkpoint, as stored in `audit_checkpoints` and in the external copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    /// UUIDv7.
    pub checkpoint_id: String,
    /// `key_lifecycle_audit_log`.
    pub chain_name: String,
    /// Events up to and including `last_audit_event_id`.
    pub event_count: u64,
    /// `row_hash` of the last event (32 zero bytes for an empty chain).
    pub last_row_hash: [u8; 32],
    /// The last event; `None` for an empty chain.
    pub last_audit_event_id: Option<String>,
    /// When the checkpoint was written.
    pub created_epoch_ms: u64,
    /// `ML-DSA-65`.
    pub signature_algorithm: String,
    /// Which key signed it (KMS key ARN, Transit key and version, or key file fingerprint).
    pub signer_key_id: String,
    /// The signature over [`AuditCheckpoint::signed_input`].
    pub signature: Vec<u8>,
}

impl AuditCheckpoint {
    /// The canonical `AUDIT_CHECKPOINT:v1` input (vector `audit-checkpoint-001`).
    pub fn signed_input(&self) -> Result<Vec<u8>, crate::error::Error> {
        canonical(&[
            Field::Utf8("AUDIT_CHECKPOINT:v1"),
            Field::Uuid(&self.checkpoint_id),
            Field::Utf8(&self.chain_name),
            Field::U64(self.event_count),
            Field::Bytes(&self.last_row_hash),
            Field::opt_uuid(self.last_audit_event_id.as_deref()),
            Field::U64(self.created_epoch_ms),
            Field::Utf8(&self.signature_algorithm),
            Field::Utf8(&self.signer_key_id),
        ])
    }

    /// The JSON form, for the copy kept outside the database.
    pub fn to_json(&self) -> Value {
        json!({
            "format": "AUDIT_CHECKPOINT:v1",
            "checkpoint_id": self.checkpoint_id,
            "chain_name": self.chain_name,
            "event_count": self.event_count.to_string(),
            "last_row_hash": hex(&self.last_row_hash),
            "last_audit_event_id": self.last_audit_event_id,
            "created_epoch_ms": self.created_epoch_ms.to_string(),
            "signature_algorithm": self.signature_algorithm,
            "signer_key_id": self.signer_key_id,
            "signature_b64": STANDARD.encode(&self.signature),
        })
    }

    /// Reads the JSON form (counts as decimal strings, as written by [`AuditCheckpoint::to_json`]).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("checkpoint {k}"))
        };
        let n = |k: &str| match v.get(k) {
            Some(Value::String(t)) => t.parse::<u64>().map_err(|_| format!("checkpoint {k}")),
            Some(Value::Number(x)) => x.as_u64().ok_or_else(|| format!("checkpoint {k}")),
            _ => Err(format!("checkpoint {k}")),
        };
        if s("format")? != "AUDIT_CHECKPOINT:v1" {
            return Err("checkpoint format".into());
        }
        let last_audit_event_id = match v.get("last_audit_event_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(t)) => Some(t.clone()),
            Some(_) => return Err("checkpoint last_audit_event_id".into()),
        };
        Ok(Self {
            checkpoint_id: s("checkpoint_id")?.to_owned(),
            chain_name: s("chain_name")?.to_owned(),
            event_count: n("event_count")?,
            last_row_hash: crate::provisioning::unhex32(s("last_row_hash")?)
                .map_err(|_| "checkpoint last_row_hash".to_owned())?,
            last_audit_event_id,
            created_epoch_ms: n("created_epoch_ms")?,
            signature_algorithm: s("signature_algorithm")?.to_owned(),
            signer_key_id: s("signer_key_id")?.to_owned(),
            signature: STANDARD
                .decode(s("signature_b64")?)
                .map_err(|_| "checkpoint signature_b64".to_owned())?,
        })
    }
}

/// Signs checkpoints with a key the database cannot use. Adapters: [`KeyFileSigner`], AWS KMS
/// (`pqc-agility-keywrap-awskms`), OpenBao Transit (`pqc-agility-keywrap-transit`).
pub trait CheckpointSigner: Send + Sync {
    /// `ML-DSA-65`.
    fn algorithm(&self) -> &str;
    /// Recorded in each checkpoint; the verifier looks up the trusted public key by it.
    fn key_id(&self) -> &str;
    /// The raw FIPS 204 public key.
    fn public_key(&self) -> Result<Vec<u8>, StoreError>;
    /// Signs the canonical checkpoint input (pure ML-DSA, empty context).
    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, StoreError>;
}

/// The checkpoint fields before signing; [`sign_checkpoint`] completes them.
#[derive(Debug, Clone)]
pub struct CheckpointHead {
    /// UUIDv7.
    pub checkpoint_id: String,
    /// Events in the chain.
    pub event_count: u64,
    /// Last `row_hash`.
    pub last_row_hash: [u8; 32],
    /// Last event, if any.
    pub last_audit_event_id: Option<String>,
    /// Now.
    pub created_epoch_ms: u64,
}

/// Signs a checkpoint of [`AUDIT_CHAIN`].
pub fn sign_checkpoint(
    signer: &dyn CheckpointSigner,
    head: CheckpointHead,
) -> Result<AuditCheckpoint, StoreError> {
    if signer.algorithm() != CHECKPOINT_ALGORITHM
        || signer.key_id().is_empty()
        || signer.key_id().len() > MAX_SIGNER_KEY_ID
        || !signer.key_id().is_ascii()
    {
        return Err(StoreError::invalid_input(
            "checkpoint signer: ML-DSA-65 and an ASCII key id of 1 to 512 characters",
        ));
    }
    let mut cp = AuditCheckpoint {
        checkpoint_id: head.checkpoint_id,
        chain_name: AUDIT_CHAIN.into(),
        event_count: head.event_count,
        last_row_hash: head.last_row_hash,
        last_audit_event_id: head.last_audit_event_id,
        created_epoch_ms: head.created_epoch_ms,
        signature_algorithm: CHECKPOINT_ALGORITHM.into(),
        signer_key_id: signer.key_id().to_owned(),
        signature: Vec::new(),
    };
    let input = cp
        .signed_input()
        .map_err(|_| StoreError::data("checkpoint encoding"))?;
    cp.signature = signer.sign(&input)?;
    Ok(cp)
}

/// Verifies one checkpoint's signature under the trusted public key of its signer.
pub fn verify_checkpoint(
    chain: &ProviderChain,
    cp: &AuditCheckpoint,
    trusted_keys: &HashMap<String, Vec<u8>>,
) -> Result<(), String> {
    let id = &cp.checkpoint_id;
    if cp.signature_algorithm != CHECKPOINT_ALGORITHM || cp.chain_name != AUDIT_CHAIN {
        return Err(format!("checkpoint {id}: unsupported algorithm or chain"));
    }
    let public_key = trusted_keys
        .get(&cp.signer_key_id)
        .ok_or_else(|| format!("checkpoint {id}: signer key is not trusted"))?;
    let input = cp
        .signed_input()
        .map_err(|_| format!("checkpoint {id}: malformed"))?;
    let provider = match chain.resolve(CHECKPOINT_ALGORITHM) {
        Ok(Resolution::Direct(i)) => chain.provider(i),
        _ => None,
    }
    .ok_or_else(|| "no provider for ML-DSA-65".to_owned())?;
    match provider.verify(CHECKPOINT_ALGORITHM, public_key, &input, &cp.signature, &[]) {
        Ok(true) => Ok(()),
        _ => Err(format!("checkpoint {id}: signature is not valid")),
    }
}

/// Checks a chain walk against checkpoints: create it before the walk (it verifies every
/// signature), call [`CheckpointWalk::at`] after each event, then [`CheckpointWalk::finish`].
#[derive(Debug)]
pub struct CheckpointWalk {
    /// Sorted by `event_count`.
    pending: Vec<AuditCheckpoint>,
    next: usize,
}

impl CheckpointWalk {
    /// Verifies the signatures and prepares the walk; the empty-chain point is checked at once.
    pub fn new(
        chain: &ProviderChain,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &HashMap<String, Vec<u8>>,
    ) -> Result<Self, String> {
        for cp in checkpoints {
            verify_checkpoint(chain, cp, trusted_keys)?;
        }
        let mut pending = checkpoints.to_vec();
        pending.sort_by_key(|c| c.event_count);
        let mut walk = Self { pending, next: 0 };
        walk.at(0, &GENESIS, None)?;
        Ok(walk)
    }

    /// The chain after `count` events ends at `row_hash` and `event_id`.
    pub fn at(
        &mut self,
        count: u64,
        row_hash: &[u8; 32],
        event_id: Option<&str>,
    ) -> Result<(), String> {
        while let Some(cp) = self.pending.get(self.next) {
            if cp.event_count != count {
                break;
            }
            if cp.last_row_hash != *row_hash || cp.last_audit_event_id.as_deref() != event_id {
                return Err(format!(
                    "the chain after {count} events differs from checkpoint {}: events were changed",
                    cp.checkpoint_id
                ));
            }
            self.next = self.next.saturating_add(1);
        }
        Ok(())
    }

    /// No checkpoint lies beyond the end of the chain.
    pub fn finish(self, count: u64) -> Result<(), String> {
        match self.pending.get(self.next) {
            Some(cp) => Err(format!(
                "checkpoint {} records {} events but the chain has {count}: events were removed",
                cp.checkpoint_id, cp.event_count
            )),
            None => Ok(()),
        }
    }
}

/// A checkpoint signer over an ML-DSA-65 private key held in this process (from a key file or a
/// secrets store). Prefer a KMS signer in production: the key then never leaves the KMS.
pub struct KeyFileSigner {
    chain: Arc<ProviderChain>,
    key: KeyHandle,
    public_key: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for KeyFileSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFileSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl KeyFileSigner {
    /// Generates a new key; returns the signer and the key file (JSON with the private key: keep
    /// it in a secrets store, readable only by the process that writes checkpoints).
    pub fn generate(chain: Arc<ProviderChain>) -> Result<(Self, Zeroizing<String>), StoreError> {
        let provider = Self::provider(&chain)?;
        let g = provider
            .generate_key(CHECKPOINT_ALGORITHM)
            .map_err(|_| StoreError::unavailable("checkpoint key generation"))?;
        let private = provider
            .export_key(&g.handle)
            .map_err(|_| StoreError::unavailable("checkpoint key export"))?;
        let file = Zeroizing::new(
            json!({
                "format": KEY_FILE_FORMAT,
                "algorithm": CHECKPOINT_ALGORITHM,
                "private_key_b64": STANDARD.encode(&*private),
                "public_key_b64": STANDARD.encode(&g.public),
            })
            .to_string(),
        );
        let signer = Self::new(chain, g.handle, g.public);
        Ok((signer, file))
    }

    /// Opens a key file written by [`KeyFileSigner::generate`]; checks that its private and
    /// public keys belong together.
    pub fn from_key_file(chain: Arc<ProviderChain>, key_file: &str) -> Result<Self, StoreError> {
        let bad = || StoreError::invalid_input("checkpoint key file");
        let v: Value = crate::json::from_str_strict(key_file).map_err(|_| bad())?;
        let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(bad);
        if field("format")? != KEY_FILE_FORMAT || field("algorithm")? != CHECKPOINT_ALGORITHM {
            return Err(bad());
        }
        let private = Zeroizing::new(
            STANDARD
                .decode(field("private_key_b64")?)
                .map_err(|_| bad())?,
        );
        let public_key = STANDARD
            .decode(field("public_key_b64")?)
            .map_err(|_| bad())?;
        let provider = Self::provider(&chain)?;
        let key = provider
            .import_key(CHECKPOINT_ALGORITHM, &private)
            .map_err(|_| bad())?;
        let signer = Self::new(chain.clone(), key, public_key);
        // The two halves must match: sign and verify a probe.
        let probe = signer.sign(b"PQCA checkpoint key file check")?;
        if !matches!(
            provider.verify(
                CHECKPOINT_ALGORITHM,
                &signer.public_key,
                b"PQCA checkpoint key file check",
                &probe,
                &[]
            ),
            Ok(true)
        ) {
            return Err(bad());
        }
        Ok(signer)
    }

    fn new(chain: Arc<ProviderChain>, key: KeyHandle, public_key: Vec<u8>) -> Self {
        let key_id = key_file_id(&public_key);
        Self {
            chain,
            key,
            public_key,
            key_id,
        }
    }

    fn provider(chain: &ProviderChain) -> Result<&dyn crate::provider::CryptoProvider, StoreError> {
        match chain.resolve(CHECKPOINT_ALGORITHM) {
            Ok(Resolution::Direct(i)) => chain.provider(i),
            _ => None,
        }
        .ok_or_else(|| StoreError::invalid_input("no provider for ML-DSA-65"))
    }
}

impl CheckpointSigner for KeyFileSigner {
    fn algorithm(&self) -> &str {
        CHECKPOINT_ALGORITHM
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn public_key(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.chain
            .by_name(self.key.provider())
            .ok_or_else(|| StoreError::unavailable("checkpoint key provider"))?
            .sign(CHECKPOINT_ALGORITHM, &self.key, input, &[])
            .map_err(|_| StoreError::unavailable("checkpoint signing"))
    }
}

/// The key id a key-file signer records for a public key (`sha256:` and the hex digest).
pub fn key_file_id(public_key: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(public_key)))
}
