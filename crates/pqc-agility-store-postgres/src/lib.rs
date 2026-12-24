//! PostgreSQL store adapter (schema: `spec/schema/postgresql`, generated from the MySQL reference).
//!
//! Implements the same ports as the MySQL adapter over a bounded connection pool:
//! key metadata, field and wire policies, counterparties, replay protection, data-subject keys,
//! and tombstones ([`PgStore`]); storage binding and rotation reads ([`binding`]); development
//! key material and provisioning ([`dev`]).
//!
//! * Every statement is a prepared statement (the extended query protocol); a source scan in
//!   the tests forbids the simple-query entry points.
//! * Identifiers are native `uuid` values in the database and canonical lowercase strings at the
//!   ports; key versions are `bigint` (u32 at the ports); timestamps are UTC `timestamp(6)`.
//! * Concurrent first writes and replay records use `INSERT … ON CONFLICT DO NOTHING`; sequence
//!   advances are one atomic `INSERT … ON CONFLICT DO UPDATE … WHERE last_sequence < new`.

use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use postgres::Row;
use postgres::types::{FromSql, ToSql, Type};
use pqc_agility_core::chain::{CapabilityReport, ProviderChain};
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{
    BlindIndexKeyRecord, BlindIndexMode, Counterparty, CounterpartyRepository, EncryptionKeyRecord,
    FieldPolicy, FieldPolicyRepository, KeyMetadataRepository, ReplayGuardStore, SecretKeyStore,
    SignatureKeyRecord, StoreError, StoreErrorKind, StoreResult, WireChannelPolicy,
    WireChannelPolicyRepository, WireDirection,
};
use pqc_agility_core::provider::Backend;
use pqc_agility_core::storage::TextEncoding;
use pqc_agility_core::subject::{DataSubjectKeyRepository, WrappedSubjectKey};
use pqc_agility_core::wire::Channel;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod binding;
pub mod dev;
pub mod erasure;
pub mod policy;
mod pool;
pub mod provisioning;
mod timed;

pub use pool::{PgConfig, PgConn, PgPool};

/// Schema names are interpolated into statements, so only `[a-z0-9_]` is accepted.
fn ident(name: &str) -> StoreResult<&str> {
    if !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(name)
    } else {
        Err(StoreError::invalid_input("invalid schema name"))
    }
}

/// Maps a driver error to a store error carrying only the SQLSTATE code; the kind follows the
/// SQLSTATE (interface contracts, "Store error kinds").
fn db(e: postgres::Error) -> StoreError {
    match e.code() {
        Some(code) => StoreError::new(
            StoreErrorKind::from_sqlstate(code.code()).unwrap_or(StoreErrorKind::Unavailable),
            format!("postgres error {}", code.code()),
        ),
        None => StoreError::unavailable("postgres unavailable"),
    }
}

pub(crate) type Param<'a> = &'a (dyn ToSql + Sync);

/// A parameter with the PostgreSQL type of the columns it is used with. A statement whose types are
/// known needs one round trip; otherwise the client first asks the server for them.
trait TypedParam {
    fn pg_type(&self) -> Type;
    fn value(&self) -> Param<'_>;
}

macro_rules! typed_params {
    ($($rust:ty => $pg:ident),* $(,)?) => {$(
        impl TypedParam for $rust {
            fn pg_type(&self) -> Type {
                Type::$pg
            }
            fn value(&self) -> Param<'_> {
                self
            }
        }
    )*};
}

typed_params! {
    Uuid => UUID,
    Option<Uuid> => UUID,
    &str => TEXT,
    Option<&str> => TEXT,
    String => TEXT,
    Option<String> => TEXT,
    i64 => INT8,
    bool => BOOL,
    // The columns are `timestamp` in UTC. As `timestamptz`, the server would convert the value to
    // the session's time zone.
    SystemTime => TIMESTAMP,
    serde_json::Value => JSONB,
}

fn typed<'a>(params: &[&'a dyn TypedParam]) -> Vec<(Param<'a>, Type)> {
    params.iter().map(|p| (p.value(), p.pg_type())).collect()
}

/// A canonical identifier as a `uuid` parameter.
pub(crate) fn uid(s: &str) -> StoreResult<Uuid> {
    if !pqc_agility_core::ids::is_canonical_uuid(s) {
        return Err(StoreError::invalid_input(
            "identifier is not a canonical UUID",
        ));
    }
    Uuid::parse_str(s).map_err(|_| StoreError::invalid_input("identifier is not a UUID"))
}

pub(crate) fn ouid(s: Option<&str>) -> StoreResult<Option<Uuid>> {
    s.map(uid).transpose()
}

/// A `uuid` column as the canonical lowercase string.
pub(crate) fn ustr(u: Uuid) -> String {
    u.hyphenated().to_string()
}

pub(crate) fn col<'a, T: FromSql<'a>>(row: &'a Row, i: usize) -> StoreResult<T> {
    row.try_get(i)
        .map_err(|_| StoreError::data(format!("unexpected value in column {i}")))
}

pub(crate) fn version(row: &Row, i: usize) -> StoreResult<u32> {
    u32::try_from(col::<i64>(row, i)?)
        .map_err(|_| StoreError::invalid_input("key version out of range"))
}

pub(crate) fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn status(s: &str) -> StoreResult<KeyStatus> {
    Ok(match s {
        "active" => KeyStatus::Active,
        "verify_decrypt_only" => KeyStatus::VerifyDecryptOnly,
        "compromised_revoked" => KeyStatus::CompromisedRevoked,
        "disabled" => KeyStatus::Disabled,
        "destroyed" => KeyStatus::Destroyed,
        _ => return Err(StoreError::data(format!("unknown key status {s}"))),
    })
}

fn text_encoding(s: &str) -> StoreResult<TextEncoding> {
    TextEncoding::parse(s).ok_or(StoreError::data(format!("unknown output encoding {s}")))
}

struct Sql {
    enc_self: String,
    enc_cp: String,
    sig_self: String,
    sig_cp: String,
    bi_self: String,
    current_version: String,
    usable_versions: String,
    field_policy: String,
    cp_by_partner: String,
    cp_by_id: String,
    cp_current_enc: String,
    wire_policy: String,
    replay_seen: String,
    replay_record: String,
    replay_purge: String,
    seq_last: String,
    seq_advance: String,
    dsk_find: String,
    dsk_for_subject: String,
    dsk_insert: String,
    dsk_rewrap: String,
    dsk_stale: String,
    dsk_hold: String,
    dsk_defer: String,
    dsk_delete: String,
    tomb_check: String,
    tomb_insert: String,
    tomb_reinstate: String,
    inventory_insert: String,
}

impl Sql {
    fn new(k: &str, s: &str, a: &str) -> Self {
        let enc = format!(
            "SELECT e.key_version, e.is_active_status, ea.algorithm_name, ka.algorithm_name, e.secret_key_ref, \
             e.public_key_ref, e.public_key_fingerprint, e.subject_kek_ref, {{org}}, e.output_encoding \
             FROM {k}.message_encryption_keys e \
             JOIN {k}.crypto_algorithm_registry ea ON ea.algorithm_id = e.encryption_algorithm_id \
             LEFT JOIN {k}.crypto_algorithm_registry ka ON ka.algorithm_id = e.kem_algorithm_id {{join}} \
             WHERE {{owner}} AND e.key_label = $2 AND e.key_version = $3"
        );
        let sig = format!(
            "SELECT d.key_version, d.is_active_status, da.algorithm_name, d.signing_key_ref, \
             d.verification_key_ref, d.public_key_fingerprint, {{org}}, d.ds_output_encoding \
             FROM {k}.message_digital_signature_keys d \
             JOIN {k}.crypto_algorithm_registry da ON da.algorithm_id = d.ds_algorithm_id {{join}} \
             WHERE {{owner}} AND d.key_label = $2 AND d.key_version = $3"
        );
        let own = |t: &str, x: &str| {
            t.replace("{org}", &format!("{x}.org_id"))
                .replace("{join}", "")
                .replace(
                    "{owner}",
                    &format!("{x}.key_owner = 'self' AND {x}.org_id IS NOT DISTINCT FROM $1"),
                )
        };
        let partner = |t: &str, x: &str| {
            t.replace("{org}", "c.partner_org_id")
                .replace(
                    "{join}",
                    &format!(
                        "JOIN {k}.counterparties c ON c.counterparty_id = {x}.counterparty_id"
                    ),
                )
                .replace(
                    "{owner}",
                    &format!("{x}.key_owner = 'counterparty' AND {x}.counterparty_id = $1"),
                )
        };
        let dsk_cols = "subject_key_id, org_id, data_subject_id, key_label, wrapping_key_version, \
                        wrap_algorithm_name, wrapped_key, legal_hold, legal_hold_reason, status";
        Self {
            enc_self: own(&enc, "e"),
            enc_cp: partner(&enc, "e"),
            sig_self: own(&sig, "d"),
            sig_cp: partner(&sig, "d"),
            bi_self: format!(
                "SELECT b.is_active_status, ba.algorithm_name, b.bi_key_ref, b.bi_output_encoding FROM {k}.message_blind_index_keys b \
                 JOIN {k}.crypto_algorithm_registry ba ON ba.algorithm_id = b.blind_index_algorithm_id \
                 WHERE b.org_id IS NOT DISTINCT FROM $1 AND b.key_label = $2 AND b.key_version = $3"
            ),
            current_version: format!(
                "SELECT MAX(key_version) FROM {k}.message_encryption_keys \
                 WHERE key_owner = 'self' AND org_id IS NOT DISTINCT FROM $1 AND key_label = $2 AND is_active_status = 'active'"
            ),
            usable_versions: format!(
                "SELECT key_version FROM {k}.message_blind_index_keys WHERE org_id IS NOT DISTINCT FROM $1 AND key_label = $2 \
                 AND is_active_status IN ('active', 'verify_decrypt_only') ORDER BY key_version"
            ),
            field_policy: format!(
                "SELECT classification, key_label, key_scope, blind_index_mode, compound_bi_columns_json, \
                 normalization_rule, status FROM {k}.field_crypto_policies \
                 WHERE service_name = $1 AND table_name = $2 AND column_name = $3"
            ),
            cp_by_partner: format!(
                "SELECT counterparty_id, org_id, partner_org_id, status FROM {k}.counterparties \
                 WHERE org_id IS NOT DISTINCT FROM $1 AND partner_org_id = $2"
            ),
            cp_by_id: format!(
                "SELECT counterparty_id, org_id, partner_org_id, status FROM {k}.counterparties WHERE counterparty_id = $1"
            ),
            cp_current_enc: format!(
                "SELECT MAX(key_version) FROM {k}.message_encryption_keys WHERE key_owner = 'counterparty' \
                 AND counterparty_id = $1 AND key_label = $2 AND is_active_status = 'active'"
            ),
            wire_policy: format!(
                "SELECT direction, signer_key_label, recipient_key_label, replay_window_seconds, enabled \
                 FROM {k}.wire_channel_policies WHERE org_id IS NOT DISTINCT FROM $1 \
                 AND counterparty_id IS NOT DISTINCT FROM $2 AND channel = $3"
            ),
            replay_seen: format!(
                "SELECT 1 FROM {a}.wire_replay_guard WHERE sender_org_id = $1 AND channel = $2 AND message_id = $3"
            ),
            replay_record: format!(
                "INSERT INTO {a}.wire_replay_guard (sender_org_id, channel, message_id, expires_at, recorded_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING"
            ),
            replay_purge: format!("DELETE FROM {a}.wire_replay_guard WHERE expires_at < $1"),
            seq_last: format!(
                "SELECT last_sequence FROM {a}.wire_sequence_state \
                 WHERE sender_org_id = $1 AND channel = $2 AND session_id = $3 AND stream_id = $4"
            ),
            // One statement: inserts a new stream, or advances an existing one only to a greater
            // sequence; the affected-row count says which receiver won.
            seq_advance: format!(
                "INSERT INTO {a}.wire_sequence_state AS w (sender_org_id, channel, session_id, stream_id, last_sequence, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (sender_org_id, channel, session_id, stream_id) DO UPDATE \
                 SET last_sequence = EXCLUDED.last_sequence, updated_at = EXCLUDED.updated_at \
                 WHERE w.last_sequence < EXCLUDED.last_sequence"
            ),
            dsk_find: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1 AND data_subject_id = $2 AND key_label = $3"
            ),
            dsk_for_subject: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1 AND data_subject_id = $2"
            ),
            dsk_insert: format!(
                "INSERT INTO {s}.data_subject_keys ({dsk_cols}, created_datetime, created_datetime_epoch, \
                 created_by_sm_memb_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT DO NOTHING"
            ),
            dsk_rewrap: format!(
                "UPDATE {s}.data_subject_keys SET wrapping_key_version = $1, wrapped_key = $2, \
                 last_updated_datetime = $3, last_updated_datetime_epoch = $4, last_updated_by_sm_memb_id = $5 \
                 WHERE org_id IS NOT DISTINCT FROM $6 AND data_subject_id = $7 AND key_label = $8 AND wrapping_key_version = $9"
            ),
            dsk_stale: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1 AND key_label = $2 \
                 AND wrapping_key_version <> $3 ORDER BY subject_key_id LIMIT $4"
            ),
            dsk_hold: format!(
                "UPDATE {s}.data_subject_keys SET legal_hold = $1, legal_hold_reason = $2, \
                 last_updated_datetime = $3, last_updated_datetime_epoch = $4, last_updated_by_sm_memb_id = $5 \
                 WHERE org_id IS NOT DISTINCT FROM $6 AND data_subject_id = $7"
            ),
            dsk_defer: format!(
                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred', \
                 last_updated_datetime = $1, last_updated_datetime_epoch = $2, last_updated_by_sm_memb_id = $3 \
                 WHERE org_id IS NOT DISTINCT FROM $4 AND data_subject_id = $5"
            ),
            dsk_delete: format!(
                "DELETE FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1 AND data_subject_id = $2 \
                 AND ($3::varchar IS NULL OR key_label = $3)"
            ),
            tomb_check: format!(
                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id IS NOT DISTINCT FROM $1 AND data_subject_id = $2 \
                 AND key_label = $3 AND reinstated_datetime IS NULL LIMIT 1"
            ),
            tomb_insert: format!(
                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, erased_datetime, \
                 created_by_sm_memb_id) VALUES ($1, $2, $3, $4, $5, $6)"
            ),
            tomb_reinstate: format!(
                "UPDATE {k}.data_subject_tombstones SET reinstated_datetime = $1, reinstated_by_sm_memb_id = $2 \
                 WHERE org_id IS NOT DISTINCT FROM $3 AND data_subject_id = $4 AND key_label = $5 AND reinstated_datetime IS NULL"
            ),
            inventory_insert: format!(
                "INSERT INTO {k}.crypto_provider_inventory (observation_id, node_id, service_name, library_version, language_runtime, \
                 backend, provider_name, provider_version, validated_module, cmvp_certificate, algorithms_json, observed_datetime, \
                 observed_datetime_epoch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
            ),
        }
    }
}

/// The PostgreSQL store: implements the metadata, policy, counterparty, wire, replay, and
/// subject-key ports over one connection pool.
pub struct PgStore {
    pool: PgPool,
    material: Arc<dyn SecretKeyStore>,
    actor_id: Uuid,
    has_app_schema: bool,
    sql: Sql,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore").finish_non_exhaustive()
    }
}

impl PgStore {
    /// Connects. `material` loads public keys referenced by the key tables.
    pub fn connect(config: &PgConfig, material: Arc<dyn SecretKeyStore>) -> StoreResult<Self> {
        Self::with_pool(config.pool()?, config, material)
    }

    /// Uses an existing pool.
    pub fn with_pool(
        pool: PgPool,
        config: &PgConfig,
        material: Arc<dyn SecretKeyStore>,
    ) -> StoreResult<Self> {
        let k = ident(&config.keys_schema)?;
        let s = ident(&config.subject_schema)?;
        let a = match &config.app_schema {
            Some(a) => ident(a)?.to_owned(),
            None => "app_schema_not_configured".into(),
        };
        Ok(Self {
            pool,
            material,
            actor_id: uid(&config.actor_id)?,
            has_app_schema: config.app_schema.is_some(),
            sql: Sql::new(k, s, &a),
        })
    }

    fn query(&self, sql: &str, params: &[&dyn TypedParam]) -> StoreResult<Vec<Row>> {
        let mut c = self.pool.get()?;
        c.client()?.query_typed(sql, &typed(params)).map_err(db)
    }

    fn query_opt(&self, sql: &str, params: &[&dyn TypedParam]) -> StoreResult<Option<Row>> {
        let mut c = self.pool.get()?;
        c.client()?.query_typed_opt(sql, &typed(params)).map_err(db)
    }

    fn execute(&self, sql: &str, params: &[&dyn TypedParam]) -> StoreResult<u64> {
        let mut c = self.pool.get()?;
        c.client()?.execute_typed(sql, &typed(params)).map_err(db)
    }

    fn app(&self) -> StoreResult<()> {
        if self.has_app_schema {
            Ok(())
        } else {
            Err(StoreError::invalid_input(
                "the application schema for wire replay state is not configured",
            ))
        }
    }

    /// Loads a referenced public key and checks its registered SHA-256 fingerprint.
    fn public_key(
        &self,
        reference: Option<&str>,
        fingerprint: Option<&str>,
    ) -> StoreResult<Option<Vec<u8>>> {
        let Some(reference) = reference else {
            return Ok(None);
        };
        let key = self.material.load(reference)?.to_vec();
        let actual: String = Sha256::digest(&key)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        match fingerprint {
            Some(expected) if expected == actual => Ok(Some(key)),
            _ => Err(StoreError::data(
                "public key does not match its registered fingerprint",
            )),
        }
    }

    fn enc_record(&self, r: &Row, label: &str) -> StoreResult<EncryptionKeyRecord> {
        Ok(EncryptionKeyRecord {
            binding: Binding {
                org_id: col::<Option<Uuid>>(r, 8)?.map(ustr),
                key_label: label.to_owned(),
                key_version: version(r, 0)?,
            },
            status: status(col(r, 1)?)?,
            cipher: col(r, 2)?,
            kem_algorithm: col(r, 3)?,
            secret_key_ref: col(r, 4)?,
            public_key: self.public_key(col(r, 5)?, col(r, 6)?)?,
            subject_kek_ref: col(r, 7)?,
            output_encoding: text_encoding(col(r, 9)?)?,
        })
    }

    fn sig_record(&self, r: &Row, label: &str) -> StoreResult<SignatureKeyRecord> {
        Ok(SignatureKeyRecord {
            binding: Binding {
                org_id: col::<Option<Uuid>>(r, 6)?.map(ustr),
                key_label: label.to_owned(),
                key_version: version(r, 0)?,
            },
            status: status(col(r, 1)?)?,
            algorithm: col(r, 2)?,
            signing_key_ref: col(r, 3)?,
            public_key: self.public_key(col(r, 4)?, col(r, 5)?)?,
            output_encoding: text_encoding(col(r, 7)?)?,
        })
    }

    /// Deletes replay records that left their window (run periodically).
    pub fn purge_expired_replay(&self, now: SystemTime) -> StoreResult<u64> {
        self.app()?;
        self.execute(&self.sql.replay_purge, &[&now])
    }

    /// Records what each provider serves on this node after the startup capability check
    /// (`crypto_provider_inventory`); returns the number of rows written.
    pub fn record_inventory(
        &self,
        chain: &ProviderChain,
        report: &CapabilityReport,
        service_name: &str,
        node_id: &str,
        language_runtime: &str,
    ) -> StoreResult<u64> {
        if service_name.is_empty() || node_id.is_empty() || language_runtime.is_empty() {
            return Err(StoreError::invalid_input("inventory context"));
        }
        let mut written: u64 = 0;
        for o in chain.observe(report) {
            let now = SystemTime::now();
            let id = uid(&chain
                .new_uuid_v7(u64::try_from(epoch_ms(now)).unwrap_or(0))
                .ok_or(StoreError::unavailable("random"))?)?;
            let backend = match o.backend {
                Backend::Native => "native",
                Backend::Core => "core",
            };
            let algorithms: serde_json::Value = serde_json::from_str(&o.algorithms_json())
                .map_err(|_| StoreError::data("algorithms_json"))?;
            self.execute(
                &self.sql.inventory_insert,
                &[
                    &id,
                    &node_id,
                    &service_name,
                    &env!("CARGO_PKG_VERSION"),
                    &language_runtime,
                    &backend,
                    &o.provider_name,
                    &o.provider_version,
                    &o.validated_module,
                    &o.cmvp_certificate,
                    &algorithms,
                    &now,
                    &epoch_ms(now),
                ],
            )?;
            written = written.saturating_add(1);
        }
        Ok(written)
    }
}

impl KeyMetadataRepository for PgStore {
    fn current_version(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Option<u32>> {
        let org = ouid(org_id)?;
        let row = self.query_opt(&self.sql.current_version, &[&org, &key_label])?;
        match row {
            Some(r) => col::<Option<i64>>(&r, 0)?
                .map(|v| u32::try_from(v).map_err(|_| StoreError::data("key version")))
                .transpose(),
            None => Ok(None),
        }
    }

    fn usable_versions(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Vec<u32>> {
        let org = ouid(org_id)?;
        self.query(&self.sql.usable_versions, &[&org, &key_label])?
            .iter()
            .map(|r| version(r, 0))
            .collect()
    }

    fn encryption_key(&self, b: &Binding) -> StoreResult<Option<EncryptionKeyRecord>> {
        let org = ouid(b.org_id.as_deref())?;
        let v = i64::from(b.key_version);
        self.query_opt(&self.sql.enc_self, &[&org, &b.key_label, &v])?
            .map(|r| self.enc_record(&r, &b.key_label))
            .transpose()
    }

    fn signature_key(&self, b: &Binding) -> StoreResult<Option<SignatureKeyRecord>> {
        let org = ouid(b.org_id.as_deref())?;
        let v = i64::from(b.key_version);
        self.query_opt(&self.sql.sig_self, &[&org, &b.key_label, &v])?
            .map(|r| self.sig_record(&r, &b.key_label))
            .transpose()
    }

    fn blind_index_key(&self, b: &Binding) -> StoreResult<Option<BlindIndexKeyRecord>> {
        let org = ouid(b.org_id.as_deref())?;
        let v = i64::from(b.key_version);
        self.query_opt(&self.sql.bi_self, &[&org, &b.key_label, &v])?
            .map(|r| {
                Ok(BlindIndexKeyRecord {
                    binding: b.clone(),
                    status: status(col(&r, 0)?)?,
                    algorithm: col(&r, 1)?,
                    key_ref: col(&r, 2)?,
                    output_encoding: text_encoding(col(&r, 3)?)?,
                })
            })
            .transpose()
    }
}

impl FieldPolicyRepository for PgStore {
    fn find(
        &self,
        service_name: &str,
        table: &str,
        column: &str,
    ) -> StoreResult<Option<FieldPolicy>> {
        let Some(r) = self.query_opt(&self.sql.field_policy, &[&service_name, &table, &column])?
        else {
            return Ok(None);
        };
        let classification: String = col(&r, 0)?;
        let Some(key_label) =
            col::<Option<String>>(&r, 1)?.filter(|_| classification != "not_sensitive")
        else {
            return Ok(None);
        };
        let scope: String = col(&r, 2)?;
        let blind_index = match col::<String>(&r, 3)?.as_str() {
            "none" => BlindIndexMode::None,
            "standalone" => BlindIndexMode::Standalone,
            "compound" => BlindIndexMode::Compound,
            _ => return Err(StoreError::data("unknown blind_index_mode")),
        };
        let compound_columns = match col::<Option<serde_json::Value>>(&r, 4)? {
            Some(v) => serde_json::from_value::<Vec<String>>(v)
                .map_err(|_| StoreError::data("compound_bi_columns_json"))?,
            None => Vec::new(),
        };
        let st: String = col(&r, 6)?;
        Ok(Some(FieldPolicy {
            key_label,
            data_subject_scope: scope == "data_subject",
            blind_index,
            normalization_rule: col(&r, 5)?,
            compound_columns,
            active: st == "active",
        }))
    }
}

fn counterparty(r: &Row) -> StoreResult<Counterparty> {
    let st: String = col(r, 3)?;
    Ok(Counterparty {
        counterparty_id: ustr(col(r, 0)?),
        org_id: col::<Option<Uuid>>(r, 1)?.map(ustr),
        partner_org_id: ustr(col(r, 2)?),
        active: st == "active",
    })
}

impl CounterpartyRepository for PgStore {
    fn find_by_partner_org(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
    ) -> StoreResult<Option<Counterparty>> {
        let (org, partner) = (ouid(org_id)?, uid(partner_org_id)?);
        self.query_opt(&self.sql.cp_by_partner, &[&org, &partner])?
            .map(|r| counterparty(&r))
            .transpose()
    }

    fn find(&self, counterparty_id: &str) -> StoreResult<Option<Counterparty>> {
        let id = uid(counterparty_id)?;
        self.query_opt(&self.sql.cp_by_id, &[&id])?
            .map(|r| counterparty(&r))
            .transpose()
    }

    fn current_encryption_version(
        &self,
        counterparty_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<u32>> {
        let id = uid(counterparty_id)?;
        match self.query_opt(&self.sql.cp_current_enc, &[&id, &key_label])? {
            Some(r) => col::<Option<i64>>(&r, 0)?
                .map(|v| u32::try_from(v).map_err(|_| StoreError::data("key version")))
                .transpose(),
            None => Ok(None),
        }
    }

    fn encryption_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<EncryptionKeyRecord>> {
        let (id, v) = (uid(counterparty_id)?, i64::from(key_version));
        self.query_opt(&self.sql.enc_cp, &[&id, &key_label, &v])?
            .map(|r| self.enc_record(&r, key_label))
            .transpose()
    }

    fn signature_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<SignatureKeyRecord>> {
        let (id, v) = (uid(counterparty_id)?, i64::from(key_version));
        self.query_opt(&self.sql.sig_cp, &[&id, &key_label, &v])?
            .map(|r| self.sig_record(&r, key_label))
            .transpose()
    }
}

impl WireChannelPolicyRepository for PgStore {
    fn find(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: Channel,
    ) -> StoreResult<Option<WireChannelPolicy>> {
        let (org, cp) = (ouid(org_id)?, ouid(counterparty_id)?);
        let Some(r) = self.query_opt(&self.sql.wire_policy, &[&org, &cp, &channel.as_str()])?
        else {
            return Ok(None);
        };
        let direction = match col::<String>(&r, 0)?.as_str() {
            "outbound" => WireDirection::Outbound,
            "inbound" => WireDirection::Inbound,
            "both" => WireDirection::Both,
            _ => return Err(StoreError::invalid_input("unknown direction")),
        };
        Ok(Some(WireChannelPolicy {
            direction,
            signer_key_label: col(&r, 1)?,
            recipient_key_label: col(&r, 2)?,
            replay_window_seconds: u32::try_from(col::<i64>(&r, 3)?)
                .map_err(|_| StoreError::data("replay window"))?,
            enabled: col(&r, 4)?,
        }))
    }
}

fn to_system_time(epoch_ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_millis(epoch_ms))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

impl ReplayGuardStore for PgStore {
    fn seen(&self, sender_org_id: &str, channel: Channel, message_id: &str) -> StoreResult<bool> {
        self.app()?;
        let (sender, id) = (uid(sender_org_id)?, uid(message_id)?);
        Ok(self
            .query_opt(&self.sql.replay_seen, &[&sender, &channel.as_str(), &id])?
            .is_some())
    }

    fn record(
        &self,
        sender_org_id: &str,
        channel: Channel,
        message_id: &str,
        expires_at_ms: u64,
    ) -> StoreResult<bool> {
        self.app()?;
        let (sender, id) = (uid(sender_org_id)?, uid(message_id)?);
        let n = self.execute(
            &self.sql.replay_record,
            &[
                &sender,
                &channel.as_str(),
                &id,
                &to_system_time(expires_at_ms),
                &SystemTime::now(),
            ],
        )?;
        Ok(n == 1)
    }

    fn last_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
    ) -> StoreResult<Option<u64>> {
        self.app()?;
        let sender = uid(sender_org_id)?;
        let stream = i64::try_from(stream_id).map_err(|_| StoreError::data("stream_id"))?;
        match self.query_opt(
            &self.sql.seq_last,
            &[&sender, &channel.as_str(), &session_id, &stream],
        )? {
            Some(r) => Ok(Some(
                u64::try_from(col::<i64>(&r, 0)?).map_err(|_| StoreError::data("sequence"))?,
            )),
            None => Ok(None),
        }
    }

    fn advance_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
        sequence: u64,
    ) -> StoreResult<bool> {
        self.app()?;
        let sender = uid(sender_org_id)?;
        let stream = i64::try_from(stream_id).map_err(|_| StoreError::data("stream_id"))?;
        let seq = i64::try_from(sequence)
            .map_err(|_| StoreError::invalid_input("sequence out of range"))?;
        let n = self.execute(
            &self.sql.seq_advance,
            &[
                &sender,
                &channel.as_str(),
                &session_id,
                &stream,
                &seq,
                &SystemTime::now(),
            ],
        )?;
        Ok(n == 1)
    }
}

fn subject_key(r: &Row) -> StoreResult<WrappedSubjectKey> {
    let wrapped: String = col(r, 6)?;
    let st: String = col(r, 9)?;
    Ok(WrappedSubjectKey {
        subject_key_id: ustr(col(r, 0)?),
        org_id: col::<Option<Uuid>>(r, 1)?.map(ustr),
        data_subject_id: ustr(col(r, 2)?),
        key_label: col(r, 3)?,
        wrapping_key_version: version(r, 4)?,
        wrap_algorithm: col(r, 5)?,
        wrapped_key: B64
            .decode(wrapped.as_bytes())
            .map_err(|_| StoreError::data("wrapped_key is not Base64"))?,
        legal_hold: col(r, 7)?,
        legal_hold_reason: col(r, 8)?,
        erasure_deferred: st == "erasure_deferred",
    })
}

impl DataSubjectKeyRepository for PgStore {
    fn find(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<WrappedSubjectKey>> {
        let (org, subject) = (ouid(org_id)?, uid(data_subject_id)?);
        self.query_opt(&self.sql.dsk_find, &[&org, &subject, &key_label])?
            .map(|r| subject_key(&r))
            .transpose()
    }

    fn find_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        let (org, subject) = (ouid(org_id)?, uid(data_subject_id)?);
        self.query(&self.sql.dsk_for_subject, &[&org, &subject])?
            .iter()
            .map(subject_key)
            .collect()
    }

    fn insert(&self, k: &WrappedSubjectKey) -> StoreResult<bool> {
        let now = SystemTime::now();
        let n = self.execute(
            &self.sql.dsk_insert,
            &[
                &uid(&k.subject_key_id)?,
                &ouid(k.org_id.as_deref())?,
                &uid(&k.data_subject_id)?,
                &k.key_label,
                &i64::from(k.wrapping_key_version),
                &k.wrap_algorithm,
                &B64.encode(&k.wrapped_key),
                &k.legal_hold,
                &k.legal_hold_reason,
                &if k.erasure_deferred {
                    "erasure_deferred"
                } else {
                    "active"
                },
                &now,
                &epoch_ms(now),
                &self.actor_id,
            ],
        )?;
        Ok(n == 1)
    }

    fn rewrap(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        expected_version: u32,
        new_version: u32,
        wrapped_key: &[u8],
    ) -> StoreResult<bool> {
        let now = SystemTime::now();
        let n = self.execute(
            &self.sql.dsk_rewrap,
            &[
                &i64::from(new_version),
                &B64.encode(wrapped_key),
                &now,
                &epoch_ms(now),
                &self.actor_id,
                &ouid(org_id)?,
                &uid(data_subject_id)?,
                &key_label,
                &i64::from(expected_version),
            ],
        )?;
        Ok(n == 1)
    }

    fn find_stale(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        current_version: u32,
        limit: u32,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        self.query(
            &self.sql.dsk_stale,
            &[
                &ouid(org_id)?,
                &key_label,
                &i64::from(current_version),
                &i64::from(limit),
            ],
        )?
        .iter()
        .map(subject_key)
        .collect()
    }

    fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<u64> {
        let now = SystemTime::now();
        self.execute(
            &self.sql.dsk_hold,
            &[
                &reason.is_some(),
                &reason,
                &now,
                &epoch_ms(now),
                &self.actor_id,
                &ouid(org_id)?,
                &uid(data_subject_id)?,
            ],
        )
    }

    fn mark_erasure_deferred(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<u64> {
        let now = SystemTime::now();
        self.execute(
            &self.sql.dsk_defer,
            &[
                &now,
                &epoch_ms(now),
                &self.actor_id,
                &ouid(org_id)?,
                &uid(data_subject_id)?,
            ],
        )
    }

    fn delete(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
    ) -> StoreResult<u64> {
        self.execute(
            &self.sql.dsk_delete,
            &[&ouid(org_id)?, &uid(data_subject_id)?, &key_label],
        )
    }

    fn is_tombstoned(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<bool> {
        Ok(self
            .query_opt(
                &self.sql.tomb_check,
                &[&ouid(org_id)?, &uid(data_subject_id)?, &key_label],
            )?
            .is_some())
    }

    fn tombstone(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        tombstone_id: &str,
    ) -> StoreResult<()> {
        self.execute(
            &self.sql.tomb_insert,
            &[
                &uid(tombstone_id)?,
                &ouid(org_id)?,
                &uid(data_subject_id)?,
                &key_label,
                &SystemTime::now(),
                &self.actor_id,
            ],
        )
        .map(|_| ())
    }

    fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<u64> {
        self.execute(
            &self.sql.tomb_reinstate,
            &[
                &SystemTime::now(),
                &self.actor_id,
                &ouid(org_id)?,
                &uid(data_subject_id)?,
                &key_label,
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    /// Every statement must be prepared: the simple-query entry points are not used (S13).
    #[test]
    fn only_prepared_statements() {
        for (name, code) in [
            ("lib.rs", include_str!("lib.rs")),
            ("pool.rs", include_str!("pool.rs")),
            ("dev.rs", include_str!("dev.rs")),
            ("binding.rs", include_str!("binding.rs")),
        ] {
            for forbidden in [
                concat!(".simple_", "query("),
                concat!(".batch_", "execute("),
                concat!("format!(\"{}\", ", "user"),
            ] {
                assert!(!code.contains(forbidden), "{name} uses {forbidden}");
            }
        }
    }

    #[test]
    fn schema_names_are_validated() {
        assert!(super::ident("security_keys").is_ok());
        for bad in ["", "Security", "a;b", "a.b", &"x".repeat(64)] {
            assert!(super::ident(bad).is_err(), "{bad}");
        }
    }
}
