//! MySQL 8.4 adapter for the storage ports of `pqc-agility-core` (blocking).
//!
//! * **Prepared statements only** (engineering standards S13): every statement runs through the
//!   binary protocol with bound parameters (`exec_*`); no SQL text is ever built from values.
//!   Schema names are the only interpolated identifiers, validated at construction
//!   (`[a-z0-9_]`). A unit test rejects text-protocol calls in this crate.
//! * **Schemas** (Blueprint Section 8): `security_keys` (metadata, policies, counterparties),
//!   `security_subject_keys` (Mode C), and an application schema for the wire replay tables
//!   (`wire_replay_guard`, `wire_sequence_state`; `schema/mysql/07_application_templates.sql`).
//! * **Least privilege:** the runtime role (`pqca_runtime`) reads metadata and inserts subject
//!   keys; re-wrapping needs `pqca_provisioning`, erasure and legal holds `pqca_erasure_operator`.
//!   Run those operations through a store connected with the corresponding role.
//! * **Key material** is never stored in these tables: `*_key_ref` columns are references for the
//!   [`SecretKeyStore`]. Public keys referenced by `public_key_ref` / `verification_key_ref` are
//!   loaded through the same port and checked against `public_key_fingerprint` (SHA-256).
//! * **Concurrency:** subject-key insertion and replay recording rely on primary keys (a
//!   duplicate reports `false`); re-wrapping is a compare-and-set on `wrapping_key_version`;
//!   sequence advancement is one conditional `UPDATE` (row lock and comparison in one statement),
//!   or an `INSERT` for a new stream, retried if InnoDB reports a deadlock.
//! * **Errors** carry the MySQL error code only, never SQL text, values, or server messages.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mysql::prelude::Queryable;
use mysql::{OptsBuilder, SslOpts};
use pqc_agility_core::chain::{CapabilityReport, ProviderChain};
use pqc_agility_core::credentials::DatabaseCredentials;
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{
    BlindIndexKeyRecord, BlindIndexMode, Counterparty, CounterpartyRepository, EncryptionKeyRecord,
    FieldPolicy, FieldPolicyRepository, KeyMetadataRepository, ReplayGuardStore, SecretKeyStore,
    SignatureKeyRecord, StoreError, StoreErrorKind, StoreResult, WireChannelPolicy,
    WireChannelPolicyRepository, WireDirection,
};
use pqc_agility_core::provider::Backend;
use pqc_agility_core::subject::{DataSubjectKeyRepository, WrappedSubjectKey};
use pqc_agility_core::wire::Channel;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod binding;
pub mod dev;
pub mod erasure;
pub mod policy;
mod pool;
pub mod provisioning;

pub use pool::{MySqlPool, PooledConn};
mod time;

/// Connection settings. [`MySqlConfig::from_env`] reads them from the environment.
#[derive(Clone)]
pub struct MySqlConfig {
    /// Host name or address.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User (a member of `pqca_runtime`, or of the provisioning or erasure role).
    pub user: String,
    /// Password.
    pub password: Zeroizing<String>,
    /// Metadata schema.
    pub keys_schema: String,
    /// Mode C schema.
    pub subject_schema: String,
    /// Application schema holding the wire replay tables (optional).
    pub app_schema: Option<String>,
    /// `created_by_sm_memb_id` / `last_updated_by_sm_memb_id` for rows this service writes.
    pub actor_id: String,
    /// Require TLS (default). Disable only for local development.
    pub require_tls: bool,
    /// PEM file with the CA certificates to trust.
    pub ca_file: Option<PathBuf>,
    /// Lowest TLS version (`{prefix}_TLS_MIN_VERSION`, `1.2` or `1.3`). `None` (not set): TLS 1.2
    /// or 1.3; the production profile of `pqc-agility` then requires TLS 1.3, the only version
    /// with the post-quantum hybrid key exchange. `Some(true)`: TLS 1.3 only. `Some(false)`: TLS 1.2
    /// allowed explicitly, for a server without TLS 1.3.
    pub tls13_only: Option<bool>,
    /// Largest pool size.
    pub pool_max: usize,
    /// Connect, read, and write timeout.
    pub timeout: Duration,
    /// Dynamic credentials (for example users issued by Vault / OpenBao), used instead of `user`
    /// and `password`; the pool is rebuilt with new credentials when they are due for renewal.
    pub credentials: Option<Arc<dyn DatabaseCredentials>>,
}

impl std::fmt::Debug for MySqlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("require_tls", &self.require_tls)
            .field("tls13_only", &self.tls13_only)
            .field("dynamic_credentials", &self.credentials.is_some())
            .finish_non_exhaustive()
    }
}

impl MySqlConfig {
    /// Defaults: port 3306, the standard schema names, TLS required, pool of 10, 5-second timeouts.
    pub fn new(
        host: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
        actor_id: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port: 3306,
            user: user.into(),
            password: Zeroizing::new(password.into()),
            keys_schema: "security_keys".into(),
            subject_schema: "security_subject_keys".into(),
            app_schema: None,
            actor_id: actor_id.into(),
            require_tls: true,
            tls13_only: None,
            ca_file: None,
            pool_max: 10,
            timeout: Duration::from_secs(5),
            credentials: None,
        }
    }

    /// Reads `{prefix}_HOST`, `{prefix}_PORT`, `{prefix}_USER`, `{prefix}_PASSWORD_FILE`
    /// (preferred) or `{prefix}_PASSWORD`, `{prefix}_ACTOR_ID`, `{prefix}_APP_SCHEMA`,
    /// `{prefix}_KEYS_SCHEMA`, `{prefix}_SUBJECT_SCHEMA`, `{prefix}_REQUIRE_TLS` (`false` to
    /// disable), `{prefix}_CA_FILE`, `{prefix}_POOL_MAX`, `{prefix}_TIMEOUT_MS`.
    pub fn from_env(prefix: &str) -> StoreResult<Self> {
        let var = |name: &str| {
            std::env::var(format!("{prefix}_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        };
        let need = |name: &'static str| {
            var(name).ok_or(StoreError::invalid_input(format!("{name} is required")))
        };
        let password = match var("PASSWORD_FILE") {
            Some(path) => {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(path)
                        .map_err(|_| StoreError::invalid_input("PASSWORD_FILE unreadable"))?,
                );
                raw.trim_end_matches(['\r', '\n']).to_owned()
            }
            // Optional here: dynamic credentials may supply them (checked when the pool opens).
            None => var("PASSWORD").unwrap_or_default(),
        };
        let mut c = Self::new(
            need("HOST")?,
            var("USER").unwrap_or_default(),
            password,
            need("ACTOR_ID")?,
        );
        if let Some(p) = var("PORT") {
            c.port = p.parse().map_err(|_| StoreError::invalid_input("PORT"))?;
        }
        c.app_schema = var("APP_SCHEMA");
        if let Some(s) = var("KEYS_SCHEMA") {
            c.keys_schema = s;
        }
        if let Some(s) = var("SUBJECT_SCHEMA") {
            c.subject_schema = s;
        }
        c.require_tls = var("REQUIRE_TLS").is_none_or(|v| v != "false");
        c.ca_file = var("CA_FILE").map(PathBuf::from);
        c.tls13_only = match var("TLS_MIN_VERSION").as_deref() {
            None => None,
            Some("1.3") => Some(true),
            Some("1.2") => Some(false),
            Some(_) => {
                return Err(StoreError::invalid_input(
                    "TLS_MIN_VERSION must be 1.2 or 1.3",
                ));
            }
        };
        if let Some(n) = var("POOL_MAX") {
            c.pool_max = n
                .parse()
                .map_err(|_| StoreError::invalid_input("POOL_MAX"))?;
        }
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout = Duration::from_millis(
                ms.parse()
                    .map_err(|_| StoreError::invalid_input("TIMEOUT_MS"))?,
            );
        }
        Ok(c)
    }

    /// Opens a connection pool with these settings.
    pub fn pool(&self) -> StoreResult<MySqlPool> {
        if self.credentials.is_none() && (self.user.is_empty() || self.password.is_empty()) {
            return Err(StoreError::invalid_input(
                "USER and PASSWORD (or dynamic credentials) are required",
            ));
        }
        for schema in [
            Some(&self.keys_schema),
            Some(&self.subject_schema),
            self.app_schema.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ident(schema)?;
        }
        if !pqc_agility_core::ids::is_canonical_uuid(&self.actor_id) {
            return Err(StoreError::invalid_input(
                "ACTOR_ID must be a lowercase UUID",
            ));
        }
        let ssl = if self.require_tls {
            let mut ssl = SslOpts::default();
            if let Some(ca) = &self.ca_file {
                ssl = ssl.with_root_cert_path(Some(ca.clone()));
            }
            if self.tls13_only == Some(true) {
                // The driver has no version setting; with only TLS 1.3 cipher suites a TLS 1.2
                // handshake cannot succeed.
                let tls13: Vec<_> = rustls::crypto::aws_lc_rs::default_provider()
                    .cipher_suites
                    .into_iter()
                    .filter(|s| s.version() == &rustls::version::TLS13)
                    .collect();
                ssl = ssl.with_cipher_suites(&tls13);
            }
            Some(ssl)
        } else {
            None
        };
        let mut opts = OptsBuilder::new()
            .ip_or_hostname(Some(self.host.clone()))
            .tcp_port(self.port)
            .prefer_socket(false)
            .ssl_opts(ssl)
            .tcp_connect_timeout(Some(self.timeout))
            .read_timeout(Some(self.timeout))
            .write_timeout(Some(self.timeout))
            // Otherwise the driver asks the server with `SELECT @@max_allowed_packet` for every
            // connection: a round trip, after which ProxySQL no longer shares the connection.
            .max_allowed_packet(Some(MAX_PACKET));
        if self.credentials.is_none() {
            opts = opts
                .user(Some(self.user.clone()))
                .pass(Some(self.password.as_str().to_owned()));
        }
        MySqlPool::open(opts, self.credentials.clone(), self.pool_max, self.timeout).map_err(db)
    }
}

/// The largest packet the client accepts: 64 MiB, the default of MySQL 8, and well above the largest
/// value of the library. A server with a lower limit applies its own.
const MAX_PACKET: usize = 64 * 1024 * 1024;

/// Schema names are interpolated into statements, so only `[a-z0-9_]` is accepted.
fn ident(name: &str) -> StoreResult<&str> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(name)
    } else {
        Err(StoreError::invalid_input("invalid schema name"))
    }
}

/// Maps a driver error to a store error carrying only the MySQL error code. The kind comes from
/// the error number where MySQL and MariaDB report the generic SQLSTATE `HY000` or a class that
/// does not say (`23000` covers both duplicates and missing values), otherwise from the SQLSTATE
/// (interface contracts, "Store error kinds").
fn db(e: mysql::Error) -> StoreError {
    match e {
        mysql::Error::MySqlError(e) => {
            let kind = mysql_kind(e.code)
                .or_else(|| StoreErrorKind::from_sqlstate(&e.state))
                .unwrap_or(StoreErrorKind::Unavailable);
            StoreError::new(kind, format!("mysql error {}", e.code))
        }
        _ => StoreError::unavailable("mysql unavailable"),
    }
}

/// The kind for a MySQL or MariaDB error number, for the numbers whose SQLSTATE does not say.
fn mysql_kind(code: u16) -> Option<StoreErrorKind> {
    Some(match code {
        // Not null, unknown column or table, out of range, incorrect or too long value, foreign
        // key, invalid JSON, check constraint (MySQL 3819, MariaDB 4025).
        1048 | 1054 | 1146 | 1264 | 1265 | 1292 | 1366 | 1406 | 1411 | 1452 | 3140 | 3819
        | 4025 => StoreErrorKind::InvalidInput,
        // Duplicate key, deadlock, record changed since it was read (MariaDB).
        DUPLICATE_KEY | DEADLOCK | 1020 => StoreErrorKind::Conflict,
        // Lock wait timeout, too many connections, per-user limits, statement time limit.
        1205 | 1040 | 1203 | 1226 | 3024 => StoreErrorKind::Busy,
        // Access denied (database, login, table, column, routine, privilege), host blocked,
        // account locked.
        1044 | 1045 | 1129 | 1142 | 1143 | 1227 | 1370 | 1698 | 3118 => StoreErrorKind::Refused,
        // Server shutdown, connection killed, query interrupted, client connection errors.
        1053 | 1317 | 1927 | 2002 | 2003 | 2006 | 2013 => StoreErrorKind::Unavailable,
        _ => return None,
    })
}

const DUPLICATE_KEY: u16 = 1062;
const DEADLOCK: u16 = 1213;
/// Additional attempts after InnoDB resolves a deadlock by rolling a statement back.
const DEADLOCK_RETRIES: u32 = 3;

fn is_duplicate(e: &mysql::Error) -> bool {
    matches!(e, mysql::Error::MySqlError(e) if e.code == DUPLICATE_KEY)
}

fn is_deadlock(e: &mysql::Error) -> bool {
    matches!(e, mysql::Error::MySqlError(e) if e.code == DEADLOCK)
}

fn status(s: &str) -> StoreResult<KeyStatus> {
    Ok(match s {
        "active" => KeyStatus::Active,
        "verify_decrypt_only" => KeyStatus::VerifyDecryptOnly,
        "compromised_revoked" => KeyStatus::CompromisedRevoked,
        "disabled" => KeyStatus::Disabled,
        "destroyed" => KeyStatus::Destroyed,
        _ => return Err(StoreError::data("unknown key status")),
    })
}

/// Statements, built once with the validated schema names.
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
    seq_insert: String,
    seq_update: String,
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
             WHERE {{owner}} AND e.key_label = ? AND e.key_version = ?"
        );
        let sig = format!(
            "SELECT d.key_version, d.is_active_status, da.algorithm_name, d.signing_key_ref, \
             d.verification_key_ref, d.public_key_fingerprint, {{org}}, d.ds_output_encoding \
             FROM {k}.message_digital_signature_keys d \
             JOIN {k}.crypto_algorithm_registry da ON da.algorithm_id = d.ds_algorithm_id {{join}} \
             WHERE {{owner}} AND d.key_label = ? AND d.key_version = ?"
        );
        let own = |t: &str, x: &str| {
            t.replace("{org}", &format!("{x}.org_id"))
                .replace("{join}", "")
                .replace(
                    "{owner}",
                    &format!("{x}.key_owner = 'self' AND {x}.org_id <=> ?"),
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
                    &format!("{x}.key_owner = 'counterparty' AND {x}.counterparty_id = ?"),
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
                 WHERE b.org_id <=> ? AND b.key_label = ? AND b.key_version = ?"
            ),
            current_version: format!(
                "SELECT MAX(key_version) FROM {k}.message_encryption_keys \
                 WHERE key_owner = 'self' AND org_id <=> ? AND key_label = ? AND is_active_status = 'active'"
            ),
            usable_versions: format!(
                "SELECT key_version FROM {k}.message_blind_index_keys WHERE org_id <=> ? AND key_label = ? \
                 AND is_active_status IN ('active', 'verify_decrypt_only') ORDER BY key_version"
            ),
            field_policy: format!(
                "SELECT classification, key_label, key_scope, blind_index_mode, compound_bi_columns_json, \
                 normalization_rule, status FROM {k}.field_crypto_policies \
                 WHERE service_name = ? AND table_name = ? AND column_name = ?"
            ),
            cp_by_partner: format!(
                "SELECT counterparty_id, org_id, partner_org_id, status FROM {k}.counterparties \
                 WHERE org_id <=> ? AND partner_org_id = ?"
            ),
            cp_by_id: format!(
                "SELECT counterparty_id, org_id, partner_org_id, status FROM {k}.counterparties WHERE counterparty_id = ?"
            ),
            cp_current_enc: format!(
                "SELECT MAX(key_version) FROM {k}.message_encryption_keys WHERE key_owner = 'counterparty' \
                 AND counterparty_id = ? AND key_label = ? AND is_active_status = 'active'"
            ),
            wire_policy: format!(
                "SELECT direction, signer_key_label, recipient_key_label, replay_window_seconds, enabled \
                 FROM {k}.wire_channel_policies WHERE org_id <=> ? AND counterparty_id <=> ? AND channel = ?"
            ),
            replay_seen: format!(
                "SELECT 1 FROM {a}.wire_replay_guard WHERE sender_org_id = ? AND channel = ? AND message_id = ?"
            ),
            replay_record: format!(
                "INSERT INTO {a}.wire_replay_guard (sender_org_id, channel, message_id, expires_at, recorded_at) \
                 VALUES (?, ?, ?, ?, UTC_TIMESTAMP(6))"
            ),
            replay_purge: format!("DELETE FROM {a}.wire_replay_guard WHERE expires_at < ?"),
            seq_last: format!(
                "SELECT last_sequence FROM {a}.wire_sequence_state \
                 WHERE sender_org_id = ? AND channel = ? AND session_id = ? AND stream_id = ?"
            ),
            seq_insert: format!(
                "INSERT INTO {a}.wire_sequence_state (sender_org_id, channel, session_id, stream_id, last_sequence, updated_at) \
                 VALUES (?, ?, ?, ?, ?, UTC_TIMESTAMP(6))"
            ),
            seq_update: format!(
                "UPDATE {a}.wire_sequence_state SET last_sequence = ?, updated_at = UTC_TIMESTAMP(6) \
                 WHERE sender_org_id = ? AND channel = ? AND session_id = ? AND stream_id = ? AND last_sequence < ?"
            ),
            dsk_find: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ?"
            ),
            dsk_for_subject: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ?"
            ),
            dsk_insert: format!(
                "INSERT INTO {s}.data_subject_keys ({dsk_cols}, created_datetime, created_datetime_epoch, \
                 created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            dsk_rewrap: format!(
                "UPDATE {s}.data_subject_keys SET wrapping_key_version = ?, wrapped_key = ?, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ? AND wrapping_key_version = ?"
            ),
            dsk_stale: format!(
                "SELECT {dsk_cols} FROM {s}.data_subject_keys WHERE org_id <=> ? AND key_label = ? \
                 AND wrapping_key_version <> ? ORDER BY subject_key_id LIMIT ?"
            ),
            dsk_hold: format!(
                "UPDATE {s}.data_subject_keys SET legal_hold = ?, legal_hold_reason = ?, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ?"
            ),
            dsk_defer: format!(
                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred', \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ?"
            ),
            inventory_insert: format!(
                "INSERT INTO {k}.crypto_provider_inventory (observation_id, node_id, service_name, library_version, language_runtime, \
                 backend, provider_name, provider_version, validated_module, cmvp_certificate, algorithms_json, observed_datetime, \
                 observed_datetime_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            tomb_check: format!(
                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ? \
                 AND reinstated_datetime IS NULL LIMIT 1"
            ),
            tomb_insert: format!(
                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, erased_datetime, \
                 created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?)"
            ),
            tomb_reinstate: format!(
                "UPDATE {k}.data_subject_tombstones SET reinstated_datetime = ?, reinstated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ? AND reinstated_datetime IS NULL"
            ),
            dsk_delete: format!(
                "DELETE FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? \
                 AND (? IS NULL OR key_label = ?)"
            ),
        }
    }
}

/// The MySQL store: implements the metadata, policy, counterparty, wire, replay, and subject-key
/// ports over one connection pool.
pub struct MySqlStore {
    pool: MySqlPool,
    material: Arc<dyn SecretKeyStore>,
    actor_id: String,
    has_app_schema: bool,
    sql: Sql,
}

impl std::fmt::Debug for MySqlStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlStore").finish_non_exhaustive()
    }
}

fn text_encoding(s: &str) -> StoreResult<pqc_agility_core::storage::TextEncoding> {
    pqc_agility_core::storage::TextEncoding::parse(s)
        .ok_or(StoreError::data(format!("unknown output encoding {s}")))
}

type EncRow = (
    u32,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);
type SigRow = (
    u32,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);
type CpRow = (String, Option<String>, String, String);
type DskRow = (
    String,
    Option<String>,
    String,
    String,
    u32,
    String,
    String,
    bool,
    Option<String>,
    String,
);

impl MySqlStore {
    /// Connects. `material` loads public keys referenced by the key tables (the same store the
    /// resolver uses for private keys, or a public-key store).
    pub fn connect(config: &MySqlConfig, material: Arc<dyn SecretKeyStore>) -> StoreResult<Self> {
        let pool = config.pool()?;
        Ok(Self::with_pool(pool, config, material))
    }

    /// Records what each provider serves on this node after the startup capability check
    /// (`crypto_provider_inventory`, CBOM evidence; input to validated-module findings). Returns
    /// the number of rows written. `chain` supplies the randomness for the observation identifiers.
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
        let mut c = self.conn()?;
        let mut written: u64 = 0;
        for o in chain.observe(report) {
            let ms = time::now_ms();
            let id = chain
                .new_uuid_v7(ms)
                .ok_or(StoreError::unavailable("random"))?;
            let backend = match o.backend {
                Backend::Native => "native",
                Backend::Core => "core",
            };
            let params: Vec<mysql::Value> = vec![
                id.into(),
                node_id.into(),
                service_name.into(),
                env!("CARGO_PKG_VERSION").into(),
                language_runtime.into(),
                backend.into(),
                o.provider_name.as_str().into(),
                o.provider_version.as_str().into(),
                o.validated_module.into(),
                o.cmvp_certificate.as_deref().into(),
                o.algorithms_json().into(),
                time::datetime(ms).into(),
                i64::try_from(ms).unwrap_or(i64::MAX).into(),
            ];
            c.exec_drop(&self.sql.inventory_insert, params)
                .map_err(db)?;
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    /// Uses an existing pool.
    pub fn with_pool(
        pool: MySqlPool,
        config: &MySqlConfig,
        material: Arc<dyn SecretKeyStore>,
    ) -> Self {
        let app = config
            .app_schema
            .clone()
            .unwrap_or_else(|| "app_schema_not_configured".into());
        Self {
            pool,
            material,
            actor_id: config.actor_id.clone(),
            has_app_schema: config.app_schema.is_some(),
            sql: Sql::new(&config.keys_schema, &config.subject_schema, &app),
        }
    }

    fn conn(&self) -> StoreResult<PooledConn> {
        self.pool.get_conn().map_err(db)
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

    fn enc_record(&self, r: EncRow, label: &str) -> StoreResult<EncryptionKeyRecord> {
        let (version, st, cipher, kem, secret, pk_ref, fp, kek, org, encoding) = r;
        Ok(EncryptionKeyRecord {
            binding: Binding {
                org_id: org,
                key_label: label.to_owned(),
                key_version: version,
            },
            status: status(&st)?,
            cipher,
            kem_algorithm: kem,
            secret_key_ref: secret,
            public_key: self.public_key(pk_ref.as_deref(), fp.as_deref())?,
            subject_kek_ref: kek,
            output_encoding: text_encoding(&encoding)?,
        })
    }

    fn sig_record(&self, r: SigRow, label: &str) -> StoreResult<SignatureKeyRecord> {
        let (version, st, algorithm, signing, verify_ref, fp, org, encoding) = r;
        Ok(SignatureKeyRecord {
            binding: Binding {
                org_id: org,
                key_label: label.to_owned(),
                key_version: version,
            },
            status: status(&st)?,
            algorithm,
            signing_key_ref: signing,
            public_key: self.public_key(verify_ref.as_deref(), fp.as_deref())?,
            output_encoding: text_encoding(&encoding)?,
        })
    }

    /// One attempt: a conditional `UPDATE` (row lock and comparison in one statement) for an
    /// existing stream; for a new stream an `INSERT`, where the primary key admits one winner.
    /// Each statement commits on its own, so no gap locks are held across statements (a locking
    /// read of a missing row followed by an insert deadlocks under concurrent first frames).
    fn try_advance(
        &self,
        key: (&str, &str, &str, u64),
        sequence: u64,
    ) -> Result<bool, mysql::Error> {
        let mut c = self.pool.get_conn()?;
        c.exec_drop(
            &self.sql.seq_update,
            (sequence, key.0, key.1, key.2, key.3, sequence),
        )?;
        if c.affected_rows() == 1 {
            return Ok(true);
        }
        match c.exec_drop(&self.sql.seq_insert, (key.0, key.1, key.2, key.3, sequence)) {
            Ok(()) => Ok(true),
            // The row exists with an equal or greater sequence, or a concurrent receiver created it.
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Deletes replay records that left their window (run periodically).
    pub fn purge_expired_replay(&self, now_epoch_ms: u64) -> StoreResult<u64> {
        self.app()?;
        let mut c = self.conn()?;
        c.exec_drop(&self.sql.replay_purge, (time::datetime(now_epoch_ms),))
            .map_err(db)?;
        Ok(c.affected_rows())
    }

    fn audit_now(&self) -> (String, i64, &str) {
        let ms = time::now_ms();
        (
            time::datetime(ms),
            i64::try_from(ms).unwrap_or(i64::MAX),
            &self.actor_id,
        )
    }
}

fn counterparty(r: CpRow) -> Counterparty {
    let (counterparty_id, org_id, partner_org_id, st) = r;
    Counterparty {
        counterparty_id,
        org_id,
        partner_org_id,
        active: st == "active",
    }
}

fn subject_key(r: DskRow) -> StoreResult<WrappedSubjectKey> {
    let (
        subject_key_id,
        org_id,
        data_subject_id,
        key_label,
        wrapping_key_version,
        wrap_algorithm,
        wrapped,
        legal_hold,
        legal_hold_reason,
        st,
    ) = r;
    Ok(WrappedSubjectKey {
        subject_key_id,
        org_id,
        data_subject_id,
        key_label,
        wrapping_key_version,
        wrap_algorithm,
        wrapped_key: B64
            .decode(wrapped.as_bytes())
            .map_err(|_| StoreError::data("wrapped_key is not Base64"))?,
        legal_hold,
        legal_hold_reason,
        erasure_deferred: st == "erasure_deferred",
    })
}

impl KeyMetadataRepository for MySqlStore {
    fn current_version(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Option<u32>> {
        let v: Option<Option<u32>> = self
            .conn()?
            .exec_first(&self.sql.current_version, (org_id, key_label))
            .map_err(db)?;
        Ok(v.flatten())
    }

    fn usable_versions(&self, org_id: Option<&str>, key_label: &str) -> StoreResult<Vec<u32>> {
        self.conn()?
            .exec(&self.sql.usable_versions, (org_id, key_label))
            .map_err(db)
    }

    fn encryption_key(&self, b: &Binding) -> StoreResult<Option<EncryptionKeyRecord>> {
        let row: Option<EncRow> = self
            .conn()?
            .exec_first(
                &self.sql.enc_self,
                (b.org_id.as_deref(), &b.key_label, b.key_version),
            )
            .map_err(db)?;
        row.map(|r| self.enc_record(r, &b.key_label)).transpose()
    }

    fn signature_key(&self, b: &Binding) -> StoreResult<Option<SignatureKeyRecord>> {
        let row: Option<SigRow> = self
            .conn()?
            .exec_first(
                &self.sql.sig_self,
                (b.org_id.as_deref(), &b.key_label, b.key_version),
            )
            .map_err(db)?;
        row.map(|r| self.sig_record(r, &b.key_label)).transpose()
    }

    fn blind_index_key(&self, b: &Binding) -> StoreResult<Option<BlindIndexKeyRecord>> {
        let row: Option<(String, String, String, String)> = self
            .conn()?
            .exec_first(
                &self.sql.bi_self,
                (b.org_id.as_deref(), &b.key_label, b.key_version),
            )
            .map_err(db)?;
        row.map(|(st, algorithm, key_ref, encoding)| {
            Ok(BlindIndexKeyRecord {
                binding: b.clone(),
                status: status(&st)?,
                algorithm,
                key_ref,
                output_encoding: text_encoding(&encoding)?,
            })
        })
        .transpose()
    }
}

impl FieldPolicyRepository for MySqlStore {
    fn find(
        &self,
        service_name: &str,
        table: &str,
        column: &str,
    ) -> StoreResult<Option<FieldPolicy>> {
        type Row = (
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            Option<String>,
            String,
        );
        let row: Option<Row> = self
            .conn()?
            .exec_first(&self.sql.field_policy, (service_name, table, column))
            .map_err(db)?;
        let Some((classification, key_label, scope, mode, compound, normalization_rule, st)) = row
        else {
            return Ok(None);
        };
        let Some(key_label) = key_label.filter(|_| classification != "not_sensitive") else {
            return Ok(None);
        };
        let blind_index = match mode.as_str() {
            "none" => BlindIndexMode::None,
            "standalone" => BlindIndexMode::Standalone,
            "compound" => BlindIndexMode::Compound,
            _ => return Err(StoreError::data("unknown blind_index_mode")),
        };
        let compound_columns = match compound {
            Some(json) => serde_json::from_str::<Vec<String>>(&json)
                .map_err(|_| StoreError::data("compound_bi_columns_json"))?,
            None => Vec::new(),
        };
        Ok(Some(FieldPolicy {
            key_label,
            data_subject_scope: scope == "data_subject",
            blind_index,
            normalization_rule,
            compound_columns,
            active: st == "active",
        }))
    }
}

impl CounterpartyRepository for MySqlStore {
    fn find_by_partner_org(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
    ) -> StoreResult<Option<Counterparty>> {
        let row: Option<CpRow> = self
            .conn()?
            .exec_first(&self.sql.cp_by_partner, (org_id, partner_org_id))
            .map_err(db)?;
        Ok(row.map(counterparty))
    }

    fn find(&self, counterparty_id: &str) -> StoreResult<Option<Counterparty>> {
        let row: Option<CpRow> = self
            .conn()?
            .exec_first(&self.sql.cp_by_id, (counterparty_id,))
            .map_err(db)?;
        Ok(row.map(counterparty))
    }

    fn current_encryption_version(
        &self,
        counterparty_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<u32>> {
        let v: Option<Option<u32>> = self
            .conn()?
            .exec_first(&self.sql.cp_current_enc, (counterparty_id, key_label))
            .map_err(db)?;
        Ok(v.flatten())
    }

    fn encryption_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<EncryptionKeyRecord>> {
        let row: Option<EncRow> = self
            .conn()?
            .exec_first(&self.sql.enc_cp, (counterparty_id, key_label, key_version))
            .map_err(db)?;
        row.map(|r| self.enc_record(r, key_label)).transpose()
    }

    fn signature_key(
        &self,
        counterparty_id: &str,
        key_label: &str,
        key_version: u32,
    ) -> StoreResult<Option<SignatureKeyRecord>> {
        let row: Option<SigRow> = self
            .conn()?
            .exec_first(&self.sql.sig_cp, (counterparty_id, key_label, key_version))
            .map_err(db)?;
        row.map(|r| self.sig_record(r, key_label)).transpose()
    }
}

impl WireChannelPolicyRepository for MySqlStore {
    fn find(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: Channel,
    ) -> StoreResult<Option<WireChannelPolicy>> {
        let row: Option<(String, String, String, u32, bool)> = self
            .conn()?
            .exec_first(
                &self.sql.wire_policy,
                (org_id, counterparty_id, channel.as_str()),
            )
            .map_err(db)?;
        row.map(
            |(direction, signer_key_label, recipient_key_label, replay_window_seconds, enabled)| {
                let direction = match direction.as_str() {
                    "inbound" => WireDirection::Inbound,
                    "outbound" => WireDirection::Outbound,
                    "both" => WireDirection::Both,
                    _ => return Err(StoreError::invalid_input("unknown direction")),
                };
                Ok(WireChannelPolicy {
                    direction,
                    signer_key_label,
                    recipient_key_label,
                    replay_window_seconds,
                    enabled,
                })
            },
        )
        .transpose()
    }
}

impl ReplayGuardStore for MySqlStore {
    fn seen(&self, sender_org_id: &str, channel: Channel, message_id: &str) -> StoreResult<bool> {
        self.app()?;
        let row: Option<u8> = self
            .conn()?
            .exec_first(
                &self.sql.replay_seen,
                (sender_org_id, channel.as_str(), message_id),
            )
            .map_err(db)?;
        Ok(row.is_some())
    }

    fn record(
        &self,
        sender_org_id: &str,
        channel: Channel,
        message_id: &str,
        expires_at_ms: u64,
    ) -> StoreResult<bool> {
        self.app()?;
        let params = (
            sender_org_id,
            channel.as_str(),
            message_id,
            time::datetime(expires_at_ms),
        );
        match self.conn()?.exec_drop(&self.sql.replay_record, params) {
            Ok(()) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(db(e)),
        }
    }

    fn last_sequence(
        &self,
        sender_org_id: &str,
        channel: Channel,
        session_id: &str,
        stream_id: u64,
    ) -> StoreResult<Option<u64>> {
        self.app()?;
        self.conn()?
            .exec_first(
                &self.sql.seq_last,
                (sender_org_id, channel.as_str(), session_id, stream_id),
            )
            .map_err(db)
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
        let key = (sender_org_id, channel.as_str(), session_id, stream_id);
        let mut attempt = 0;
        loop {
            match self.try_advance(key, sequence) {
                Err(e) if is_deadlock(&e) && attempt < DEADLOCK_RETRIES => {
                    attempt = attempt.saturating_add(1)
                }
                other => return other.map_err(db),
            }
        }
    }
}

impl DataSubjectKeyRepository for MySqlStore {
    fn find(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<Option<WrappedSubjectKey>> {
        let row: Option<DskRow> = self
            .conn()?
            .exec_first(&self.sql.dsk_find, (org_id, data_subject_id, key_label))
            .map_err(db)?;
        row.map(subject_key).transpose()
    }

    fn find_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        let rows: Vec<DskRow> = self
            .conn()?
            .exec(&self.sql.dsk_for_subject, (org_id, data_subject_id))
            .map_err(db)?;
        rows.into_iter().map(subject_key).collect()
    }

    fn insert(&self, k: &WrappedSubjectKey) -> StoreResult<bool> {
        let (now, epoch, actor) = self.audit_now();
        let params: Vec<mysql::Value> = vec![
            k.subject_key_id.as_str().into(),
            k.org_id.as_deref().into(),
            k.data_subject_id.as_str().into(),
            k.key_label.as_str().into(),
            k.wrapping_key_version.into(),
            k.wrap_algorithm.as_str().into(),
            B64.encode(&k.wrapped_key).into(),
            k.legal_hold.into(),
            k.legal_hold_reason.as_deref().into(),
            if k.erasure_deferred {
                "erasure_deferred"
            } else {
                "active"
            }
            .into(),
            now.into(),
            epoch.into(),
            actor.into(),
        ];
        match self.conn()?.exec_drop(&self.sql.dsk_insert, params) {
            Ok(()) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(db(e)),
        }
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
        let (now, epoch, actor) = self.audit_now();
        let params: Vec<mysql::Value> = vec![
            new_version.into(),
            B64.encode(wrapped_key).into(),
            now.into(),
            epoch.into(),
            actor.into(),
            org_id.into(),
            data_subject_id.into(),
            key_label.into(),
            expected_version.into(),
        ];
        let mut c = self.conn()?;
        c.exec_drop(&self.sql.dsk_rewrap, params).map_err(db)?;
        Ok(c.affected_rows() == 1)
    }

    fn find_stale(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        current_version: u32,
        limit: u32,
    ) -> StoreResult<Vec<WrappedSubjectKey>> {
        let rows: Vec<DskRow> = self
            .conn()?
            .exec(
                &self.sql.dsk_stale,
                (org_id, key_label, current_version, limit),
            )
            .map_err(db)?;
        rows.into_iter().map(subject_key).collect()
    }

    fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<u64> {
        let (now, epoch, actor) = self.audit_now();
        let mut c = self.conn()?;
        c.exec_drop(
            &self.sql.dsk_hold,
            (
                reason.is_some(),
                reason,
                now,
                epoch,
                actor,
                org_id,
                data_subject_id,
            ),
        )
        .map_err(db)?;
        Ok(c.affected_rows())
    }

    fn mark_erasure_deferred(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
    ) -> StoreResult<u64> {
        let (now, epoch, actor) = self.audit_now();
        let mut c = self.conn()?;
        c.exec_drop(
            &self.sql.dsk_defer,
            (now, epoch, actor, org_id, data_subject_id),
        )
        .map_err(db)?;
        Ok(c.affected_rows())
    }

    fn delete(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
    ) -> StoreResult<u64> {
        let mut c = self.conn()?;
        c.exec_drop(
            &self.sql.dsk_delete,
            (org_id, data_subject_id, key_label, key_label),
        )
        .map_err(db)?;
        Ok(c.affected_rows())
    }
    fn is_tombstoned(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<bool> {
        let row: Option<u8> = self
            .conn()?
            .exec_first(&self.sql.tomb_check, (org_id, data_subject_id, key_label))
            .map_err(db)?;
        Ok(row.is_some())
    }

    fn tombstone(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        tombstone_id: &str,
    ) -> StoreResult<()> {
        let (now, _, actor) = self.audit_now();
        self.conn()?
            .exec_drop(
                &self.sql.tomb_insert,
                (tombstone_id, org_id, data_subject_id, key_label, now, actor),
            )
            .map_err(db)
    }

    fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
    ) -> StoreResult<u64> {
        let (now, _, actor) = self.audit_now();
        let mut c = self.conn()?;
        c.exec_drop(
            &self.sql.tomb_reinstate,
            (now, actor, org_id, data_subject_id, key_label),
        )
        .map_err(db)?;
        Ok(c.affected_rows())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    #[test]
    fn mysql_error_numbers_decide_before_the_sqlstate() {
        use pqc_agility_core::engine::StoreErrorKind as K;
        let kind = |code: u16, state: &str| {
            super::mysql_kind(code)
                .or_else(|| K::from_sqlstate(state))
                .unwrap_or(K::Unavailable)
        };
        assert_eq!(kind(1062, "23000"), K::Conflict); // duplicate key
        assert_eq!(kind(1048, "23000"), K::InvalidInput); // column cannot be null
        assert_eq!(kind(1213, "40001"), K::Conflict); // deadlock
        assert_eq!(kind(1205, "HY000"), K::Busy); // lock wait timeout
        assert_eq!(kind(1142, "42000"), K::Refused); // command denied
        assert_eq!(kind(1045, "28000"), K::Refused); // access denied at login
        assert_eq!(kind(1406, "22001"), K::InvalidInput); // data too long
        assert_eq!(kind(2013, "HY000"), K::Unavailable); // connection lost
        assert_eq!(kind(9999, "HY000"), K::Unavailable); // unknown: as before
    }

    /// S13: no text-protocol statements anywhere in this crate's library code.
    #[test]
    fn only_prepared_statements() {
        for (name, src) in [
            ("lib.rs", include_str!("lib.rs")),
            ("dev.rs", include_str!("dev.rs")),
            ("provisioning.rs", include_str!("provisioning.rs")),
            ("policy.rs", include_str!("policy.rs")),
            ("erasure.rs", include_str!("erasure.rs")),
            ("binding.rs", include_str!("binding.rs")),
        ] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            for forbidden in [
                ".query(",
                ".query_drop(",
                ".query_first(",
                ".query_map(",
                ".query_iter(",
                ".query_fold(",
            ] {
                assert!(!code.contains(forbidden), "{name} uses {forbidden}");
            }
        }
    }

    #[test]
    fn schema_names_are_validated() {
        assert!(super::ident("security_keys").is_ok());
        for bad in ["", "Security", "keys;drop", "a.b", "a`b", "a b"] {
            assert!(super::ident(bad).is_err(), "{bad}");
        }
    }
}
