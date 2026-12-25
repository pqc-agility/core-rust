//! Provisioning service (`ICryptoAgilityProvisioning`, contracts Section 2) for MySQL.
//!
//! Runs under the provisioning credential (`pqca_provisioning`). Every operation is one
//! transaction that:
//! 1. locks the audit chain head (`SELECT … FOR UPDATE`), which serializes provisioning writers;
//! 2. locks and changes the target rows (incrementing `record_version`);
//! 3. writes a full snapshot of every changed row to its `*_history` table (`INSERT … SELECT`,
//!    column lists read from the catalog at start-up);
//! 4. appends `AUDIT_EVENT:v1` events to `key_lifecycle_audit_log`, linking each `row_hash` to the
//!    previous one, and advances the head.
//!
//! Callers enforce their own role checks; rotation jobs additionally require a second person to
//! approve. Key material goes to the secret store through [`SecretKeyWriter`] before the
//! transaction (secret stores cannot join it); destroyed versions have their material deleted
//! after the status change commits.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mysql::prelude::Queryable;
use mysql::{Transaction, TxOpts};
use pqc_agility_core::audit::{AuditEvent, GENESIS, canonical_details, canonical_details_from_str};
use pqc_agility_core::cbom::{CbomInput, CbomKey, CbomOptions, CbomPurpose, to_cyclonedx};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::chain::ProviderObservation;
use pqc_agility_core::checkpoint::{
    AuditCheckpoint, CheckpointHead, CheckpointSigner, CheckpointWalk, sign_checkpoint,
};
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{SecretKeyWriter, StoreError, ValidationCheck};
use pqc_agility_core::ids::{is_canonical_uuid, validate_key_label};
use pqc_agility_core::memory::generate_key_material;
use pqc_agility_core::policy::{Finding, KeyVersionUse, ProviderUse, minus_months};
use pqc_agility_core::provider::Backend;
use pqc_agility_core::provisioning::{
    AUDIT_CHAIN as CHAIN, AuditEntry, HISTORY_META, ROTATION_CANCELLABLE,
    TRACKED_TABLES as TRACKED, check_action_state_change, check_counterparty_status_change,
    check_key_status_change, check_rotation_step, clip, dedupe_findings, hex, opt_uuid,
    out_of_band_finding, status_str, unhex32,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

use crate::{ident, time};

// The request, settings, and result types are shared with the other store adapters.
pub use pqc_agility_core::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, EvaluationReport,
    FieldPolicySpec, KeyVersionRequest, ProvisioningConfig, ProvisioningError, ProvisioningResult,
    TransitionAction, WirePolicySpec,
};

type Event<'a> = AuditEntry<'a>;

/// Column `i` of a row, converted.
fn take<T: mysql::prelude::FromValue>(row: &mut mysql::Row, i: usize) -> ProvisioningResult<T> {
    row.take_opt(i)
        .ok_or(ProvisioningError::Store(StoreError::data("missing column")))?
        .map_err(|_| ProvisioningError::Store(StoreError::data("unexpected column type")))
}

fn dbe(e: mysql::Error) -> ProvisioningError {
    ProvisioningError::Store(crate::db(e))
}

/// (`org_id`, `key_label`, `key_version`, cipher, KEM, has a subject KEK).
type EncUseRow = (Option<String>, String, u32, String, Option<String>, bool);

/// (purpose, `org_id`, counterparty, `key_label`, `key_version`, own algorithm, other algorithm,
/// status, created).
type CbomRow = (
    String,
    Option<String>,
    bool,
    String,
    u32,
    String,
    Option<String>,
    String,
    Option<String>,
);

/// The provisioning service.
pub struct MySqlProvisioning {
    pool: crate::MySqlPool,
    k: String,
    chain: Arc<ProviderChain>,
    secrets: Arc<dyn SecretKeyWriter>,
    config: ProvisioningConfig,
    /// `INSERT INTO t_history (...) SELECT ... FROM t WHERE pk = ?`, per tracked table.
    snapshots: Vec<(&'static str, String)>,
    /// Rows whose current state differs from their latest history snapshot, per tracked table.
    out_of_band: Vec<(&'static str, String)>,
}

impl std::fmt::Debug for MySqlProvisioning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlProvisioning")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A transaction with its audit timestamp and actor.
struct Tx<'c> {
    tx: Transaction<'c>,
    prev_hash: [u8; 32],
    now_ms: u64,
}

impl MySqlProvisioning {
    /// Connects the service. `pool` must use the provisioning credential; `keys_schema` is normally
    /// `security_keys`.
    pub fn new(
        pool: crate::MySqlPool,
        keys_schema: &str,
        chain: Arc<ProviderChain>,
        secrets: Arc<dyn SecretKeyWriter>,
        config: ProvisioningConfig,
    ) -> ProvisioningResult<Self> {
        let k = ident(keys_schema)?.to_owned();
        let mut conn = pool.get_conn().map_err(dbe)?;
        let mut snapshots = Vec::new();
        let mut out_of_band = Vec::new();
        for (table, pk) in TRACKED {
            let history = format!("{table}_history");
            let cols: Vec<String> = conn
                .exec(
                    "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? \
                     ORDER BY ORDINAL_POSITION",
                    (&k, &history),
                )
                .map_err(dbe)?;
            let data: Vec<String> = cols
                .into_iter()
                .filter(|c| !HISTORY_META.contains(&c.as_str()))
                .collect();
            if data.is_empty() {
                return Err(ProvisioningError::Store(StoreError::data(format!(
                    "{history} not found"
                ))));
            }
            for c in &data {
                ident(c)?;
            }
            let list = data.join(", ");
            let same = data
                .iter()
                .map(|c| format!("h.{c} <=> t.{c}"))
                .collect::<Vec<_>>()
                .join(" AND ");
            out_of_band.push((
                table,
                format!(
                    "SELECT t.{pk} FROM {k}.{table} t LEFT JOIN {k}.{history} h ON h.{pk} = t.{pk} \
                     AND h.record_version = t.record_version WHERE h.history_id IS NULL OR NOT ({same})"
                ),
            ));
            snapshots.push((
                table,
                format!(
                    "INSERT INTO {k}.{history} ({}, {list}) SELECT ?, ?, ?, ?, ?, ?, {list} FROM {k}.{table} WHERE {pk} = ?",
                    HISTORY_META.join(", ")
                ),
            ));
        }
        Ok(Self {
            pool,
            k,
            chain,
            secrets,
            config,
            snapshots,
            out_of_band,
        })
    }

    fn uuid(&self) -> ProvisioningResult<String> {
        self.chain
            .new_uuid_v7(time::now_ms())
            .ok_or(ProvisioningError::Store(StoreError::unavailable("random")))
    }

    /// Starts a transaction and locks the audit chain head (serializing provisioning writers).
    fn open<'c>(&self, conn: &'c mut crate::PooledConn) -> ProvisioningResult<Tx<'c>> {
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let head: Option<String> = tx
            .exec_first(
                format!(
                    "SELECT last_row_hash FROM {}.audit_chain_head WHERE chain_name = ? FOR UPDATE",
                    self.k
                ),
                (CHAIN,),
            )
            .map_err(dbe)?;
        let prev_hash = unhex32(&head.ok_or(ProvisioningError::NotFound("audit_chain_head"))?)?;
        Ok(Tx {
            tx,
            prev_hash,
            now_ms: time::now_ms(),
        })
    }

    /// Appends one audit event and returns its identifier.
    fn audit(
        &self,
        t: &mut Tx<'_>,
        actor: &ActorContext,
        e: Event<'_>,
    ) -> ProvisioningResult<String> {
        let id = self.uuid()?;
        let mut details = match e.details {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        details.insert("correlation_id".into(), actor.correlation_id.clone().into());
        // The hash covers the RFC 8785 canonical form, not MySQL's reformatted text, so the chain
        // verifies on any database (contracts Section 4.4).
        let details = canonical_details(&serde_json::Value::Object(details))
            .map_err(|_| ProvisioningError::Invalid("audit details"))?;
        let event = AuditEvent {
            audit_event_id: &id,
            event_type: e.event_type,
            org_id: e.org_id,
            key_label: e.key_label,
            key_version: e.key_version,
            target_table: e.target_table,
            target_id: e.target_id,
            old_value: e.old_value,
            new_value: e.new_value,
            request_ref: actor.request_ref.as_deref(),
            details_json: Some(&details),
            actor: &actor.actor_id,
            event_datetime_epoch: t.now_ms,
        };
        let row_hash = event
            .row_hash(&t.prev_hash)
            .map_err(|_| ProvisioningError::Invalid("audit event field"))?;
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            e.event_type.into(),
            e.org_id.into(),
            e.key_label.into(),
            e.key_version.into(),
            e.target_table.into(),
            e.target_id.into(),
            e.old_value.into(),
            e.new_value.into(),
            actor.request_ref.as_deref().into(),
            details.as_str().into(),
            actor.actor_id.as_str().into(),
            time::datetime(t.now_ms).into(),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX).into(),
            hex(&t.prev_hash).into(),
            hex(&row_hash).into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {}.key_lifecycle_audit_log (audit_event_id, event_type, org_id, key_label, key_version, \
                     target_table, target_id, old_value, new_value, request_ref, details_json, actor_sm_memb_id, \
                     event_datetime, event_datetime_epoch, prev_row_hash, row_hash) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                params,
            )
            .map_err(dbe)?;
        t.tx
            .exec_drop(
                format!(
                    "UPDATE {}.audit_chain_head SET last_audit_event_id = ?, last_row_hash = ?, updated_datetime = ? \
                     WHERE chain_name = ?",
                    self.k
                ),
                (&id, hex(&row_hash), time::datetime(t.now_ms), CHAIN),
            )
            .map_err(dbe)?;
        t.prev_hash = row_hash;
        Ok(id)
    }

    /// Writes the current state of a row to its history table.
    fn snapshot(
        &self,
        t: &mut Tx<'_>,
        table: &str,
        row_id: &str,
        change: &str,
        audit_event_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let sql = self
            .snapshots
            .iter()
            .find(|(name, _)| *name == table)
            .map(|(_, sql)| sql.clone())
            .ok_or(ProvisioningError::Store(StoreError::data(
                "untracked table",
            )))?;
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            change.into(),
            time::datetime(t.now_ms).into(),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX).into(),
            actor.actor_id.as_str().into(),
            audit_event_id.into(),
            row_id.into(),
        ];
        t.tx.exec_drop(sql, params).map_err(dbe)?;
        if t.tx.affected_rows() != 1 {
            return Err(ProvisioningError::Store(StoreError::unavailable(
                "history snapshot failed",
            )));
        }
        Ok(())
    }

    fn check_actor(actor: &ActorContext) -> ProvisioningResult<()> {
        actor.check()
    }

    /// The algorithm must be a supported, standalone-selectable registry entry of one of `types`
    /// that is not verify-only (`legacy_verify_only`, e.g., standalone `Ed25519` or `RSA-4096`).
    /// Checking the applicable policy profile is the policy evaluator's task.
    fn algorithm_id(
        &self,
        conn: &mut impl Queryable,
        name: &str,
        types: &[&str],
    ) -> ProvisioningResult<String> {
        let row: Option<(String, String, String, bool, bool)> = conn
            .exec_first(
                format!(
                    "SELECT algorithm_id, algorithm_type, registry_status, selectable_standalone, \
                     legacy_verify_only FROM {}.crypto_algorithm_registry WHERE algorithm_name = ?",
                    self.k
                ),
                (name,),
            )
            .map_err(dbe)?;
        match row {
            Some((id, ty, status, standalone, verify_only))
                if types.contains(&ty.as_str())
                    && status == "supported"
                    && standalone
                    && !verify_only =>
            {
                Ok(id)
            }
            _ => Err(ProvisioningError::Algorithm(name.to_owned())),
        }
    }

    fn generate(
        &self,
        algorithm: &str,
    ) -> ProvisioningResult<(zeroize::Zeroizing<Vec<u8>>, Vec<u8>)> {
        generate_key_material(&self.chain, algorithm)
            .map_err(|_| ProvisioningError::Algorithm(algorithm.to_owned()))
    }

    // ------------------------------------------------------------------------- key versions

    /// Adds `key_version = N + 1` to every key table of the label in one transaction (lock-step)
    /// and moves `N` to `verify_decrypt_only`.
    pub fn add_key_version(
        &self,
        req: &KeyVersionRequest,
        actor: &ActorContext,
    ) -> ProvisioningResult<Binding> {
        Self::check_actor(actor)?;
        req.check()?;
        let provider = self.secrets.provider_id().to_owned();
        if self.config.production && provider == crate::dev::PROVIDER_ID {
            return Err(ProvisioningError::Invalid(
                "the development secret store is refused in production",
            ));
        }
        let org = req.org_id.as_deref();
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let cipher_id = self.algorithm_id(&mut conn, &req.encryption_algorithm, &["cipher"])?;
        let kem_id = req
            .kem_algorithm
            .as_deref()
            .map(|a| self.algorithm_id(&mut conn, a, &["kem"]))
            .transpose()?;
        let ds_id = self.algorithm_id(&mut conn, &req.ds_algorithm, &["signature", "mac"])?;
        let bi_id = req
            .blind_index_algorithm
            .as_deref()
            .map(|a| self.algorithm_id(&mut conn, a, &["mac"]))
            .transpose()?;

        if self.config.enforce_policy {
            let today = time::date(time::now_ms());
            let snapshot = crate::policy::load_snapshot(&mut conn, &self.k)?;
            let ids = crate::policy::assigned_profiles(&mut conn, &self.k, org, &today)?;
            let profiles: Vec<_> = ids
                .iter()
                .filter_map(|id| snapshot.profile_by_id(id))
                .collect();
            if profiles.is_empty() {
                return Err(ProvisioningError::Policy(
                    "no policy profile is assigned".into(),
                ));
            }
            for alg in req.algorithms() {
                snapshot
                    .check_new_key(&profiles, alg, &today)
                    .map_err(|e| ProvisioningError::Policy(e.to_string()))?;
            }
        }
        // Key material first: secret stores cannot join the database transaction.
        let (enc_secret, enc_public) = match &req.kem_algorithm {
            None => (self.generate(&req.encryption_algorithm)?.0, None),
            Some(kem) => {
                let (s, p) = self.generate(kem)?;
                (s, Some(p))
            }
        };
        let enc_alg = req
            .kem_algorithm
            .as_deref()
            .unwrap_or(&req.encryption_algorithm);
        let enc_ref = self.secrets.store(
            if req.kem_algorithm.is_some() {
                "private_key"
            } else {
                "symmetric_key"
            },
            enc_alg,
            &enc_secret,
        )?;
        let enc_pub_ref = enc_public
            .as_deref()
            .map(|p| self.secrets.store("public_key", enc_alg, p))
            .transpose()?;
        let kek_ref = if req.subject_kek {
            Some(self.secrets.store(
                "symmetric_key",
                "AES-256-KW",
                &self.generate("AES-256-KW")?.0,
            )?)
        } else {
            None
        };
        let (ds_secret, ds_public) = self.generate(&req.ds_algorithm)?;
        let ds_ref = self.secrets.store(
            if ds_public.is_empty() {
                "symmetric_key"
            } else {
                "private_key"
            },
            &req.ds_algorithm,
            &ds_secret,
        )?;
        let ds_pub_ref = if ds_public.is_empty() {
            None
        } else {
            Some(
                self.secrets
                    .store("public_key", &req.ds_algorithm, &ds_public)?,
            )
        };
        let bi_ref = match &req.blind_index_algorithm {
            Some(alg) => Some(
                self.secrets
                    .store("symmetric_key", alg, &self.generate(alg)?.0)?,
            ),
            None => None,
        };

        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let previous: Option<Option<u32>> = t
            .tx
            .exec_first(
                format!(
                    "SELECT MAX(key_version) FROM {k}.message_encryption_keys WHERE key_owner = 'self' AND org_id <=> ? AND key_label = ?"
                ),
                (org, &req.key_label),
            )
            .map_err(dbe)?;
        let previous = previous.flatten();
        let version = previous
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ProvisioningError::Invalid("key_version"))?;
        let binding = Binding {
            org_id: req.org_id.clone(),
            key_label: req.key_label.clone(),
            key_version: version,
        };
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );

        let mut ev = Event::new("key_version_added");
        ev.org_id = org;
        ev.key_label = Some(&req.key_label);
        ev.key_version = Some(version);
        ev.new_value = Some("active");
        ev.details = serde_json::json!({
            "encryption_algorithm": req.encryption_algorithm,
            "kem_algorithm": req.kem_algorithm,
            "ds_algorithm": req.ds_algorithm,
            "blind_index_algorithm": req.blind_index_algorithm,
            "subject_kek": req.subject_kek,
            "secret_store_provider": provider,
        });
        let audit_id = self.audit(&mut t, actor, ev)?;

        let mek_id = self.uuid()?;
        let enc_params: Vec<mysql::Value> = vec![
            mek_id.as_str().into(),
            org.into(),
            req.key_label.as_str().into(),
            version.into(),
            cipher_id.into(),
            kem_id.into(),
            provider.as_str().into(),
            enc_ref.into(),
            kek_ref.into(),
            enc_pub_ref.into(),
            enc_public
                .as_deref()
                .map(|p| hex(&Sha256::digest(p)))
                .into(),
            now.as_str().into(),
            epoch.into(),
            actor.actor_id.as_str().into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, encryption_algorithm_id, \
                     kem_algorithm_id, secret_store_provider, secret_key_ref, subject_kek_ref, public_key_ref, public_key_fingerprint, \
                     created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                enc_params,
            )
            .map_err(dbe)?;
        self.snapshot(
            &mut t,
            "message_encryption_keys",
            &mek_id,
            "insert",
            &audit_id,
            actor,
        )?;

        let mdsk_id = self.uuid()?;
        let ds_params: Vec<mysql::Value> = vec![
            mdsk_id.as_str().into(),
            org.into(),
            req.key_label.as_str().into(),
            version.into(),
            ds_id.into(),
            provider.as_str().into(),
            ds_ref.into(),
            ds_pub_ref.clone().into(),
            ds_pub_ref
                .as_ref()
                .map(|_| hex(&Sha256::digest(&ds_public)))
                .into(),
            now.as_str().into(),
            epoch.into(),
            actor.actor_id.as_str().into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, ds_algorithm_id, \
                     secret_store_provider, signing_key_ref, verification_key_ref, public_key_fingerprint, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                ds_params,
            )
            .map_err(dbe)?;
        self.snapshot(
            &mut t,
            "message_digital_signature_keys",
            &mdsk_id,
            "insert",
            &audit_id,
            actor,
        )?;

        if let (Some(bi_id), Some(bi_ref)) = (bi_id, bi_ref) {
            let mbik_id = self.uuid()?;
            let bi_params: Vec<mysql::Value> = vec![
                mbik_id.as_str().into(),
                org.into(),
                req.key_label.as_str().into(),
                version.into(),
                bi_id.into(),
                provider.as_str().into(),
                bi_ref.into(),
                now.as_str().into(),
                epoch.into(),
                actor.actor_id.as_str().into(),
            ];
            t.tx
                .exec_drop(
                    format!(
                        "INSERT INTO {k}.message_blind_index_keys (mbik_id, org_id, key_label, key_version, blind_index_algorithm_id, \
                         secret_store_provider, bi_key_ref, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    bi_params,
                )
                .map_err(dbe)?;
            self.snapshot(
                &mut t,
                "message_blind_index_keys",
                &mbik_id,
                "insert",
                &audit_id,
                actor,
            )?;
        }

        // The previous version stays readable but no longer writes.
        if let Some(prev) = previous {
            let prev_binding = Binding {
                org_id: req.org_id.clone(),
                key_label: req.key_label.clone(),
                key_version: prev,
            };
            let current = self.lock_status(&mut t, &prev_binding)?;
            if current == "active" {
                self.set_status(
                    &mut t,
                    &prev_binding,
                    "active",
                    "verify_decrypt_only",
                    "superseded by a new key version",
                    actor,
                )?;
            }
        }
        t.tx.commit().map_err(dbe)?;
        Ok(binding)
    }

    /// Locks the version's rows and returns its current status (from the encryption table).
    fn lock_status(&self, t: &mut Tx<'_>, b: &Binding) -> ProvisioningResult<String> {
        let k = &self.k;
        for table in ["message_digital_signature_keys", "message_blind_index_keys"] {
            t.tx
                .exec_drop(
                    format!("SELECT 1 FROM {k}.{table} WHERE org_id <=> ? AND key_label = ? AND key_version = ? FOR UPDATE"),
                    (b.org_id.as_deref(), &b.key_label, b.key_version),
                )
                .map_err(dbe)?;
        }
        let s: Option<String> = t
            .tx
            .exec_first(
                format!(
                    "SELECT is_active_status FROM {k}.message_encryption_keys WHERE key_owner = 'self' AND org_id <=> ? \
                     AND key_label = ? AND key_version = ? FOR UPDATE"
                ),
                (b.org_id.as_deref(), &b.key_label, b.key_version),
            )
            .map_err(dbe)?;
        s.ok_or(ProvisioningError::NotFound("key version"))
    }

    /// Updates the status in all key tables, with history and one audit event.
    fn set_status(
        &self,
        t: &mut Tx<'_>,
        b: &Binding,
        from: &str,
        to: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let mut ev = Event::new(if to == "destroyed" {
            "key_destroyed"
        } else {
            "status_changed"
        });
        ev.org_id = b.org_id.as_deref();
        ev.key_label = Some(&b.key_label);
        ev.key_version = Some(b.key_version);
        ev.old_value = Some(from);
        ev.new_value = Some(to);
        ev.details = serde_json::json!({ "reason": reason });
        let audit_id = self.audit(t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        for (table, pk) in [
            ("message_encryption_keys", "mek_id"),
            ("message_digital_signature_keys", "mdsk_id"),
            ("message_blind_index_keys", "mbik_id"),
        ] {
            let k = &self.k;
            // Blind-index keys exist for this deployment's own labels only.
            let owner = if table == "message_blind_index_keys" {
                ""
            } else {
                " AND key_owner = 'self'"
            };
            let ids: Vec<String> = t
                .tx
                .exec(
                    format!("SELECT {pk} FROM {k}.{table} WHERE org_id <=> ? AND key_label = ? AND key_version = ?{owner}"),
                    (b.org_id.as_deref(), &b.key_label, b.key_version),
                )
                .map_err(dbe)?;
            for id in ids {
                t.tx
                    .exec_drop(
                        format!(
                            "UPDATE {k}.{table} SET is_active_status = ?, record_version = record_version + 1, \
                             last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE {pk} = ?"
                        ),
                        (to, &now, epoch, &actor.actor_id, &id),
                    )
                    .map_err(dbe)?;
                self.snapshot(t, table, &id, "update", &audit_id, actor)?;
            }
        }
        Ok(())
    }

    /// Changes a key version's lifecycle status. Allowed: `active -> verify_decrypt_only ->
    /// disabled`; any (except `destroyed`) `-> compromised_revoked`; `disabled -> destroyed` only
    /// with `allow_key_destruction`, after which the key material is deleted from the secret store.
    pub fn change_key_status(
        &self,
        b: &Binding,
        new_status: KeyStatus,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        if reason.trim().is_empty() {
            return Err(ProvisioningError::Invalid("reason"));
        }
        let to = status_str(new_status);
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let from = self.lock_status(&mut t, b)?;
        check_key_status_change(&from, to, self.config.allow_key_destruction)?;
        let refs = if to == "destroyed" {
            self.material_refs(&mut t, b)?
        } else {
            Vec::new()
        };
        self.set_status(&mut t, b, &from, to, reason, actor)?;
        t.tx.commit().map_err(dbe)?;
        // The version can no longer be used; now remove its material.
        for r in refs {
            self.secrets.destroy(&r)?;
        }
        Ok(())
    }

    fn material_refs(&self, t: &mut Tx<'_>, b: &Binding) -> ProvisioningResult<Vec<String>> {
        let k = &self.k;
        let key = (b.org_id.as_deref(), &b.key_label, b.key_version);
        let mut refs = Vec::new();
        let enc: Option<(Option<String>, Option<String>)> = t
            .tx
            .exec_first(
                format!("SELECT secret_key_ref, subject_kek_ref FROM {k}.message_encryption_keys WHERE org_id <=> ? AND key_label = ? AND key_version = ?"),
                key,
            )
            .map_err(dbe)?;
        if let Some((a, b2)) = enc {
            refs.extend(a);
            refs.extend(b2);
        }
        let sig: Option<Option<String>> = t
            .tx
            .exec_first(
                format!("SELECT signing_key_ref FROM {k}.message_digital_signature_keys WHERE org_id <=> ? AND key_label = ? AND key_version = ?"),
                key,
            )
            .map_err(dbe)?;
        refs.extend(sig.flatten());
        let bi: Option<String> = t
            .tx
            .exec_first(
                format!("SELECT bi_key_ref FROM {k}.message_blind_index_keys WHERE org_id <=> ? AND key_label = ? AND key_version = ?"),
                key,
            )
            .map_err(dbe)?;
        refs.extend(bi);
        Ok(refs)
    }

    // ------------------------------------------------------------------------- counterparties

    /// Registers a counterparty held by `org_id`; returns its identifier.
    pub fn register_counterparty(
        &self,
        org_id: Option<&str>,
        partner_org_id: &str,
        display_name: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        Self::check_actor(actor)?;
        opt_uuid(org_id, "org_id")?;
        opt_uuid(Some(partner_org_id), "partner_org_id")?;
        if display_name.trim().is_empty() {
            return Err(ProvisioningError::Invalid("display_name"));
        }
        let id = self.uuid()?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let mut ev = Event::new("counterparty_registered");
        ev.org_id = org_id;
        ev.target_table = Some("counterparties");
        ev.target_id = Some(&id);
        ev.new_value = Some(partner_org_id);
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {}.counterparties (counterparty_id, org_id, partner_org_id, display_name, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                (&id, org_id, partner_org_id, display_name, now, epoch, &actor.actor_id),
            )
            .map_err(dbe)?;
        self.snapshot(&mut t, "counterparties", &id, "insert", &audit_id, actor)?;
        t.tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// Sets a counterparty's status (`active`, `suspended`, `offboarded`).
    pub fn set_counterparty_status(
        &self,
        counterparty_id: &str,
        status: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        check_counterparty_status_change("active", status, reason)?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let k = &self.k;
        let row: Option<(Option<String>, String)> = t
            .tx
            .exec_first(format!("SELECT org_id, status FROM {k}.counterparties WHERE counterparty_id = ? FOR UPDATE"), (counterparty_id,))
            .map_err(dbe)?;
        let (org, from) = row.ok_or(ProvisioningError::NotFound("counterparty"))?;
        check_counterparty_status_change(&from, status, reason)?;
        let mut ev = Event::new("counterparty_status_changed");
        ev.org_id = org.as_deref();
        ev.target_table = Some("counterparties");
        ev.target_id = Some(counterparty_id);
        ev.old_value = Some(&from);
        ev.new_value = Some(status);
        ev.details = serde_json::json!({ "reason": reason });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        t.tx
            .exec_drop(
                format!(
                    "UPDATE {k}.counterparties SET status = ?, record_version = record_version + 1, last_updated_datetime = ?, \
                     last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE counterparty_id = ?"
                ),
                (status, now, epoch, &actor.actor_id, counterparty_id),
            )
            .map_err(dbe)?;
        self.snapshot(
            &mut t,
            "counterparties",
            counterparty_id,
            "update",
            &audit_id,
            actor,
        )?;
        t.tx.commit().map_err(dbe)
    }

    /// Registers a partner's public keys (`key_owner = 'counterparty'`).
    pub fn import_counterparty_keys(
        &self,
        req: &CounterpartyKeyImport,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        validate_key_label(&req.key_label).map_err(|_| ProvisioningError::Invalid("key_label"))?;
        if req.key_version == 0 || (req.encryption.is_none() && req.signature.is_none()) {
            return Err(ProvisioningError::Invalid("key_version or keys"));
        }
        let provider = self.secrets.provider_id().to_owned();
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let enc = match &req.encryption {
            Some((cipher, kem, public)) => Some((
                self.algorithm_id(&mut conn, cipher, &["cipher"])?,
                self.algorithm_id(&mut conn, kem, &["kem"])?,
                self.secrets.store("public_key", kem, public)?,
                hex(&Sha256::digest(public)),
            )),
            None => None,
        };
        let sig = match &req.signature {
            Some((alg, public)) => Some((
                self.algorithm_id(&mut conn, alg, &["signature"])?,
                self.secrets.store("public_key", alg, public)?,
                hex(&Sha256::digest(public)),
            )),
            None => None,
        };
        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let org: Option<Option<String>> =
            t.tx.exec_first(
                format!(
                    "SELECT org_id FROM {k}.counterparties WHERE counterparty_id = ? FOR UPDATE"
                ),
                (&req.counterparty_id,),
            )
            .map_err(dbe)?;
        let org = org.ok_or(ProvisioningError::NotFound("counterparty"))?;
        let mut ev = Event::new("counterparty_key_imported");
        ev.org_id = org.as_deref();
        ev.key_label = Some(&req.key_label);
        ev.key_version = Some(req.key_version);
        ev.target_table = Some("counterparties");
        ev.target_id = Some(&req.counterparty_id);
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        if let Some((cipher_id, kem_id, pub_ref, fp)) = enc {
            let id = self.uuid()?;
            let params: Vec<mysql::Value> = vec![
                id.as_str().into(),
                org.as_deref().into(),
                req.key_label.as_str().into(),
                req.key_version.into(),
                req.counterparty_id.as_str().into(),
                cipher_id.into(),
                kem_id.into(),
                provider.as_str().into(),
                pub_ref.into(),
                fp.into(),
                now.as_str().into(),
                epoch.into(),
                actor.actor_id.as_str().into(),
            ];
            t.tx
                .exec_drop(
                    format!(
                        "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, key_owner, counterparty_id, \
                         encryption_algorithm_id, kem_algorithm_id, secret_store_provider, public_key_ref, public_key_fingerprint, \
                         created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, 'counterparty', ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    params,
                )
                .map_err(dbe)?;
            self.snapshot(
                &mut t,
                "message_encryption_keys",
                &id,
                "insert",
                &audit_id,
                actor,
            )?;
        }
        if let Some((alg_id, pub_ref, fp)) = sig {
            let id = self.uuid()?;
            let params: Vec<mysql::Value> = vec![
                id.as_str().into(),
                org.as_deref().into(),
                req.key_label.as_str().into(),
                req.key_version.into(),
                req.counterparty_id.as_str().into(),
                alg_id.into(),
                provider.as_str().into(),
                pub_ref.into(),
                fp.into(),
                now.as_str().into(),
                epoch.into(),
                actor.actor_id.as_str().into(),
            ];
            t.tx
                .exec_drop(
                    format!(
                        "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, key_owner, \
                         counterparty_id, ds_algorithm_id, secret_store_provider, verification_key_ref, public_key_fingerprint, \
                         created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, 'counterparty', ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    params,
                )
                .map_err(dbe)?;
            self.snapshot(
                &mut t,
                "message_digital_signature_keys",
                &id,
                "insert",
                &audit_id,
                actor,
            )?;
        }
        t.tx.commit().map_err(dbe)
    }

    // ------------------------------------------------------------------------- policies

    /// Inserts or updates a field policy.
    pub fn upsert_field_policy(
        &self,
        p: &FieldPolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        validate_key_label(&p.key_label).map_err(|_| ProvisioningError::Invalid("key_label"))?;
        let compound = if p.compound_columns.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&p.compound_columns)
                    .map_err(|_| ProvisioningError::Invalid("compound_columns"))?,
            )
        };
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let existing: Option<String> = t
            .tx
            .exec_first(
                format!("SELECT field_policy_id FROM {k}.field_crypto_policies WHERE service_name = ? AND table_name = ? AND column_name = ? FOR UPDATE"),
                (&p.service_name, &p.table_name, &p.column_name),
            )
            .map_err(dbe)?;
        let id = match &existing {
            Some(id) => id.clone(),
            None => self.uuid()?,
        };
        let mut ev = Event::new("field_policy_changed");
        ev.key_label = Some(&p.key_label);
        ev.target_table = Some("field_crypto_policies");
        ev.target_id = Some(&id);
        ev.new_value = Some(&p.classification);
        ev.details = serde_json::json!({
            "service_name": p.service_name, "table_name": p.table_name, "column_name": p.column_name,
            "blind_index_mode": p.blind_index_mode, "data_subject_scope": p.data_subject_scope, "active": p.active,
        });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let scope = if p.data_subject_scope {
            "data_subject"
        } else {
            "purpose"
        };
        let status = if p.active { "active" } else { "retired" };
        let (sql, change) = if existing.is_some() {
            (
                format!(
                    "UPDATE {k}.field_crypto_policies SET classification = ?, key_label = ?, key_scope = ?, blind_index_mode = ?, \
                     compound_bi_columns_json = ?, normalization_rule = ?, status = ?, record_version = record_version + 1, \
                     last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE field_policy_id = ?"
                ),
                "update",
            )
        } else {
            (
                format!(
                    "INSERT INTO {k}.field_crypto_policies (classification, key_label, key_scope, blind_index_mode, compound_bi_columns_json, \
                     normalization_rule, status, created_datetime, created_datetime_epoch, created_by_sm_memb_id, field_policy_id, \
                     service_name, table_name, column_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                "insert",
            )
        };
        let mut params: Vec<mysql::Value> = vec![
            p.classification.as_str().into(),
            p.key_label.as_str().into(),
            scope.into(),
            p.blind_index_mode.as_str().into(),
            compound.into(),
            p.normalization_rule.as_deref().into(),
            status.into(),
            now.into(),
            epoch.into(),
            actor.actor_id.as_str().into(),
            id.as_str().into(),
        ];
        if existing.is_none() {
            params.extend([
                p.service_name.as_str().into(),
                p.table_name.as_str().into(),
                p.column_name.as_str().into(),
            ]);
        }
        t.tx.exec_drop(sql, params).map_err(dbe)?;
        self.snapshot(
            &mut t,
            "field_crypto_policies",
            &id,
            change,
            &audit_id,
            actor,
        )?;
        t.tx.commit().map_err(dbe)
    }

    /// Inserts or updates a wire channel policy.
    pub fn upsert_wire_channel_policy(
        &self,
        p: &WirePolicySpec,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        opt_uuid(p.org_id.as_deref(), "org_id")?;
        opt_uuid(p.counterparty_id.as_deref(), "counterparty_id")?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let existing: Option<String> = t
            .tx
            .exec_first(
                format!("SELECT wire_policy_id FROM {k}.wire_channel_policies WHERE org_id <=> ? AND counterparty_id <=> ? AND channel = ? FOR UPDATE"),
                (p.org_id.as_deref(), p.counterparty_id.as_deref(), &p.channel),
            )
            .map_err(dbe)?;
        let id = match &existing {
            Some(id) => id.clone(),
            None => self.uuid()?,
        };
        let mut ev = Event::new("wire_policy_changed");
        ev.org_id = p.org_id.as_deref();
        ev.target_table = Some("wire_channel_policies");
        ev.target_id = Some(&id);
        ev.new_value = Some(&p.direction);
        ev.details = serde_json::json!({
            "channel": p.channel, "counterparty_id": p.counterparty_id, "signer_key_label": p.signer_key_label,
            "recipient_key_label": p.recipient_key_label, "replay_window_seconds": p.replay_window_seconds, "enabled": p.enabled,
        });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let mut params: Vec<mysql::Value> = vec![
            p.direction.as_str().into(),
            p.signer_key_label.as_str().into(),
            p.recipient_key_label.as_str().into(),
            p.replay_window_seconds.into(),
            p.enabled.into(),
            now.into(),
            epoch.into(),
            actor.actor_id.as_str().into(),
            id.as_str().into(),
        ];
        let (sql, change) = if existing.is_some() {
            (
                format!(
                    "UPDATE {k}.wire_channel_policies SET direction = ?, signer_key_label = ?, recipient_key_label = ?, \
                     replay_window_seconds = ?, enabled = ?, record_version = record_version + 1, last_updated_datetime = ?, \
                     last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE wire_policy_id = ?"
                ),
                "update",
            )
        } else {
            params.extend([
                p.org_id.as_deref().into(),
                p.counterparty_id.as_deref().into(),
                p.channel.as_str().into(),
            ]);
            (
                format!(
                    "INSERT INTO {k}.wire_channel_policies (direction, signer_key_label, recipient_key_label, replay_window_seconds, \
                     enabled, created_datetime, created_datetime_epoch, created_by_sm_memb_id, wire_policy_id, org_id, counterparty_id, \
                     channel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                "insert",
            )
        };
        t.tx.exec_drop(sql, params).map_err(dbe)?;
        self.snapshot(
            &mut t,
            "wire_channel_policies",
            &id,
            change,
            &audit_id,
            actor,
        )?;
        t.tx.commit().map_err(dbe)
    }

    // ------------------------------------------------------------------------- rotation jobs

    /// Plans a rotation from `from_version` to `to_version` (both must exist; the target must be
    /// active). Returns the `rotation_job_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_rotation(
        &self,
        org_id: Option<&str>,
        key_label: &str,
        from_version: u32,
        to_version: u32,
        source_replica_ref: &str,
        target_database_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        Self::check_actor(actor)?;
        if to_version <= from_version
            || source_replica_ref.trim().is_empty()
            || target_database_ref.trim().is_empty()
        {
            return Err(ProvisioningError::Invalid("versions or references"));
        }
        let id = self.uuid()?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let target = Binding {
            org_id: org_id.map(Into::into),
            key_label: key_label.into(),
            key_version: to_version,
        };
        let from = Binding {
            key_version: from_version,
            ..target.clone()
        };
        if self.lock_status(&mut t, &target)? != "active" {
            return Err(ProvisioningError::Transition(
                "the target version must be active",
            ));
        }
        self.lock_status(&mut t, &from)?;
        let mut ev = Event::new("rotation_planned");
        ev.org_id = org_id;
        ev.key_label = Some(key_label);
        ev.key_version = Some(to_version);
        ev.target_table = Some("rotation_jobs");
        ev.target_id = Some(&id);
        ev.new_value = Some("planned");
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            org_id.into(),
            key_label.into(),
            from_version.into(),
            to_version.into(),
            source_replica_ref.into(),
            target_database_ref.into(),
            actor.actor_id.as_str().into(),
            now.into(),
            epoch.into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {}.rotation_jobs (rotation_job_id, org_id, key_label, from_key_version, to_key_version, \
                     source_replica_ref, target_database_ref, triggered_by_sm_memb_id, created_datetime, created_datetime_epoch) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                params,
            )
            .map_err(dbe)?;
        self.snapshot(&mut t, "rotation_jobs", &id, "insert", &audit_id, actor)?;
        t.tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// Moves a rotation job between states, enforcing the allowed order; returns the job's
    /// (org, label, from, to, triggered_by).
    fn move_job(
        &self,
        t: &mut Tx<'_>,
        job_id: &str,
        from_states: &[&str],
        to: &str,
        actor: &ActorContext,
        approve: bool,
    ) -> ProvisioningResult<(Option<String>, String, u32, u32)> {
        let k = self.k.clone();
        let row: Option<(Option<String>, String, u32, u32, String, String)> = t
            .tx
            .exec_first(
                format!(
                    "SELECT org_id, key_label, from_key_version, to_key_version, state, triggered_by_sm_memb_id \
                     FROM {k}.rotation_jobs WHERE rotation_job_id = ? FOR UPDATE"
                ),
                (job_id,),
            )
            .map_err(dbe)?;
        let (org, label, from_v, to_v, state, triggered_by) =
            row.ok_or(ProvisioningError::NotFound("rotation job"))?;
        check_rotation_step(&state, from_states, approve, &triggered_by, actor)?;
        let mut ev = Event::new("rotation_state_changed");
        ev.org_id = org.as_deref();
        ev.key_label = Some(&label);
        ev.key_version = Some(to_v);
        ev.target_table = Some("rotation_jobs");
        ev.target_id = Some(job_id);
        ev.old_value = Some(&state);
        ev.new_value = Some(to);
        let audit_id = self.audit(t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let approver = if approve {
            Some(actor.actor_id.as_str())
        } else {
            None
        };
        let started = (to == "running").then(|| now.clone());
        let finished = matches!(to, "cut_over" | "failed" | "cancelled").then(|| now.clone());
        t.tx
            .exec_drop(
                format!(
                    "UPDATE {k}.rotation_jobs SET state = ?, approved_by_sm_memb_id = COALESCE(?, approved_by_sm_memb_id), \
                     started_datetime = COALESCE(?, started_datetime), finished_datetime = COALESCE(?, finished_datetime), \
                     record_version = record_version + 1, last_updated_datetime = ?, last_updated_datetime_epoch = ? \
                     WHERE rotation_job_id = ?"
                ),
                (to, approver, started, finished, &now, epoch, job_id),
            )
            .map_err(dbe)?;
        self.snapshot(t, "rotation_jobs", job_id, "update", &audit_id, actor)?;
        Ok((org, label, from_v, to_v))
    }

    fn job_step(
        &self,
        job_id: &str,
        from_states: &[&str],
        to: &str,
        actor: &ActorContext,
        approve: bool,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        self.move_job(&mut t, job_id, from_states, to, actor, approve)?;
        t.tx.commit().map_err(dbe)
    }

    /// Approves a planned rotation. The approver must differ from the person who planned it.
    pub fn approve_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        self.job_step(job_id, &["planned"], "approved", actor, true)
    }

    /// Marks an approved rotation as running (the re-encryption from replica to target starts).
    pub fn start_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        self.job_step(job_id, &["approved"], "running", actor, false)
    }

    /// Cancels a rotation that has not been cut over.
    pub fn cancel_rotation(&self, job_id: &str, actor: &ActorContext) -> ProvisioningResult<()> {
        self.job_step(job_id, &ROTATION_CANCELLABLE, "cancelled", actor, false)
    }

    /// Records one validation check (never plaintext in `details`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_validation(
        &self,
        job_id: &str,
        check_type: &str,
        table_name: Option<&str>,
        expected: Option<&str>,
        actual: Option<&str>,
        passed: bool,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let state: Option<String> =
            t.tx.exec_first(
                format!(
                    "SELECT state FROM {}.rotation_jobs WHERE rotation_job_id = ? FOR UPDATE",
                    self.k
                ),
                (job_id,),
            )
            .map_err(dbe)?;
        match state.as_deref() {
            Some("running") => {
                self.move_job(&mut t, job_id, &["running"], "validating", actor, false)?;
            }
            Some("validating") => {}
            Some(_) => {
                return Err(ProvisioningError::Transition(
                    "validation is recorded while running or validating",
                ));
            }
            None => return Err(ProvisioningError::NotFound("rotation job")),
        }
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            job_id.into(),
            check_type.into(),
            table_name.into(),
            expected.into(),
            actual.into(),
            passed.into(),
            time::datetime(t.now_ms).into(),
            actor.actor_id.as_str().into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {}.rotation_validation_results (validation_result_id, rotation_job_id, check_type, table_name, \
                     expected_value, actual_value, passed, checked_datetime, checked_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                params,
            )
            .map_err(dbe)?;
        t.tx.commit().map_err(dbe)
    }

    /// Records every check of a validation report (`ValidationReport::checks`) for one table.
    pub fn record_checks(
        &self,
        job_id: &str,
        table_name: &str,
        checks: &[ValidationCheck],
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        for c in checks {
            self.record_validation(
                job_id,
                c.check_type,
                Some(table_name),
                Some(&c.expected),
                Some(&c.actual),
                c.passed,
                actor,
            )?;
        }
        Ok(())
    }

    /// Concludes validation: `ready_for_cutover` if at least one check was recorded and all
    /// passed, otherwise `failed`. Returns whether the job is ready.
    pub fn complete_validation(
        &self,
        job_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<bool> {
        Self::check_actor(actor)?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let counts: Option<(u64, Option<u64>)> = t
            .tx
            .exec_first(
                format!("SELECT COUNT(*), SUM(passed = 0) FROM {}.rotation_validation_results WHERE rotation_job_id = ?", self.k),
                (job_id,),
            )
            .map_err(dbe)?;
        let (total, failed) = counts.unwrap_or((0, None));
        let ready = total > 0 && failed.unwrap_or(0) == 0;
        self.move_job(
            &mut t,
            job_id,
            &["validating"],
            if ready { "ready_for_cutover" } else { "failed" },
            actor,
            false,
        )?;
        t.tx.commit().map_err(dbe)?;
        Ok(ready)
    }

    /// Cuts over after validation passed: the job becomes `cut_over` and the old version
    /// `disabled`, in one transaction.
    pub fn cut_over(
        &self,
        job_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let (org, label, from_v, _) = self.move_job(
            &mut t,
            job_id,
            &["ready_for_cutover"],
            "cut_over",
            actor,
            false,
        )?;
        let old = Binding {
            org_id: org,
            key_label: label,
            key_version: from_v,
        };
        let status = self.lock_status(&mut t, &old)?;
        if status == "verify_decrypt_only" {
            self.set_status(&mut t, &old, &status, "disabled", reason, actor)?;
        }
        t.tx.commit().map_err(dbe)
    }

    // ------------------------------------------------------------------------- policy

    /// Assigns a profile (policy administration role). Assignments are append-only; for a subject,
    /// the assignments sharing the latest `effective_from` on or before a date form the active set.
    pub fn assign_profile(
        &self,
        subject: &AssignmentSubject,
        profile_name: &str,
        effective_from: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        Self::check_actor(actor)?;
        if minus_months(effective_from, 0).is_none() {
            return Err(ProvisioningError::Invalid("effective_from (YYYY-MM-DD)"));
        }
        let (subject_type, org, cp) = subject.columns()?;
        let id = self.uuid()?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let profile_id: Option<String> = t
            .tx
            .exec_first(format!("SELECT profile_id FROM {k}.crypto_policy_profiles WHERE profile_name = ? AND status = 'active'"), (profile_name,))
            .map_err(dbe)?;
        let profile_id = profile_id.ok_or(ProvisioningError::NotFound("active profile"))?;
        let mut ev = Event::new("profile_assigned");
        ev.org_id = org;
        ev.target_table = Some("crypto_policy_profile_assignments");
        ev.target_id = Some(&id);
        ev.new_value = Some(profile_name);
        ev.details =
            serde_json::json!({ "subject_type": subject_type, "effective_from": effective_from });
        self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            profile_id.into(),
            subject_type.into(),
            org.into(),
            cp.into(),
            format!("{effective_from} 00:00:00.000000").into(),
            now.into(),
            epoch.into(),
            actor.actor_id.as_str().into(),
        ];
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {k}.crypto_policy_profile_assignments (assignment_id, profile_id, subject_type, org_id, \
                     counterparty_id, effective_from, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                params,
            )
            .map_err(dbe)?;
        t.tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// The latest inventory observation per node, service, and provider within the window.
    fn provider_uses(
        &self,
        conn: &mut crate::PooledConn,
        as_of: &str,
    ) -> ProvisioningResult<Vec<ProviderUse>> {
        let k = &self.k;
        type Row = (
            String,
            String,
            String,
            String,
            String,
            bool,
            Option<String>,
            String,
        );
        let rows: Vec<Row> = conn
            .exec(
                format!(
                    "SELECT i.service_name, i.node_id, i.provider_name, i.provider_version, i.backend, i.validated_module, \
                     i.cmvp_certificate, CAST(i.algorithms_json AS CHAR) FROM {k}.crypto_provider_inventory i \
                     JOIN (SELECT node_id, service_name, provider_name, MAX(observed_datetime_epoch) AS latest \
                           FROM {k}.crypto_provider_inventory \
                           WHERE observed_datetime >= DATE_SUB(CAST(? AS DATE), INTERVAL ? DAY) \
                           AND observed_datetime < DATE_ADD(CAST(? AS DATE), INTERVAL 1 DAY) \
                           GROUP BY node_id, service_name, provider_name) l \
                     ON l.node_id = i.node_id AND l.service_name = i.service_name AND l.provider_name = i.provider_name \
                     AND l.latest = i.observed_datetime_epoch \
                     ORDER BY i.service_name, i.node_id, i.provider_name"
                ),
                (as_of, self.config.inventory_window_days, as_of),
            )
            .map_err(dbe)?;
        rows.into_iter()
            .map(
                |(
                    service_name,
                    node_id,
                    provider_name,
                    provider_version,
                    backend,
                    validated,
                    cmvp,
                    json,
                )| {
                    let algorithms = ProviderObservation::parse_algorithms_json(&json).ok_or(
                        ProvisioningError::Store(StoreError::data("inventory algorithms_json")),
                    )?;
                    Ok(ProviderUse {
                        service_name,
                        node_id,
                        observation: ProviderObservation {
                            provider_name,
                            provider_version,
                            backend: if backend == "native" {
                                Backend::Native
                            } else {
                                Backend::Core
                            },
                            validated_module: validated,
                            cmvp_certificate: cmvp,
                            algorithms,
                        },
                    })
                },
            )
            .collect()
    }

    /// Evaluates every active key version against its tenant's assigned profiles on `as_of`
    /// (`YYYY-MM-DD`), detects rows changed outside the library, adds validated-module findings
    /// from the provider inventory (Section 6.2), and records new findings as `proposed`
    /// transition actions (with history and one audit event). Findings matching an open action
    /// are not repeated. Open actions about a key version that a rotation has since cut over
    /// become `done` ("cut over to version N"), each with its own audit event. Never changes
    /// keys. Runs under the policy administration role.
    pub fn evaluate_policy(
        &self,
        as_of: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<EvaluationReport> {
        Self::check_actor(actor)?;
        if minus_months(as_of, 0).is_none() {
            return Err(ProvisioningError::Invalid("as_of (YYYY-MM-DD)"));
        }
        let k = self.k.clone();
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let snapshot = crate::policy::load_snapshot(&mut conn, &k)?;

        // Active key versions and their algorithms.
        let mut uses: BTreeMap<(Option<String>, String, u32), Vec<String>> = BTreeMap::new();
        let enc: Vec<EncUseRow> = conn
            .exec(
                format!(
                    "SELECT e.org_id, e.key_label, e.key_version, ea.algorithm_name, ka.algorithm_name, e.subject_kek_ref IS NOT NULL \
                     FROM {k}.message_encryption_keys e JOIN {k}.crypto_algorithm_registry ea ON ea.algorithm_id = e.encryption_algorithm_id \
                     LEFT JOIN {k}.crypto_algorithm_registry ka ON ka.algorithm_id = e.kem_algorithm_id \
                     WHERE e.key_owner = 'self' AND e.is_active_status = 'active'"
                ),
                (),
            )
            .map_err(dbe)?;
        for (org, label, version, cipher, kem, kek) in enc {
            let algs = uses.entry((org, label, version)).or_default();
            algs.push(cipher);
            algs.extend(kem);
            if kek {
                algs.push("AES-256-KW".into());
            }
        }
        for (table, column, owner) in [
            (
                "message_digital_signature_keys",
                "ds_algorithm_id",
                " AND t.key_owner = 'self'",
            ),
            ("message_blind_index_keys", "blind_index_algorithm_id", ""),
        ] {
            let rows: Vec<(Option<String>, String, u32, String)> = conn
                .exec(
                    format!(
                        "SELECT t.org_id, t.key_label, t.key_version, a.algorithm_name FROM {k}.{table} t \
                         JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = t.{column} WHERE t.is_active_status = 'active'{owner}"
                    ),
                    (),
                )
                .map_err(dbe)?;
            for (org, label, version, alg) in rows {
                uses.entry((org, label, version)).or_default().push(alg);
            }
        }
        let mut by_org: BTreeMap<Option<String>, Vec<KeyVersionUse>> = BTreeMap::new();
        for ((org_id, key_label, key_version), algorithms) in uses {
            by_org
                .entry(org_id.clone())
                .or_default()
                .push(KeyVersionUse {
                    org_id,
                    key_label,
                    key_version,
                    algorithms,
                });
        }

        let mut report = EvaluationReport::default();
        let uses = self.provider_uses(&mut conn, as_of)?;
        report.inventory_observations = u64::try_from(uses.len()).unwrap_or(u64::MAX);
        let mut findings: Vec<Finding> = Vec::new();
        for (org, keys) in &by_org {
            let ids = crate::policy::assigned_profiles(&mut conn, &k, org.as_deref(), as_of)?;
            let profiles: Vec<_> = ids
                .iter()
                .filter_map(|id| snapshot.profile_by_id(id))
                .collect();
            if profiles.is_empty() {
                report.unassigned_orgs = report.unassigned_orgs.saturating_add(1);
                continue;
            }
            for mut f in snapshot.evaluate(&profiles, as_of, keys) {
                if f.org_id.is_none() {
                    f.org_id = org.clone();
                }
                findings.push(f);
            }
            // Deployment findings concern a service, not a tenant (no org_id); key findings carry
            // the key's tenant.
            findings.extend(snapshot.evaluate_modules(&profiles, &uses, keys));
        }

        // Rows changed outside the library, recorded against the default profile.
        let default_profile = crate::policy::assigned_profiles(&mut conn, &k, None, as_of)?
            .into_iter()
            .find_map(|id| snapshot.profile_by_id(&id).cloned());
        for (table, sql) in &self.out_of_band {
            let ids: Vec<String> = conn.exec(sql, ()).map_err(dbe)?;
            report.out_of_band = report
                .out_of_band
                .saturating_add(u64::try_from(ids.len()).unwrap_or(u64::MAX));
            if let Some(profile) = &default_profile {
                for id in ids {
                    findings.push(out_of_band_finding(profile, table, &id));
                }
            }
        }

        dedupe_findings(&mut findings);

        let mut t = self.open(&mut conn)?;
        let mut ev = Event::new("policy_evaluated");
        ev.new_value = Some(as_of);
        ev.details = serde_json::json!({ "findings": findings.len() });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        let clip = |s: &str| clip(s, 2000);
        for f in findings {
            let Some(profile_id) = f.profile_id.clone() else {
                continue;
            };
            let description = clip(&f.description);
            let open: Option<String> = t
                .tx
                .exec_first(
                    format!(
                        "SELECT action_id FROM {k}.crypto_transition_actions WHERE profile_id = ? AND org_id <=> ? AND finding_type = ? \
                         AND description = ? AND state IN ('proposed', 'approved', 'in_progress') LIMIT 1"
                    ),
                    (&profile_id, f.org_id.as_deref(), f.finding_type.as_str(), &description),
                )
                .map_err(dbe)?;
            if open.is_some() {
                report.already_open = report.already_open.saturating_add(1);
                continue;
            }
            let id = self.uuid()?;
            let params: Vec<mysql::Value> = vec![
                id.as_str().into(),
                profile_id.into(),
                f.org_id.as_deref().into(),
                f.key_label.as_deref().into(),
                f.key_version.into(),
                f.finding_type.as_str().into(),
                f.severity.as_str().into(),
                f.publication_id.as_deref().into(),
                f.rule_id.as_deref().into(),
                f.milestone
                    .as_deref()
                    .filter(|m| is_canonical_uuid(m))
                    .into(),
                f.requirement
                    .as_deref()
                    .filter(|q| is_canonical_uuid(q))
                    .into(),
                description.into(),
                f.proposed_change.as_deref().map(clip).into(),
                f.external_due_date.into(),
                f.internal_due_date.into(),
                now.as_str().into(),
                epoch.into(),
                actor.actor_id.as_str().into(),
            ];
            t.tx
                .exec_drop(
                    format!(
                        "INSERT INTO {k}.crypto_transition_actions (action_id, profile_id, org_id, key_label, key_version, finding_type, \
                         severity, publication_id, rule_id, milestone_id, requirement_id, description, proposed_change, external_due_date, \
                         internal_due_date, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    params,
                )
                .map_err(dbe)?;
            self.snapshot(
                &mut t,
                "crypto_transition_actions",
                &id,
                "insert",
                &audit_id,
                actor,
            )?;
            report.proposed = report.proposed.saturating_add(1);
        }
        // A finished rotation is what an open action about its old key version asks for. The
        // provisioning role that cuts over cannot change actions, so they are closed here.
        let rows: Vec<(String, Option<String>, String, Option<u32>)> = t
            .tx
            .exec(
                format!(
                    "SELECT a.action_id, a.org_id, CAST(a.state AS CHAR), (SELECT MAX(j.to_key_version) FROM {k}.rotation_jobs j \
                     WHERE j.org_id <=> a.org_id AND j.key_label = a.key_label AND j.from_key_version = a.key_version \
                     AND j.state = 'cut_over') FROM {k}.crypto_transition_actions a \
                     WHERE a.state IN ('proposed', 'approved', 'in_progress') AND a.key_version IS NOT NULL \
                     ORDER BY a.action_id FOR UPDATE"
                ),
                (),
            )
            .map_err(dbe)?;
        for (id, org, from, to) in rows {
            let Some(to) = to else {
                continue;
            };
            let reason = format!("cut over to version {to}");
            self.move_action(&mut t, &id, org.as_deref(), &from, "done", &reason, actor)?;
            report.closed = report.closed.saturating_add(1);
        }
        t.tx.commit().map_err(dbe)?;
        Ok(report)
    }

    /// Moves a transition action through its workflow: `proposed -> approved | dismissed`,
    /// `approved -> in_progress | done | dismissed`, `in_progress -> done | dismissed`. Runs
    /// under the policy administration role; the database refuses the provisioning role
    /// (`store_refused`).
    pub fn set_action_state(
        &self,
        action_id: &str,
        state: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        Self::check_actor(actor)?;
        if reason.trim().is_empty() {
            return Err(ProvisioningError::Invalid("reason"));
        }
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let k = self.k.clone();
        let row: Option<(String, Option<String>)> = t
            .tx
            .exec_first(format!("SELECT state, org_id FROM {k}.crypto_transition_actions WHERE action_id = ? FOR UPDATE"), (action_id,))
            .map_err(dbe)?;
        let (from, org) = row.ok_or(ProvisioningError::NotFound("transition action"))?;
        check_action_state_change(&from, state)?;
        self.move_action(
            &mut t,
            action_id,
            org.as_deref(),
            &from,
            state,
            reason,
            actor,
        )?;
        t.tx.commit().map_err(dbe)
    }

    /// Records a state change of a locked transition action, with its audit event and history.
    #[allow(clippy::too_many_arguments)]
    fn move_action(
        &self,
        t: &mut Tx<'_>,
        action_id: &str,
        org: Option<&str>,
        from: &str,
        state: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let k = self.k.clone();
        let mut ev = Event::new("transition_action_state_changed");
        ev.org_id = org;
        ev.target_table = Some("crypto_transition_actions");
        ev.target_id = Some(action_id);
        ev.old_value = Some(from);
        ev.new_value = Some(state);
        ev.details = serde_json::json!({ "reason": reason });
        let audit_id = self.audit(t, actor, ev)?;
        let (now, epoch) = (
            time::datetime(t.now_ms),
            i64::try_from(t.now_ms).unwrap_or(i64::MAX),
        );
        t.tx
            .exec_drop(
                format!(
                    "UPDATE {k}.crypto_transition_actions SET state = ?, state_reason = ?, record_version = record_version + 1, \
                     last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE action_id = ?"
                ),
                (state, reason, now, epoch, &actor.actor_id, action_id),
            )
            .map_err(dbe)?;
        self.snapshot(
            t,
            "crypto_transition_actions",
            action_id,
            "update",
            &audit_id,
            actor,
        )
    }

    /// Transition actions, oldest first, at most `filter.limit`; page with `filter.after`.
    /// Reads only; the provisioning and policy administration roles can run it.
    pub fn list_actions(&self, filter: &ActionFilter) -> ProvisioningResult<Vec<TransitionAction>> {
        let states = filter.checked_states()?;
        let k = &self.k;
        let marks = vec!["?"; states.len()].join(", ");
        let mut params: Vec<mysql::Value> = states.iter().map(|s| (*s).into()).collect();
        params.extend([
            filter.org_id.clone().into(),
            filter.org_id.clone().into(),
            filter.key_label.clone().into(),
            filter.key_label.clone().into(),
            filter.after.clone().into(),
            filter.after.clone().into(),
            filter.limit.into(),
        ]);
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let rows: Vec<mysql::Row> = conn
            .exec(
                format!(
                    "SELECT action_id, org_id, key_label, key_version, finding_type, severity, description, proposed_change, \
                     DATE_FORMAT(external_due_date, '%Y-%m-%d'), DATE_FORMAT(internal_due_date, '%Y-%m-%d'), \
                     CAST(state AS CHAR), state_reason, DATE_FORMAT(created_datetime, '%Y-%m-%d %H:%i:%s') \
                     FROM {k}.crypto_transition_actions WHERE state IN ({marks}) AND (? IS NULL OR org_id = ?) \
                     AND (? IS NULL OR key_label = ?) AND (? IS NULL OR action_id > ?) ORDER BY action_id LIMIT ?"
                ),
                mysql::Params::Positional(params),
            )
            .map_err(dbe)?;
        rows.into_iter()
            .map(|mut r| {
                Ok(TransitionAction {
                    action_id: take(&mut r, 0)?,
                    org_id: take(&mut r, 1)?,
                    key_label: take(&mut r, 2)?,
                    key_version: take(&mut r, 3)?,
                    finding_type: take(&mut r, 4)?,
                    severity: take(&mut r, 5)?,
                    description: take(&mut r, 6)?,
                    proposed_change: take(&mut r, 7)?,
                    external_due_date: take(&mut r, 8)?,
                    internal_due_date: take(&mut r, 9)?,
                    state: take(&mut r, 10)?,
                    state_reason: take(&mut r, 11)?,
                    created: take(&mut r, 12)?,
                })
            })
            .collect()
    }

    // ------------------------------------------------------------------------- audit chain

    // ------------------------------------------------------------------------- live CBOM

    /// Exports the current state as a CycloneDX 1.6 CBOM (Blueprint Section 4.3): every key
    /// version in every status, and the provider inventory of the last
    /// `inventory_window_days`. Reads only; never returns key material or secret-store
    /// references. The provisioning and policy administration roles can run it.
    pub fn export_cbom(&self, options: CbomOptions) -> ProvisioningResult<String> {
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let timestamp: String = conn
            .exec_first(
                "SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ')",
                (),
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::Store(StoreError::unavailable(
                "server time",
            )))?;
        // One statement, so the document shows one consistent state of the keys.
        let rows: Vec<CbomRow> = conn
            .exec(
                format!(
                    "SELECT 'encryption' AS purpose, e.org_id, e.key_owner = 'counterparty' AS partner, e.key_label, e.key_version, \
                     COALESCE(ka.algorithm_name, ea.algorithm_name) AS own, \
                     CASE WHEN ka.algorithm_name IS NULL THEN NULL ELSE ea.algorithm_name END AS other, \
                     e.is_active_status, DATE_FORMAT(e.created_datetime, '%Y-%m-%dT%H:%i:%sZ') \
                     FROM {k}.message_encryption_keys e \
                     JOIN {k}.crypto_algorithm_registry ea ON ea.algorithm_id = e.encryption_algorithm_id \
                     LEFT JOIN {k}.crypto_algorithm_registry ka ON ka.algorithm_id = e.kem_algorithm_id \
                     UNION ALL SELECT 'subject-key-wrap', w.org_id, FALSE, w.key_label, w.key_version, 'AES-256-KW', NULL, \
                     w.is_active_status, DATE_FORMAT(w.created_datetime, '%Y-%m-%dT%H:%i:%sZ') \
                     FROM {k}.message_encryption_keys w WHERE w.subject_kek_ref IS NOT NULL \
                     UNION ALL SELECT 'authentication', s.org_id, s.key_owner = 'counterparty', s.key_label, s.key_version, \
                     sa.algorithm_name, NULL, s.is_active_status, DATE_FORMAT(s.created_datetime, '%Y-%m-%dT%H:%i:%sZ') \
                     FROM {k}.message_digital_signature_keys s \
                     JOIN {k}.crypto_algorithm_registry sa ON sa.algorithm_id = s.ds_algorithm_id \
                     UNION ALL SELECT 'blind-index', b.org_id, FALSE, b.key_label, b.key_version, \
                     ba.algorithm_name, NULL, b.is_active_status, DATE_FORMAT(b.created_datetime, '%Y-%m-%dT%H:%i:%sZ') \
                     FROM {k}.message_blind_index_keys b \
                     JOIN {k}.crypto_algorithm_registry ba ON ba.algorithm_id = b.blind_index_algorithm_id"
                ),
                (),
            )
            .map_err(dbe)?;
        let keys = rows
            .into_iter()
            .map(
                |(
                    purpose,
                    org_id,
                    counterparty,
                    key_label,
                    key_version,
                    own,
                    other,
                    status,
                    created,
                )| {
                    Ok(CbomKey {
                        purpose: CbomPurpose::parse(&purpose).ok_or(ProvisioningError::Store(
                            StoreError::data("unknown key purpose"),
                        ))?,
                        org_id,
                        counterparty,
                        key_label,
                        key_version,
                        algorithms: std::iter::once(own).chain(other).collect(),
                        status,
                        created,
                    })
                },
            )
            .collect::<ProvisioningResult<Vec<_>>>()?;
        let today = timestamp.get(..10).unwrap_or_default();
        let providers = self.provider_uses(&mut conn, today)?;
        Ok(to_cyclonedx(
            &CbomInput {
                serial_uuid: self.uuid()?,
                timestamp,
                keys,
                providers,
            },
            options,
        ))
    }

    /// Writes a signed checkpoint of the audit chain (contracts Section 4.5; policy administration
    /// role). The head is read under the chain lock, so the count, hash, and last event belong
    /// together; no audit event is appended. Copy the result (`to_json`) outside the database.
    pub fn write_checkpoint(
        &self,
        signer: &dyn CheckpointSigner,
    ) -> ProvisioningResult<AuditCheckpoint> {
        let k = self.k.clone();
        let checkpoint_id = self.uuid()?;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut t = self.open(&mut conn)?;
        let last: Option<Option<String>> =
            t.tx.exec_first(
                format!(
                    "SELECT last_audit_event_id FROM {k}.audit_chain_head WHERE chain_name = ?"
                ),
                (CHAIN,),
            )
            .map_err(dbe)?;
        let count: Option<u64> =
            t.tx.exec_first(
                format!("SELECT COUNT(*) FROM {k}.key_lifecycle_audit_log"),
                (),
            )
            .map_err(dbe)?;
        let cp = sign_checkpoint(
            signer,
            CheckpointHead {
                checkpoint_id,
                event_count: count
                    .ok_or(ProvisioningError::Store(StoreError::data("event count")))?,
                last_row_hash: t.prev_hash,
                last_audit_event_id: last.flatten(),
                created_epoch_ms: t.now_ms,
            },
        )?;
        t.tx
            .exec_drop(
                format!(
                    "INSERT INTO {k}.audit_checkpoints (checkpoint_id, chain_name, event_count, last_row_hash, \
                     last_audit_event_id, created_epoch_ms, signature_algorithm, signer_key_id, signature, created_datetime) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                Vec::<mysql::Value>::from([
                    cp.checkpoint_id.clone().into(),
                    cp.chain_name.clone().into(),
                    cp.event_count.into(),
                    hex(&cp.last_row_hash).into(),
                    cp.last_audit_event_id.clone().into(),
                    cp.created_epoch_ms.into(),
                    cp.signature_algorithm.clone().into(),
                    cp.signer_key_id.clone().into(),
                    STANDARD.encode(&cp.signature).into(),
                    time::datetime(t.now_ms).into(),
                ]),
            )
            .map_err(dbe)?;
        t.tx.commit().map_err(dbe)?;
        Ok(cp)
    }

    /// The checkpoints stored in `audit_checkpoints`, oldest first. Verify against the external
    /// copies too: a row can be deleted by someone with database write access.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        type Row = (
            String,
            String,
            u64,
            String,
            Option<String>,
            u64,
            String,
            String,
            String,
        );
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let rows: Vec<Row> = conn
            .exec(
                format!(
                    "SELECT checkpoint_id, chain_name, event_count, last_row_hash, last_audit_event_id, created_epoch_ms, \
                     signature_algorithm, signer_key_id, signature FROM {k}.audit_checkpoints WHERE chain_name = ? \
                     ORDER BY event_count, created_epoch_ms"
                ),
                (CHAIN,),
            )
            .map_err(dbe)?;
        rows.into_iter()
            .map(|r| {
                Ok(AuditCheckpoint {
                    checkpoint_id: r.0,
                    chain_name: r.1,
                    event_count: r.2,
                    last_row_hash: unhex32(&r.3)?,
                    last_audit_event_id: r.4,
                    created_epoch_ms: r.5,
                    signature_algorithm: r.6,
                    signer_key_id: r.7,
                    signature: STANDARD.decode(&r.8).map_err(|_| {
                        ProvisioningError::Store(StoreError::data("checkpoint signature"))
                    })?,
                })
            })
            .collect()
    }

    /// Verifies the whole audit chain from its first event: every `row_hash` is recomputed from
    /// the stored fields, each event links to the previous one, the last event matches the head,
    /// and no event is missing. Returns the number of events.
    /// Checks no checkpoints: see [`MySqlProvisioning::verify_audit_chain_with`].
    pub fn verify_audit_chain(&self) -> ProvisioningResult<u64> {
        self.verify_audit_chain_with(&[], &HashMap::new())
    }

    /// [`MySqlProvisioning::verify_audit_chain`], and checks the chain against signed checkpoints
    /// (contracts Section 4.5): each signature under the trusted public key of its signer (from
    /// configuration, never from the database), and that the chain after each checkpoint's event
    /// count ends at its hash and event. A rebuilt chain, or removed events, fail.
    pub fn verify_audit_chain_with(
        &self,
        checkpoints: &[AuditCheckpoint],
        trusted_keys: &HashMap<String, Vec<u8>>,
    ) -> ProvisioningResult<u64> {
        let tampered = |m: String| ProvisioningError::Store(StoreError::data(m));
        let mut walk =
            CheckpointWalk::new(&self.chain, checkpoints, trusted_keys).map_err(tampered)?;
        type Row = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<u32>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        );
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let head: Option<String> = conn
            .exec_first(
                format!("SELECT last_row_hash FROM {k}.audit_chain_head WHERE chain_name = ?"),
                (CHAIN,),
            )
            .map_err(dbe)?;
        let head = unhex32(&head.ok_or(ProvisioningError::NotFound("audit_chain_head"))?)?;
        let total: Option<u64> = conn
            .exec_first(
                format!("SELECT COUNT(*) FROM {k}.key_lifecycle_audit_log"),
                (),
            )
            .map_err(dbe)?;
        let sql = format!(
            "SELECT audit_event_id, event_type, org_id, key_label, key_version, target_table, target_id, old_value, new_value, \
             request_ref, CAST(details_json AS CHAR), actor_sm_memb_id FROM {k}.key_lifecycle_audit_log WHERE prev_row_hash = ?"
        );
        let mut prev = GENESIS;
        let mut count: u64 = 0;
        loop {
            let row: Option<Row> = conn.exec_first(&sql, (hex(&prev),)).map_err(dbe)?;
            let Some(r) = row else { break };
            let extra: Option<(i64, String)> = conn
                .exec_first(format!("SELECT event_datetime_epoch, row_hash FROM {k}.key_lifecycle_audit_log WHERE audit_event_id = ?"), (&r.0,))
                .map_err(dbe)?;
            let (epoch, stored) = extra.ok_or(ProvisioningError::Store(StoreError::data(
                "audit row vanished",
            )))?;
            // Canonicalize the stored details again, whatever formatting the database applied.
            let details =
                r.10.as_deref()
                    .map(canonical_details_from_str)
                    .transpose()
                    .map_err(|_| {
                        ProvisioningError::Store(StoreError::data(format!(
                            "audit event {} was altered",
                            r.0
                        )))
                    })?;
            let event = AuditEvent {
                audit_event_id: &r.0,
                event_type: &r.1,
                org_id: r.2.as_deref(),
                key_label: r.3.as_deref(),
                key_version: r.4,
                target_table: r.5.as_deref(),
                target_id: r.6.as_deref(),
                old_value: r.7.as_deref(),
                new_value: r.8.as_deref(),
                request_ref: r.9.as_deref(),
                details_json: details.as_deref(),
                actor: &r.11,
                event_datetime_epoch: u64::try_from(epoch)
                    .map_err(|_| ProvisioningError::Store(StoreError::data("epoch")))?,
            };
            let computed = event
                .row_hash(&prev)
                .map_err(|_| ProvisioningError::Store(StoreError::data("audit event encoding")))?;
            if hex(&computed) != stored {
                return Err(ProvisioningError::Store(StoreError::data(format!(
                    "audit event {} was altered",
                    r.0
                ))));
            }
            prev = computed;
            count = count.saturating_add(1);
            walk.at(count, &prev, Some(&r.0)).map_err(tampered)?;
        }
        walk.finish(count).map_err(tampered)?;
        if prev != head {
            return Err(ProvisioningError::Store(StoreError::data(
                "the chain does not end at the recorded head",
            )));
        }
        if Some(count) != total {
            return Err(ProvisioningError::Store(StoreError::data(
                "events outside the chain",
            )));
        }
        Ok(count)
    }
}
