//! Provisioning service (`ICryptoAgilityProvisioning`, contracts Section 2) for PostgreSQL.
//!
//! The same operations, rules, and audit chain as the MySQL service; requests, settings, results,
//! and the transition rules are shared through [`pqc_agility_core::provisioning`]. Runs under a
//! member of `pqca_provisioning` (policy evaluation and profile assignment under
//! `pqca_policy_admin`). Every operation is one transaction that:
//! 1. locks the audit chain head (`SELECT … FOR UPDATE`), which serializes provisioning writers;
//! 2. locks and changes the target rows (incrementing `record_version`);
//! 3. writes a full snapshot of every changed row to its `*_history` table (`INSERT … SELECT`,
//!    column lists read from the catalog at start-up);
//! 4. appends `AUDIT_EVENT:v1` events to `key_lifecycle_audit_log`, linking each `row_hash` to the
//!    previous one, and advances the head.
//!
//! Parameters are passed as text with explicit casts (`$1::text::uuid`, `::timestamp`, `::date`,
//! `::jsonb`), so identifiers and dates cross the port in the same canonical text form as on
//! MySQL; results are read back as text. Key material goes to the secret store before the
//! transaction (secret stores cannot join it); destroyed versions have their material deleted
//! after the status change commits.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use postgres::{GenericClient, Row, Transaction};
use pqc_agility_core::audit::{AuditEvent, GENESIS, canonical_details, canonical_details_from_str};
use pqc_agility_core::cbom::{CbomInput, CbomKey, CbomOptions, CbomPurpose, to_cyclonedx};
use pqc_agility_core::chain::{ProviderChain, ProviderObservation};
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
    AUDIT_CHAIN, AuditEntry, HISTORY_META, ROTATION_CANCELLABLE, TRACKED_TABLES,
    check_action_state_change, check_counterparty_status_change, check_key_status_change,
    check_rotation_step, clip, dedupe_findings, hex, opt_uuid, out_of_band_finding, status_str,
    unhex32,
};
pub use pqc_agility_core::provisioning::{
    ActionFilter, ActorContext, AssignmentSubject, CounterpartyKeyImport, EvaluationReport,
    FieldPolicySpec, KeyVersionRequest, ProvisioningConfig, ProvisioningError, ProvisioningResult,
    TransitionAction, WirePolicySpec,
};
use sha2::{Digest, Sha256};

use crate::policy::dbe;
use crate::{PgPool, col, epoch_ms, ident};

fn text(row: &Row, i: usize) -> ProvisioningResult<String> {
    Ok(col::<String>(row, i)?)
}

fn opt_text(row: &Row, i: usize) -> ProvisioningResult<Option<String>> {
    Ok(col::<Option<String>>(row, i)?)
}

fn u32_col(row: &Row, i: usize) -> ProvisioningResult<u32> {
    u32::try_from(col::<i64>(row, i)?)
        .map_err(|_| ProvisioningError::Store(StoreError::data("value out of range")))
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// A transaction with its audit timestamp and the chain's previous hash.
struct Tx<'c> {
    tx: Transaction<'c>,
    prev_hash: [u8; 32],
    now: SystemTime,
    now_ms: u64,
}

impl Tx<'_> {
    fn epoch(&self) -> i64 {
        i64::try_from(self.now_ms).unwrap_or(i64::MAX)
    }
}

/// The provisioning service.
pub struct PgProvisioning {
    pool: PgPool,
    k: String,
    chain: Arc<ProviderChain>,
    secrets: Arc<dyn SecretKeyWriter>,
    config: ProvisioningConfig,
    /// `INSERT INTO t_history (...) SELECT ... FROM t WHERE pk = $7`, per tracked table.
    snapshots: Vec<(&'static str, String)>,
    /// Rows whose current state differs from their latest history snapshot, per tracked table.
    out_of_band: Vec<(&'static str, String)>,
}

impl std::fmt::Debug for PgProvisioning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgProvisioning")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// `org_id IS NOT DISTINCT FROM $n AND key_label = $n+1 AND key_version = $n+2`.
fn version_match(first: usize) -> String {
    format!(
        "org_id IS NOT DISTINCT FROM ${}::text::uuid AND key_label = ${} AND key_version = ${}::bigint",
        first,
        first.saturating_add(1),
        first.saturating_add(2)
    )
}

impl PgProvisioning {
    /// Connects the service. `pool` must use the provisioning credential (or the policy
    /// administration credential for policy operations); `keys_schema` is normally
    /// `security_keys`.
    pub fn new(
        pool: PgPool,
        keys_schema: &str,
        chain: Arc<ProviderChain>,
        secrets: Arc<dyn SecretKeyWriter>,
        config: ProvisioningConfig,
    ) -> ProvisioningResult<Self> {
        let k = ident(keys_schema)?.to_owned();
        let mut conn = pool.get()?;
        let client = conn.client()?;
        let mut snapshots = Vec::new();
        let mut out_of_band = Vec::new();
        for (table, pk) in TRACKED_TABLES {
            let history = format!("{table}_history");
            let data: Vec<String> = client
                .query(
                    "SELECT column_name::text FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 \
                     ORDER BY ordinal_position",
                    &[&k, &history],
                )
                .map_err(dbe)?
                .iter()
                .map(|r| text(r, 0))
                .collect::<ProvisioningResult<Vec<_>>>()?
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
                .map(|c| format!("h.{c} IS NOT DISTINCT FROM t.{c}"))
                .collect::<Vec<_>>()
                .join(" AND ");
            out_of_band.push((
                table,
                format!(
                    "SELECT t.{pk}::text FROM {k}.{table} t LEFT JOIN {k}.{history} h ON h.{pk} = t.{pk} \
                     AND h.record_version = t.record_version WHERE h.history_id IS NULL OR NOT ({same})"
                ),
            ));
            snapshots.push((
                table,
                format!(
                    "INSERT INTO {k}.{history} ({}, {list}) SELECT $1::text::uuid, $2, $3, $4::bigint, $5::text::uuid, \
                     $6::text::uuid, {list} FROM {k}.{table} WHERE {pk} = $7::text::uuid",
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

    fn now_ms() -> u64 {
        u64::try_from(epoch_ms(SystemTime::now())).unwrap_or(0)
    }

    fn uuid(&self) -> ProvisioningResult<String> {
        self.chain
            .new_uuid_v7(Self::now_ms())
            .ok_or(ProvisioningError::Store(StoreError::unavailable("random")))
    }

    /// Starts a transaction and locks the audit chain head (serializing provisioning writers).
    fn open<'c>(&self, client: &'c mut postgres::Client) -> ProvisioningResult<Tx<'c>> {
        let mut tx = client.transaction().map_err(dbe)?;
        let head = tx
            .query_opt(
                &format!(
                    "SELECT last_row_hash::text FROM {}.audit_chain_head WHERE chain_name = $1 FOR UPDATE",
                    self.k
                ),
                &[&AUDIT_CHAIN],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("audit_chain_head"))?;
        let prev_hash = unhex32(&text(&head, 0)?)?;
        let now = SystemTime::now();
        Ok(Tx {
            tx,
            prev_hash,
            now,
            now_ms: u64::try_from(epoch_ms(now)).unwrap_or(0),
        })
    }

    /// Appends one audit event and returns its identifier.
    fn audit(
        &self,
        t: &mut Tx<'_>,
        actor: &ActorContext,
        e: AuditEntry<'_>,
    ) -> ProvisioningResult<String> {
        let id = self.uuid()?;
        let mut details = match e.details {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        details.insert("correlation_id".into(), actor.correlation_id.clone().into());
        // The hash covers the RFC 8785 canonical form, not the database's reformatted jsonb, so
        // the chain verifies on any database (contracts Section 4.4).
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
        let version = e.key_version.map(i64::from);
        let (now, epoch) = (t.now, t.epoch());
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {}.key_lifecycle_audit_log (audit_event_id, event_type, org_id, key_label, key_version, \
                     target_table, target_id, old_value, new_value, request_ref, details_json, actor_sm_memb_id, \
                     event_datetime, event_datetime_epoch, prev_row_hash, row_hash) \
                     VALUES ($1::text::uuid, $2, $3::text::uuid, $4, $5::bigint, $6, $7::text::uuid, $8, $9, $10, $11::text::jsonb, \
                     $12::text::uuid, $13, $14::bigint, $15::text, $16::text)",
                    self.k
                ),
                &[
                    &id,
                    &e.event_type,
                    &e.org_id,
                    &e.key_label,
                    &version,
                    &e.target_table,
                    &e.target_id,
                    &e.old_value,
                    &e.new_value,
                    &actor.request_ref,
                    &details,
                    &actor.actor_id,
                    &now,
                    &epoch,
                    &hex(&t.prev_hash),
                    &hex(&row_hash),
                ],
            )
            .map_err(dbe)?;
        t.tx
            .execute(
                &format!(
                    "UPDATE {}.audit_chain_head SET last_audit_event_id = $1::text::uuid, last_row_hash = $2::text, \
                     updated_datetime = $3 WHERE chain_name = $4",
                    self.k
                ),
                &[&id, &hex(&row_hash), &now, &AUDIT_CHAIN],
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
        let (now, epoch) = (t.now, t.epoch());
        let n =
            t.tx.execute(
                &sql,
                &[
                    &self.uuid()?,
                    &change,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &audit_event_id,
                    &row_id,
                ],
            )
            .map_err(dbe)?;
        if n != 1 {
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
    /// that is not verify-only.
    fn algorithm_id(
        &self,
        conn: &mut impl GenericClient,
        name: &str,
        types: &[&str],
    ) -> ProvisioningResult<String> {
        let row = conn
            .query_opt(
                &format!(
                    "SELECT algorithm_id::text, algorithm_type, registry_status, selectable_standalone, legacy_verify_only \
                     FROM {}.crypto_algorithm_registry WHERE algorithm_name = $1",
                    self.k
                ),
                &[&name],
            )
            .map_err(dbe)?;
        if let Some(r) = row {
            let ty = text(&r, 1)?;
            if types.contains(&ty.as_str())
                && text(&r, 2)? == "supported"
                && col::<bool>(&r, 3)?
                && !col::<bool>(&r, 4)?
            {
                return text(&r, 0);
            }
        }
        Err(ProvisioningError::Algorithm(name.to_owned()))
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
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let cipher_id = self.algorithm_id(client, &req.encryption_algorithm, &["cipher"])?;
        let kem_id = req
            .kem_algorithm
            .as_deref()
            .map(|a| self.algorithm_id(client, a, &["kem"]))
            .transpose()?;
        let ds_id = self.algorithm_id(client, &req.ds_algorithm, &["signature", "mac"])?;
        let bi_id = req
            .blind_index_algorithm
            .as_deref()
            .map(|a| self.algorithm_id(client, a, &["mac"]))
            .transpose()?;

        if self.config.enforce_policy {
            let days = i64::try_from(Self::now_ms() / 86_400_000).unwrap_or(0);
            let today = pqc_agility_core::retention::add_days("1970-01-01", days)
                .ok_or(ProvisioningError::Store(StoreError::data("date")))?;
            let snapshot = crate::policy::load_snapshot(client, &self.k)?;
            let ids = crate::policy::assigned_profiles(client, &self.k, org, &today)?;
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

        let mut t = self.open(client)?;
        let k = self.k.clone();
        let previous: Option<i64> = col(
            &t.tx
                .query_one(
                    &format!(
                        "SELECT MAX(key_version) FROM {k}.message_encryption_keys WHERE key_owner = 'self' \
                         AND org_id IS NOT DISTINCT FROM $1::text::uuid AND key_label = $2"
                    ),
                    &[&org, &req.key_label],
                )
                .map_err(dbe)?,
            0,
        )?;
        let previous = previous
            .map(|v| u32::try_from(v).map_err(|_| ProvisioningError::Invalid("key_version")))
            .transpose()?;
        let version = previous
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ProvisioningError::Invalid("key_version"))?;
        let binding = Binding {
            org_id: req.org_id.clone(),
            key_label: req.key_label.clone(),
            key_version: version,
        };
        let (now, epoch, v64) = (t.now, t.epoch(), i64::from(version));

        let mut ev = AuditEntry::new("key_version_added");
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
        let enc_fp = enc_public.as_deref().map(sha256_hex);
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, encryption_algorithm_id, \
                     kem_algorithm_id, secret_store_provider, secret_key_ref, subject_kek_ref, public_key_ref, public_key_fingerprint, \
                     created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3, \
                     $4::bigint, $5::text::uuid, $6::text::uuid, $7, $8, $9, $10, $11::text, $12, $13::bigint, $14::text::uuid)"
                ),
                &[
                    &mek_id,
                    &org,
                    &req.key_label,
                    &v64,
                    &cipher_id,
                    &kem_id,
                    &provider,
                    &enc_ref,
                    &kek_ref,
                    &enc_pub_ref,
                    &enc_fp,
                    &now,
                    &epoch,
                    &actor.actor_id,
                ],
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
        let ds_fp = ds_pub_ref.as_ref().map(|_| sha256_hex(&ds_public));
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, ds_algorithm_id, \
                     secret_store_provider, signing_key_ref, verification_key_ref, public_key_fingerprint, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3, $4::bigint, \
                     $5::text::uuid, $6, $7, $8, $9::text, $10, $11::bigint, $12::text::uuid)"
                ),
                &[
                    &mdsk_id,
                    &org,
                    &req.key_label,
                    &v64,
                    &ds_id,
                    &provider,
                    &ds_ref,
                    &ds_pub_ref,
                    &ds_fp,
                    &now,
                    &epoch,
                    &actor.actor_id,
                ],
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
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.message_blind_index_keys (mbik_id, org_id, key_label, key_version, blind_index_algorithm_id, \
                         secret_store_provider, bi_key_ref, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES ($1::text::uuid, $2::text::uuid, $3, $4::bigint, $5::text::uuid, $6, $7, $8, $9::bigint, $10::text::uuid)"
                    ),
                    &[
                        &mbik_id,
                        &org,
                        &req.key_label,
                        &v64,
                        &bi_id,
                        &provider,
                        &bi_ref,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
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
        let v = i64::from(b.key_version);
        let key: [crate::Param<'_>; 3] = [&b.org_id, &b.key_label, &v];
        for table in ["message_digital_signature_keys", "message_blind_index_keys"] {
            t.tx.query(
                &format!(
                    "SELECT 1 FROM {k}.{table} WHERE {} FOR UPDATE",
                    version_match(1)
                ),
                &key,
            )
            .map_err(dbe)?;
        }
        let row = t
            .tx
            .query_opt(
                &format!(
                    "SELECT is_active_status FROM {k}.message_encryption_keys WHERE key_owner = 'self' AND {} FOR UPDATE",
                    version_match(1)
                ),
                &key,
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("key version"))?;
        text(&row, 0)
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
        let mut ev = AuditEntry::new(if to == "destroyed" {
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
        let (now, epoch, v) = (t.now, t.epoch(), i64::from(b.key_version));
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
            let ids =
                t.tx.query(
                    &format!(
                        "SELECT {pk}::text FROM {k}.{table} WHERE {}{owner}",
                        version_match(1)
                    ),
                    &[&b.org_id, &b.key_label, &v],
                )
                .map_err(dbe)?
                .iter()
                .map(|r| text(r, 0))
                .collect::<ProvisioningResult<Vec<_>>>()?;
            for id in ids {
                t.tx
                    .execute(
                        &format!(
                            "UPDATE {k}.{table} SET is_active_status = $1, record_version = record_version + 1, \
                             last_updated_datetime = $2, last_updated_datetime_epoch = $3::bigint, \
                             last_updated_by_sm_memb_id = $4::text::uuid WHERE {pk} = $5::text::uuid"
                        ),
                        &[&to, &now, &epoch, &actor.actor_id, &id],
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
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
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
        let v = i64::from(b.key_version);
        let key: [crate::Param<'_>; 3] = [&b.org_id, &b.key_label, &v];
        let mut refs = Vec::new();
        if let Some(r) = t
            .tx
            .query_opt(
                &format!(
                    "SELECT secret_key_ref, subject_kek_ref FROM {k}.message_encryption_keys WHERE {}",
                    version_match(1)
                ),
                &key,
            )
            .map_err(dbe)?
        {
            refs.extend(opt_text(&r, 0)?);
            refs.extend(opt_text(&r, 1)?);
        }
        if let Some(r) =
            t.tx.query_opt(
                &format!(
                    "SELECT signing_key_ref FROM {k}.message_digital_signature_keys WHERE {}",
                    version_match(1)
                ),
                &key,
            )
            .map_err(dbe)?
        {
            refs.extend(opt_text(&r, 0)?);
        }
        if let Some(r) =
            t.tx.query_opt(
                &format!(
                    "SELECT bi_key_ref FROM {k}.message_blind_index_keys WHERE {}",
                    version_match(1)
                ),
                &key,
            )
            .map_err(dbe)?
        {
            refs.push(text(&r, 0)?);
        }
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
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let mut ev = AuditEntry::new("counterparty_registered");
        ev.org_id = org_id;
        ev.target_table = Some("counterparties");
        ev.target_id = Some(&id);
        ev.new_value = Some(partner_org_id);
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {}.counterparties (counterparty_id, org_id, partner_org_id, display_name, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, \
                     $5, $6::bigint, $7::text::uuid)",
                    self.k
                ),
                &[&id, &org_id, &partner_org_id, &display_name, &now, &epoch, &actor.actor_id],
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
        opt_uuid(Some(counterparty_id), "counterparty_id")?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let k = &self.k;
        let row = t
            .tx
            .query_opt(
                &format!(
                    "SELECT org_id::text, status FROM {k}.counterparties WHERE counterparty_id = $1::text::uuid FOR UPDATE"
                ),
                &[&counterparty_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("counterparty"))?;
        let (org, from) = (opt_text(&row, 0)?, text(&row, 1)?);
        check_counterparty_status_change(&from, status, reason)?;
        let mut ev = AuditEntry::new("counterparty_status_changed");
        ev.org_id = org.as_deref();
        ev.target_table = Some("counterparties");
        ev.target_id = Some(counterparty_id);
        ev.old_value = Some(&from);
        ev.new_value = Some(status);
        ev.details = serde_json::json!({ "reason": reason });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        t.tx
            .execute(
                &format!(
                    "UPDATE {k}.counterparties SET status = $1, record_version = record_version + 1, last_updated_datetime = $2, \
                     last_updated_datetime_epoch = $3::bigint, last_updated_by_sm_memb_id = $4::text::uuid \
                     WHERE counterparty_id = $5::text::uuid"
                ),
                &[&status, &now, &epoch, &actor.actor_id, &counterparty_id],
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
        opt_uuid(Some(&req.counterparty_id), "counterparty_id")?;
        if req.key_version == 0 || (req.encryption.is_none() && req.signature.is_none()) {
            return Err(ProvisioningError::Invalid("key_version or keys"));
        }
        let provider = self.secrets.provider_id().to_owned();
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let enc = match &req.encryption {
            Some((cipher, kem, public)) => Some((
                self.algorithm_id(client, cipher, &["cipher"])?,
                self.algorithm_id(client, kem, &["kem"])?,
                self.secrets.store("public_key", kem, public)?,
                sha256_hex(public),
            )),
            None => None,
        };
        let sig = match &req.signature {
            Some((alg, public)) => Some((
                self.algorithm_id(client, alg, &["signature"])?,
                self.secrets.store("public_key", alg, public)?,
                sha256_hex(public),
            )),
            None => None,
        };
        let mut t = self.open(client)?;
        let k = self.k.clone();
        let row = t
            .tx
            .query_opt(
                &format!(
                    "SELECT org_id::text FROM {k}.counterparties WHERE counterparty_id = $1::text::uuid FOR UPDATE"
                ),
                &[&req.counterparty_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("counterparty"))?;
        let org = opt_text(&row, 0)?;
        let mut ev = AuditEntry::new("counterparty_key_imported");
        ev.org_id = org.as_deref();
        ev.key_label = Some(&req.key_label);
        ev.key_version = Some(req.key_version);
        ev.target_table = Some("counterparties");
        ev.target_id = Some(&req.counterparty_id);
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch, v) = (t.now, t.epoch(), i64::from(req.key_version));
        if let Some((cipher_id, kem_id, pub_ref, fp)) = enc {
            let id = self.uuid()?;
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, key_owner, counterparty_id, \
                         encryption_algorithm_id, kem_algorithm_id, secret_store_provider, public_key_ref, public_key_fingerprint, \
                         created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES ($1::text::uuid, $2::text::uuid, $3, $4::bigint, 'counterparty', $5::text::uuid, $6::text::uuid, \
                         $7::text::uuid, $8, $9, $10::text, $11, $12::bigint, $13::text::uuid)"
                    ),
                    &[
                        &id,
                        &org,
                        &req.key_label,
                        &v,
                        &req.counterparty_id,
                        &cipher_id,
                        &kem_id,
                        &provider,
                        &pub_ref,
                        &fp,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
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
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, key_owner, \
                         counterparty_id, ds_algorithm_id, secret_store_provider, verification_key_ref, public_key_fingerprint, \
                         created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES ($1::text::uuid, $2::text::uuid, $3, $4::bigint, 'counterparty', $5::text::uuid, $6::text::uuid, \
                         $7, $8, $9::text, $10, $11::bigint, $12::text::uuid)"
                    ),
                    &[
                        &id,
                        &org,
                        &req.key_label,
                        &v,
                        &req.counterparty_id,
                        &alg_id,
                        &provider,
                        &pub_ref,
                        &fp,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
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
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let k = self.k.clone();
        let existing = t
            .tx
            .query_opt(
                &format!(
                    "SELECT field_policy_id::text FROM {k}.field_crypto_policies WHERE service_name = $1 AND table_name = $2 \
                     AND column_name = $3 FOR UPDATE"
                ),
                &[&p.service_name, &p.table_name, &p.column_name],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        let id = match &existing {
            Some(id) => id.clone(),
            None => self.uuid()?,
        };
        let mut ev = AuditEntry::new("field_policy_changed");
        ev.key_label = Some(&p.key_label);
        ev.target_table = Some("field_crypto_policies");
        ev.target_id = Some(&id);
        ev.new_value = Some(&p.classification);
        ev.details = serde_json::json!({
            "service_name": p.service_name, "table_name": p.table_name, "column_name": p.column_name,
            "blind_index_mode": p.blind_index_mode, "data_subject_scope": p.data_subject_scope, "active": p.active,
        });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        let scope = if p.data_subject_scope {
            "data_subject"
        } else {
            "purpose"
        };
        let status = if p.active { "active" } else { "retired" };
        let common: [crate::Param<'_>; 11] = [
            &p.classification,
            &p.key_label,
            &scope,
            &p.blind_index_mode,
            &compound,
            &p.normalization_rule,
            &status,
            &now,
            &epoch,
            &actor.actor_id,
            &id,
        ];
        let change = if existing.is_some() {
            t.tx
                .execute(
                    &format!(
                        "UPDATE {k}.field_crypto_policies SET classification = $1, key_label = $2, key_scope = $3, \
                         blind_index_mode = $4, compound_bi_columns_json = $5::text::jsonb, normalization_rule = $6, status = $7, \
                         record_version = record_version + 1, last_updated_datetime = $8, last_updated_datetime_epoch = $9::bigint, \
                         last_updated_by_sm_memb_id = $10::text::uuid WHERE field_policy_id = $11::text::uuid"
                    ),
                    &common,
                )
                .map_err(dbe)?;
            "update"
        } else {
            let mut params: Vec<crate::Param<'_>> = common.to_vec();
            params.extend([
                &p.service_name as crate::Param<'_>,
                &p.table_name,
                &p.column_name,
            ]);
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.field_crypto_policies (classification, key_label, key_scope, blind_index_mode, \
                         compound_bi_columns_json, normalization_rule, status, created_datetime, created_datetime_epoch, \
                         created_by_sm_memb_id, field_policy_id, service_name, table_name, column_name) \
                         VALUES ($1, $2, $3, $4, $5::text::jsonb, $6, $7, $8, $9::bigint, $10::text::uuid, $11::text::uuid, $12, $13, $14)"
                    ),
                    &params,
                )
                .map_err(dbe)?;
            "insert"
        };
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
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let k = self.k.clone();
        let existing = t
            .tx
            .query_opt(
                &format!(
                    "SELECT wire_policy_id::text FROM {k}.wire_channel_policies WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND counterparty_id IS NOT DISTINCT FROM $2::text::uuid AND channel = $3 FOR UPDATE"
                ),
                &[&p.org_id, &p.counterparty_id, &p.channel],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        let id = match &existing {
            Some(id) => id.clone(),
            None => self.uuid()?,
        };
        let mut ev = AuditEntry::new("wire_policy_changed");
        ev.org_id = p.org_id.as_deref();
        ev.target_table = Some("wire_channel_policies");
        ev.target_id = Some(&id);
        ev.new_value = Some(&p.direction);
        ev.details = serde_json::json!({
            "channel": p.channel, "counterparty_id": p.counterparty_id, "signer_key_label": p.signer_key_label,
            "recipient_key_label": p.recipient_key_label, "replay_window_seconds": p.replay_window_seconds, "enabled": p.enabled,
        });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch, window) = (t.now, t.epoch(), i64::from(p.replay_window_seconds));
        let common: [crate::Param<'_>; 9] = [
            &p.direction,
            &p.signer_key_label,
            &p.recipient_key_label,
            &window,
            &p.enabled,
            &now,
            &epoch,
            &actor.actor_id,
            &id,
        ];
        let change = if existing.is_some() {
            t.tx
                .execute(
                    &format!(
                        "UPDATE {k}.wire_channel_policies SET direction = $1, signer_key_label = $2, recipient_key_label = $3, \
                         replay_window_seconds = $4::bigint, enabled = $5, record_version = record_version + 1, \
                         last_updated_datetime = $6, last_updated_datetime_epoch = $7::bigint, \
                         last_updated_by_sm_memb_id = $8::text::uuid WHERE wire_policy_id = $9::text::uuid"
                    ),
                    &common,
                )
                .map_err(dbe)?;
            "update"
        } else {
            let mut params: Vec<crate::Param<'_>> = common.to_vec();
            params.extend([
                &p.org_id as crate::Param<'_>,
                &p.counterparty_id,
                &p.channel,
            ]);
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.wire_channel_policies (direction, signer_key_label, recipient_key_label, \
                         replay_window_seconds, enabled, created_datetime, created_datetime_epoch, created_by_sm_memb_id, \
                         wire_policy_id, org_id, counterparty_id, channel) VALUES ($1, $2, $3, $4::bigint, $5, $6, $7::bigint, \
                         $8::text::uuid, $9::text::uuid, $10::text::uuid, $11::text::uuid, $12)"
                    ),
                    &params,
                )
                .map_err(dbe)?;
            "insert"
        };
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
        opt_uuid(org_id, "org_id")?;
        if to_version <= from_version
            || source_replica_ref.trim().is_empty()
            || target_database_ref.trim().is_empty()
        {
            return Err(ProvisioningError::Invalid("versions or references"));
        }
        let id = self.uuid()?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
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
        let mut ev = AuditEntry::new("rotation_planned");
        ev.org_id = org_id;
        ev.key_label = Some(key_label);
        ev.key_version = Some(to_version);
        ev.target_table = Some("rotation_jobs");
        ev.target_id = Some(&id);
        ev.new_value = Some("planned");
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        let (f, to) = (i64::from(from_version), i64::from(to_version));
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {}.rotation_jobs (rotation_job_id, org_id, key_label, from_key_version, to_key_version, \
                     source_replica_ref, target_database_ref, triggered_by_sm_memb_id, created_datetime, created_datetime_epoch) \
                     VALUES ($1::text::uuid, $2::text::uuid, $3, $4::bigint, $5::bigint, $6, $7, $8::text::uuid, $9, $10::bigint)",
                    self.k
                ),
                &[
                    &id,
                    &org_id,
                    &key_label,
                    &f,
                    &to,
                    &source_replica_ref,
                    &target_database_ref,
                    &actor.actor_id,
                    &now,
                    &epoch,
                ],
            )
            .map_err(dbe)?;
        self.snapshot(&mut t, "rotation_jobs", &id, "insert", &audit_id, actor)?;
        t.tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// Moves a rotation job between states, enforcing the allowed order; returns the job's
    /// (org, label, from, to).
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
        let row = t
            .tx
            .query_opt(
                &format!(
                    "SELECT org_id::text, key_label, from_key_version, to_key_version, state, triggered_by_sm_memb_id::text \
                     FROM {k}.rotation_jobs WHERE rotation_job_id = $1::text::uuid FOR UPDATE"
                ),
                &[&job_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("rotation job"))?;
        let (org, label, from_v, to_v, state, triggered_by) = (
            opt_text(&row, 0)?,
            text(&row, 1)?,
            u32_col(&row, 2)?,
            u32_col(&row, 3)?,
            text(&row, 4)?,
            text(&row, 5)?,
        );
        check_rotation_step(&state, from_states, approve, &triggered_by, actor)?;
        let mut ev = AuditEntry::new("rotation_state_changed");
        ev.org_id = org.as_deref();
        ev.key_label = Some(&label);
        ev.key_version = Some(to_v);
        ev.target_table = Some("rotation_jobs");
        ev.target_id = Some(job_id);
        ev.old_value = Some(&state);
        ev.new_value = Some(to);
        let audit_id = self.audit(t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        let approver = approve.then_some(actor.actor_id.as_str());
        let started = (to == "running").then_some(now);
        let finished = matches!(to, "cut_over" | "failed" | "cancelled").then_some(now);
        t.tx
            .execute(
                &format!(
                    "UPDATE {k}.rotation_jobs SET state = $1, approved_by_sm_memb_id = COALESCE($2::text::uuid, approved_by_sm_memb_id), \
                     started_datetime = COALESCE($3::timestamp, started_datetime), \
                     finished_datetime = COALESCE($4::timestamp, finished_datetime), record_version = record_version + 1, \
                     last_updated_datetime = $5, last_updated_datetime_epoch = $6::bigint WHERE rotation_job_id = $7::text::uuid"
                ),
                &[&to, &approver, &started, &finished, &now, &epoch, &job_id],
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
        opt_uuid(Some(job_id), "rotation_job_id")?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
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
        opt_uuid(Some(job_id), "rotation_job_id")?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let state = t
            .tx
            .query_opt(
                &format!(
                    "SELECT state FROM {}.rotation_jobs WHERE rotation_job_id = $1::text::uuid FOR UPDATE",
                    self.k
                ),
                &[&job_id],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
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
        let now = t.now;
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {}.rotation_validation_results (validation_result_id, rotation_job_id, check_type, table_name, \
                     expected_value, actual_value, passed, checked_datetime, checked_by_sm_memb_id) \
                     VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9::text::uuid)",
                    self.k
                ),
                &[
                    &self.uuid()?,
                    &job_id,
                    &check_type,
                    &table_name,
                    &expected,
                    &actual,
                    &passed,
                    &now,
                    &actor.actor_id,
                ],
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
        opt_uuid(Some(job_id), "rotation_job_id")?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let row = t
            .tx
            .query_one(
                &format!(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE NOT passed) FROM {}.rotation_validation_results \
                     WHERE rotation_job_id = $1::text::uuid",
                    self.k
                ),
                &[&job_id],
            )
            .map_err(dbe)?;
        let (total, failed) = (col::<i64>(&row, 0)?, col::<i64>(&row, 1)?);
        let ready = total > 0 && failed == 0;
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
        opt_uuid(Some(job_id), "rotation_job_id")?;
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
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
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let k = self.k.clone();
        let profile_id = t
            .tx
            .query_opt(
                &format!(
                    "SELECT profile_id::text FROM {k}.crypto_policy_profiles WHERE profile_name = $1 AND status = 'active'"
                ),
                &[&profile_name],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?
            .ok_or(ProvisioningError::NotFound("active profile"))?;
        let mut ev = AuditEntry::new("profile_assigned");
        ev.org_id = org;
        ev.target_table = Some("crypto_policy_profile_assignments");
        ev.target_id = Some(&id);
        ev.new_value = Some(profile_name);
        ev.details =
            serde_json::json!({ "subject_type": subject_type, "effective_from": effective_from });
        self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        let from = format!("{effective_from} 00:00:00");
        t.tx
            .execute(
                &format!(
                    "INSERT INTO {k}.crypto_policy_profile_assignments (assignment_id, profile_id, subject_type, org_id, \
                     counterparty_id, effective_from, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                     VALUES ($1::text::uuid, $2::text::uuid, $3, $4::text::uuid, $5::text::uuid, $6::text::timestamp, $7, \
                     $8::bigint, $9::text::uuid)"
                ),
                &[
                    &id,
                    &profile_id,
                    &subject_type,
                    &org,
                    &cp,
                    &from,
                    &now,
                    &epoch,
                    &actor.actor_id,
                ],
            )
            .map_err(dbe)?;
        t.tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// The latest inventory observation per node, service, and provider within the window.
    fn provider_uses(
        &self,
        client: &mut impl GenericClient,
        as_of: &str,
    ) -> ProvisioningResult<Vec<ProviderUse>> {
        let k = &self.k;
        let window = i32::try_from(self.config.inventory_window_days).unwrap_or(i32::MAX);
        let rows = client
            .query(
                &format!(
                    "SELECT i.service_name, i.node_id, i.provider_name, i.provider_version, i.backend, i.validated_module, \
                     i.cmvp_certificate, i.algorithms_json::text FROM {k}.crypto_provider_inventory i \
                     JOIN (SELECT node_id, service_name, provider_name, MAX(observed_datetime_epoch) AS latest \
                           FROM {k}.crypto_provider_inventory \
                           WHERE observed_datetime >= $1::text::date - $2::integer \
                           AND observed_datetime < $1::text::date + 1 \
                           GROUP BY node_id, service_name, provider_name) l \
                     ON l.node_id = i.node_id AND l.service_name = i.service_name AND l.provider_name = i.provider_name \
                     AND l.latest = i.observed_datetime_epoch \
                     ORDER BY i.service_name, i.node_id, i.provider_name"
                ),
                &[&as_of, &window],
            )
            .map_err(dbe)?;
        rows.iter()
            .map(|r| {
                let algorithms = ProviderObservation::parse_algorithms_json(&text(r, 7)?).ok_or(
                    ProvisioningError::Store(StoreError::data("inventory algorithms_json")),
                )?;
                Ok(ProviderUse {
                    service_name: text(r, 0)?,
                    node_id: text(r, 1)?,
                    observation: ProviderObservation {
                        provider_name: text(r, 2)?,
                        provider_version: text(r, 3)?,
                        backend: if text(r, 4)? == "native" {
                            Backend::Native
                        } else {
                            Backend::Core
                        },
                        validated_module: col::<bool>(r, 5)?,
                        cmvp_certificate: opt_text(r, 6)?,
                        algorithms,
                    },
                })
            })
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
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let snapshot = crate::policy::load_snapshot(client, &k)?;

        // Active key versions and their algorithms.
        let mut uses: BTreeMap<(Option<String>, String, u32), Vec<String>> = BTreeMap::new();
        for r in client
            .query(
                &format!(
                    "SELECT e.org_id::text, e.key_label, e.key_version, ea.algorithm_name, ka.algorithm_name, \
                     e.subject_kek_ref IS NOT NULL FROM {k}.message_encryption_keys e \
                     JOIN {k}.crypto_algorithm_registry ea ON ea.algorithm_id = e.encryption_algorithm_id \
                     LEFT JOIN {k}.crypto_algorithm_registry ka ON ka.algorithm_id = e.kem_algorithm_id \
                     WHERE e.key_owner = 'self' AND e.is_active_status = 'active'"
                ),
                &[],
            )
            .map_err(dbe)?
        {
            let algs = uses
                .entry((opt_text(&r, 0)?, text(&r, 1)?, u32_col(&r, 2)?))
                .or_default();
            algs.push(text(&r, 3)?);
            algs.extend(opt_text(&r, 4)?);
            if col::<bool>(&r, 5)? {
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
            for r in client
                .query(
                    &format!(
                        "SELECT t.org_id::text, t.key_label, t.key_version, a.algorithm_name FROM {k}.{table} t \
                         JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = t.{column} WHERE t.is_active_status = 'active'{owner}"
                    ),
                    &[],
                )
                .map_err(dbe)?
            {
                uses.entry((opt_text(&r, 0)?, text(&r, 1)?, u32_col(&r, 2)?))
                    .or_default()
                    .push(text(&r, 3)?);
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
        let inventory = self.provider_uses(client, as_of)?;
        report.inventory_observations = u64::try_from(inventory.len()).unwrap_or(u64::MAX);
        let mut findings: Vec<Finding> = Vec::new();
        for (org, keys) in &by_org {
            let ids = crate::policy::assigned_profiles(client, &k, org.as_deref(), as_of)?;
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
            findings.extend(snapshot.evaluate_modules(&profiles, &inventory, keys));
        }

        // Rows changed outside the library, recorded against the default profile.
        let default_profile = crate::policy::assigned_profiles(client, &k, None, as_of)?
            .into_iter()
            .find_map(|id| snapshot.profile_by_id(&id).cloned());
        for (table, sql) in &self.out_of_band {
            let ids = client
                .query(sql.as_str(), &[])
                .map_err(dbe)?
                .iter()
                .map(|r| text(r, 0))
                .collect::<ProvisioningResult<Vec<_>>>()?;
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

        let mut t = self.open(client)?;
        let mut ev = AuditEntry::new("policy_evaluated");
        ev.new_value = Some(as_of);
        ev.details = serde_json::json!({ "findings": findings.len() });
        let audit_id = self.audit(&mut t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        for f in findings {
            let Some(profile_id) = f.profile_id.clone() else {
                continue;
            };
            let description = clip(&f.description, 2000);
            let open = t
                .tx
                .query_opt(
                    &format!(
                        "SELECT action_id FROM {k}.crypto_transition_actions WHERE profile_id = $1::text::uuid \
                         AND org_id IS NOT DISTINCT FROM $2::text::uuid AND finding_type = $3 AND description = $4 \
                         AND state IN ('proposed', 'approved', 'in_progress') LIMIT 1"
                    ),
                    &[&profile_id, &f.org_id, &f.finding_type.as_str(), &description],
                )
                .map_err(dbe)?;
            if open.is_some() {
                report.already_open = report.already_open.saturating_add(1);
                continue;
            }
            let id = self.uuid()?;
            let version = f.key_version.map(i64::from);
            let milestone = f.milestone.as_deref().filter(|m| is_canonical_uuid(m));
            let requirement = f.requirement.as_deref().filter(|q| is_canonical_uuid(q));
            let proposed = f.proposed_change.as_deref().map(|c| clip(c, 2000));
            t.tx
                .execute(
                    &format!(
                        "INSERT INTO {k}.crypto_transition_actions (action_id, profile_id, org_id, key_label, key_version, \
                         finding_type, severity, publication_id, rule_id, milestone_id, requirement_id, description, \
                         proposed_change, external_due_date, internal_due_date, created_datetime, created_datetime_epoch, \
                         created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5::bigint, $6, $7, \
                         $8::text::uuid, $9::text::uuid, $10::text::uuid, $11::text::uuid, $12, $13, $14::text::date, \
                         $15::text::date, $16, $17::bigint, $18::text::uuid)"
                    ),
                    &[
                        &id,
                        &profile_id,
                        &f.org_id,
                        &f.key_label,
                        &version,
                        &f.finding_type.as_str(),
                        &f.severity.as_str(),
                        &f.publication_id,
                        &f.rule_id,
                        &milestone,
                        &requirement,
                        &description,
                        &proposed,
                        &f.external_due_date,
                        &f.internal_due_date,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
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
        let rows = t
            .tx
            .query(
                &format!(
                    "SELECT a.action_id::text, a.org_id::text, a.state, (SELECT MAX(j.to_key_version) FROM {k}.rotation_jobs j \
                     WHERE j.org_id IS NOT DISTINCT FROM a.org_id AND j.key_label = a.key_label \
                     AND j.from_key_version = a.key_version AND j.state = 'cut_over') FROM {k}.crypto_transition_actions a \
                     WHERE a.state IN ('proposed', 'approved', 'in_progress') AND a.key_version IS NOT NULL \
                     ORDER BY a.action_id FOR UPDATE OF a"
                ),
                &[],
            )
            .map_err(dbe)?;
        for r in &rows {
            let Some(to) = col::<Option<i64>>(r, 3)? else {
                continue;
            };
            let (id, org, from) = (text(r, 0)?, opt_text(r, 1)?, text(r, 2)?);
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
        opt_uuid(Some(action_id), "action_id")?;
        if reason.trim().is_empty() {
            return Err(ProvisioningError::Invalid("reason"));
        }
        let mut conn = self.pool.get()?;
        let mut t = self.open(conn.client()?)?;
        let k = self.k.clone();
        let row = t
            .tx
            .query_opt(
                &format!(
                    "SELECT state, org_id::text FROM {k}.crypto_transition_actions WHERE action_id = $1::text::uuid FOR UPDATE"
                ),
                &[&action_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("transition action"))?;
        let (from, org) = (text(&row, 0)?, opt_text(&row, 1)?);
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
        let mut ev = AuditEntry::new("transition_action_state_changed");
        ev.org_id = org;
        ev.target_table = Some("crypto_transition_actions");
        ev.target_id = Some(action_id);
        ev.old_value = Some(from);
        ev.new_value = Some(state);
        ev.details = serde_json::json!({ "reason": reason });
        let audit_id = self.audit(t, actor, ev)?;
        let (now, epoch) = (t.now, t.epoch());
        t.tx
            .execute(
                &format!(
                    "UPDATE {k}.crypto_transition_actions SET state = $1, state_reason = $2, record_version = record_version + 1, \
                     last_updated_datetime = $3, last_updated_datetime_epoch = $4::bigint, \
                     last_updated_by_sm_memb_id = $5::text::uuid WHERE action_id = $6::text::uuid"
                ),
                &[&state, &reason, &now, &epoch, &actor.actor_id, &action_id],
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
        let states: Vec<String> = filter
            .checked_states()?
            .into_iter()
            .map(str::to_owned)
            .collect();
        let k = &self.k;
        let limit = i64::from(filter.limit);
        let mut conn = self.pool.get()?;
        let rows = conn
            .client()?
            .query(
                &format!(
                    "SELECT action_id::text, org_id::text, key_label, key_version, finding_type, severity, description, \
                     proposed_change, external_due_date::text, internal_due_date::text, state, state_reason, \
                     to_char(created_datetime, 'YYYY-MM-DD HH24:MI:SS') FROM {k}.crypto_transition_actions \
                     WHERE state = ANY($1) AND ($2::text IS NULL OR org_id = $2::text::uuid) \
                     AND ($3::text IS NULL OR key_label = $3) AND ($4::text IS NULL OR action_id > $4::text::uuid) \
                     ORDER BY action_id LIMIT $5"
                ),
                &[&states, &filter.org_id, &filter.key_label, &filter.after, &limit],
            )
            .map_err(dbe)?;
        rows.iter()
            .map(|r| {
                Ok(TransitionAction {
                    action_id: text(r, 0)?,
                    org_id: opt_text(r, 1)?,
                    key_label: opt_text(r, 2)?,
                    key_version: col::<Option<i64>>(r, 3)?
                        .map(|v| {
                            u32::try_from(v).map_err(|_| {
                                ProvisioningError::Store(StoreError::data("value out of range"))
                            })
                        })
                        .transpose()?,
                    finding_type: text(r, 4)?,
                    severity: text(r, 5)?,
                    description: text(r, 6)?,
                    proposed_change: opt_text(r, 7)?,
                    external_due_date: opt_text(r, 8)?,
                    internal_due_date: opt_text(r, 9)?,
                    state: text(r, 10)?,
                    state_reason: opt_text(r, 11)?,
                    created: text(r, 12)?,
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
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let now = client
            .query_one(
                "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
                &[],
            )
            .map_err(dbe)?;
        let timestamp = text(&now, 0)?;
        // One statement, so the document shows one consistent state of the keys.
        let keys = client
            .query(
                &format!(
                    "SELECT 'encryption' AS purpose, e.org_id::text, e.key_owner = 'counterparty' AS partner, e.key_label, e.key_version, \
                     COALESCE(ka.algorithm_name, ea.algorithm_name) AS own, \
                     CASE WHEN ka.algorithm_name IS NULL THEN NULL ELSE ea.algorithm_name END AS other, \
                     e.is_active_status, to_char(e.created_datetime, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                     FROM {k}.message_encryption_keys e \
                     JOIN {k}.crypto_algorithm_registry ea ON ea.algorithm_id = e.encryption_algorithm_id \
                     LEFT JOIN {k}.crypto_algorithm_registry ka ON ka.algorithm_id = e.kem_algorithm_id \
                     UNION ALL SELECT 'subject-key-wrap', w.org_id::text, FALSE, w.key_label, w.key_version, 'AES-256-KW', NULL, \
                     w.is_active_status, to_char(w.created_datetime, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                     FROM {k}.message_encryption_keys w WHERE w.subject_kek_ref IS NOT NULL \
                     UNION ALL SELECT 'authentication', s.org_id::text, s.key_owner = 'counterparty', s.key_label, s.key_version, \
                     sa.algorithm_name, NULL, s.is_active_status, to_char(s.created_datetime, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                     FROM {k}.message_digital_signature_keys s \
                     JOIN {k}.crypto_algorithm_registry sa ON sa.algorithm_id = s.ds_algorithm_id \
                     UNION ALL SELECT 'blind-index', b.org_id::text, FALSE, b.key_label, b.key_version, \
                     ba.algorithm_name, NULL, b.is_active_status, to_char(b.created_datetime, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                     FROM {k}.message_blind_index_keys b \
                     JOIN {k}.crypto_algorithm_registry ba ON ba.algorithm_id = b.blind_index_algorithm_id"
                ),
                &[],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| {
                let purpose = text(r, 0)?;
                Ok(CbomKey {
                    purpose: CbomPurpose::parse(&purpose)
                        .ok_or(ProvisioningError::Store(StoreError::data("unknown key purpose")))?,
                    org_id: opt_text(r, 1)?,
                    counterparty: col(r, 2)?,
                    key_label: text(r, 3)?,
                    key_version: u32_col(r, 4)?,
                    algorithms: std::iter::once(text(r, 5)?).chain(opt_text(r, 6)?).collect(),
                    status: text(r, 7)?,
                    created: opt_text(r, 8)?,
                })
            })
            .collect::<ProvisioningResult<Vec<_>>>()?;
        let today = timestamp.get(..10).unwrap_or_default();
        let providers = self.provider_uses(client, today)?;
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
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let mut t = self.open(client)?;
        let last = t
            .tx
            .query_one(
                &format!(
                    "SELECT last_audit_event_id::text FROM {k}.audit_chain_head WHERE chain_name = $1"
                ),
                &[&AUDIT_CHAIN],
            )
            .map_err(dbe)?;
        let last_audit_event_id = opt_text(&last, 0)?;
        let count = col::<i64>(
            &t.tx
                .query_one(
                    &format!("SELECT COUNT(*) FROM {k}.key_lifecycle_audit_log"),
                    &[],
                )
                .map_err(dbe)?,
            0,
        )?;
        let cp = sign_checkpoint(
            signer,
            CheckpointHead {
                checkpoint_id,
                event_count: u64::try_from(count)
                    .map_err(|_| ProvisioningError::Store(StoreError::data("event count")))?,
                last_row_hash: t.prev_hash,
                last_audit_event_id,
                created_epoch_ms: t.now_ms,
            },
        )?;
        let event_count = i64::try_from(cp.event_count)
            .map_err(|_| ProvisioningError::Store(StoreError::data("event count")))?;
        let created = t.epoch();
        t.tx.execute(
            &format!(
                "INSERT INTO {k}.audit_checkpoints (checkpoint_id, chain_name, event_count, last_row_hash, \
                 last_audit_event_id, created_epoch_ms, signature_algorithm, signer_key_id, signature, created_datetime) \
                 VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10)"
            ),
            &[
                &cp.checkpoint_id,
                &cp.chain_name,
                &event_count,
                &hex(&cp.last_row_hash),
                &cp.last_audit_event_id,
                &created,
                &cp.signature_algorithm,
                &cp.signer_key_id,
                &STANDARD.encode(&cp.signature),
                &t.now,
            ],
        )
        .map_err(dbe)?;
        t.tx.commit().map_err(dbe)?;
        Ok(cp)
    }

    /// The checkpoints stored in `audit_checkpoints`, oldest first. Verify against the external
    /// copies too: a row can be deleted by someone with database write access.
    pub fn checkpoints(&self) -> ProvisioningResult<Vec<AuditCheckpoint>> {
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        client
            .query(
                &format!(
                    "SELECT checkpoint_id::text, chain_name, event_count, last_row_hash::text, \
                     last_audit_event_id::text, created_epoch_ms, signature_algorithm, signer_key_id, signature \
                     FROM {k}.audit_checkpoints WHERE chain_name = $1 ORDER BY event_count, created_epoch_ms"
                ),
                &[&AUDIT_CHAIN],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| {
                let bad = |what: &str| ProvisioningError::Store(StoreError::data(format!("checkpoint {what}")));
                Ok(AuditCheckpoint {
                    checkpoint_id: text(r, 0)?,
                    chain_name: text(r, 1)?,
                    event_count: u64::try_from(col::<i64>(r, 2)?).map_err(|_| bad("event_count"))?,
                    last_row_hash: unhex32(&text(r, 3)?)?,
                    last_audit_event_id: opt_text(r, 4)?,
                    created_epoch_ms: u64::try_from(col::<i64>(r, 5)?)
                        .map_err(|_| bad("created_epoch_ms"))?,
                    signature_algorithm: text(r, 6)?,
                    signer_key_id: text(r, 7)?,
                    signature: STANDARD.decode(text(r, 8)?).map_err(|_| bad("signature"))?,
                })
            })
            .collect()
    }

    /// Verifies the whole audit chain from its first event: every `row_hash` is recomputed from
    /// the stored fields, each event links to the previous one, the last event matches the head,
    /// and no event is missing. Returns the number of events. Checks no checkpoints: see
    /// [`PgProvisioning::verify_audit_chain_with`].
    pub fn verify_audit_chain(&self) -> ProvisioningResult<u64> {
        self.verify_audit_chain_with(&[], &HashMap::new())
    }

    /// [`PgProvisioning::verify_audit_chain`], and checks the chain against signed checkpoints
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
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let head = client
            .query_opt(
                &format!(
                    "SELECT last_row_hash::text FROM {k}.audit_chain_head WHERE chain_name = $1"
                ),
                &[&AUDIT_CHAIN],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("audit_chain_head"))?;
        let head = unhex32(&text(&head, 0)?)?;
        let total = col::<i64>(
            &client
                .query_one(
                    &format!("SELECT COUNT(*) FROM {k}.key_lifecycle_audit_log"),
                    &[],
                )
                .map_err(dbe)?,
            0,
        )?;
        let sql = format!(
            "SELECT audit_event_id::text, event_type, org_id::text, key_label, key_version, target_table, target_id::text, \
             old_value, new_value, request_ref, details_json::text, actor_sm_memb_id::text, event_datetime_epoch, \
             row_hash::text FROM {k}.key_lifecycle_audit_log WHERE prev_row_hash = $1::text"
        );
        let mut prev = GENESIS;
        let mut count: u64 = 0;
        loop {
            let Some(r) = client.query_opt(&sql, &[&hex(&prev)]).map_err(dbe)? else {
                break;
            };
            let id = text(&r, 0)?;
            // Canonicalize the stored details again, whatever formatting the database applied.
            let details = opt_text(&r, 10)?
                .as_deref()
                .map(canonical_details_from_str)
                .transpose()
                .map_err(|_| {
                    ProvisioningError::Store(StoreError::data(format!(
                        "audit event {id} was altered"
                    )))
                })?;
            let key_version = col::<Option<i64>>(&r, 4)?
                .map(|v| {
                    u32::try_from(v)
                        .map_err(|_| ProvisioningError::Store(StoreError::data("key_version")))
                })
                .transpose()?;
            let (event_type, org_id, key_label) =
                (text(&r, 1)?, opt_text(&r, 2)?, opt_text(&r, 3)?);
            let (target_table, target_id) = (opt_text(&r, 5)?, opt_text(&r, 6)?);
            let (old_value, new_value, request_ref) =
                (opt_text(&r, 7)?, opt_text(&r, 8)?, opt_text(&r, 9)?);
            let actor = text(&r, 11)?;
            let event = AuditEvent {
                audit_event_id: &id,
                event_type: &event_type,
                org_id: org_id.as_deref(),
                key_label: key_label.as_deref(),
                key_version,
                target_table: target_table.as_deref(),
                target_id: target_id.as_deref(),
                old_value: old_value.as_deref(),
                new_value: new_value.as_deref(),
                request_ref: request_ref.as_deref(),
                details_json: details.as_deref(),
                actor: &actor,
                event_datetime_epoch: u64::try_from(col::<i64>(&r, 12)?)
                    .map_err(|_| ProvisioningError::Store(StoreError::data("epoch")))?,
            };
            let computed = event
                .row_hash(&prev)
                .map_err(|_| ProvisioningError::Store(StoreError::data("audit event encoding")))?;
            if hex(&computed) != text(&r, 13)? {
                return Err(ProvisioningError::Store(StoreError::data(format!(
                    "audit event {id} was altered"
                ))));
            }
            prev = computed;
            count = count.saturating_add(1);
            walk.at(count, &prev, Some(&id)).map_err(tampered)?;
        }
        walk.finish(count).map_err(tampered)?;
        if prev != head {
            return Err(ProvisioningError::Store(StoreError::data(
                "the chain does not end at the recorded head",
            )));
        }
        if u64::try_from(total).ok() != Some(count) {
            return Err(ProvisioningError::Store(StoreError::data(
                "events outside the chain",
            )));
        }
        Ok(count)
    }
}
