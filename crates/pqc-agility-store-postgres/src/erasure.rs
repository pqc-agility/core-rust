//! Retention-aware erasure service (`IErasureService`, Blueprint Section 9.8) for PostgreSQL.
//!
//! The same behaviour as the MySQL service; result types and request checks are shared through
//! [`pqc_agility_core::erasure`], and the retention decision is
//! [`pqc_agility_core::retention::decide`]. Runs under a member of `pqca_erasure_operator`. Each
//! operation is one transaction across `security_subject_keys` and `security_keys` and appends to
//! `data_subject_erasure_events`:
//!
//! * a request is recorded at once; every key label in scope whose constraints have passed (and
//!   that has no legal hold) is erased: the wrapped subject key is deleted and a tombstone written;
//!   the remaining labels are deferred and the request records when to look again;
//! * [`PgErasureService::process_due`] (a scheduled job) completes deferred requests when due;
//! * a tombstone keeps the surrogate identifier and blocks new subject keys until reinstated;
//! * [`PgErasureService::replay_erasure_events`] re-applies executed erasures after a restore.
//!
//! The application clears the subject's blind indexes in its own stores and erases its own
//! mapping data (e.g., email to identifier).

use std::sync::Arc;
use std::time::SystemTime;

use postgres::{Row, Transaction};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::StoreError;
pub use pqc_agility_core::erasure::{Deferral, ErasedLabel, ErasureDecision};
use pqc_agility_core::erasure::{
    check_optional_label, check_ref, check_subject, deferral_outcome, retention_rule_columns,
};
use pqc_agility_core::provisioning::{ActorContext, ProvisioningError, ProvisioningResult};
use pqc_agility_core::retention::{
    LabelDecision, RetentionConstraint, RetentionRule, decide, is_date,
};

use crate::policy::dbe;
use crate::{PgPool, col, epoch_ms, ident};

fn text(row: &Row, i: usize) -> ProvisioningResult<String> {
    Ok(col::<String>(row, i)?)
}

fn opt_text(row: &Row, i: usize) -> ProvisioningResult<Option<String>> {
    Ok(col::<Option<String>>(row, i)?)
}

fn check_actor(actor: &ActorContext) -> ProvisioningResult<()> {
    actor
        .check()
        .map_err(|_| ProvisioningError::Invalid("actor_id or correlation_id"))
}

/// The erasure service.
pub struct PgErasureService {
    pool: PgPool,
    k: String,
    s: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for PgErasureService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgErasureService")
    }
}

impl PgErasureService {
    /// Uses `pool` (erasure operator credential); schemas are normally `security_keys` and
    /// `security_subject_keys`.
    pub fn new(
        pool: PgPool,
        keys_schema: &str,
        subject_schema: &str,
        chain: Arc<ProviderChain>,
    ) -> ProvisioningResult<Self> {
        Ok(Self {
            pool,
            k: ident(keys_schema)?.to_owned(),
            s: ident(subject_schema)?.to_owned(),
            chain,
        })
    }

    fn now() -> (SystemTime, i64) {
        let now = SystemTime::now();
        (now, epoch_ms(now))
    }

    fn uuid(&self) -> ProvisioningResult<String> {
        let ms = u64::try_from(Self::now().1).unwrap_or(0);
        self.chain
            .new_uuid_v7(ms)
            .ok_or(ProvisioningError::Store(StoreError::unavailable("random")))
    }

    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        tx: &mut Transaction<'_>,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        outcome: &str,
        request_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        let (now, epoch) = Self::now();
        let reference: String = request_ref.chars().take(200).collect();
        tx.execute(
            &format!(
                "INSERT INTO {}.data_subject_erasure_events (erasure_event_id, org_id, data_subject_id, key_label, outcome, \
                 request_ref, actor_sm_memb_id, event_datetime, event_datetime_epoch) VALUES ($1::text::uuid, $2::text::uuid, \
                 $3::text::uuid, $4, $5, $6, $7::text::uuid, $8, $9::bigint)",
                self.k
            ),
            &[
                &self.uuid()?,
                &org_id,
                &data_subject_id,
                &key_label,
                &outcome,
                &reference,
                &actor.actor_id,
                &now,
                &epoch,
            ],
        )
        .map_err(dbe)?;
        Ok(())
    }

    fn reference<'a>(actor: &'a ActorContext, fallback: &'a str) -> &'a str {
        actor.request_ref.as_deref().unwrap_or(fallback)
    }

    // ------------------------------------------------------------------------- retention

    /// Records (or replaces) a retention constraint for a data subject, for one key label or for
    /// all (`key_label = None`); keyed by subject, label, and `basis_ref`.
    pub fn set_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        rule: &RetentionRule,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        check_ref(basis_ref, "basis_ref")?;
        check_optional_label(key_label)?;
        let (until, trigger, days) = retention_rule_columns(rule)?;
        let days = days.map(i64::from);
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, epoch) = Self::now();
        let existing = tx
            .query_opt(
                &format!(
                    "SELECT retention_id::text FROM {k}.data_subject_retention WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND data_subject_id = $2::text::uuid AND key_label IS NOT DISTINCT FROM $3 AND basis_ref = $4 FOR UPDATE"
                ),
                &[&org_id, &data_subject_id, &key_label, &basis_ref],
            )
            .map_err(dbe)?
            .map(|r| text(&r, 0))
            .transpose()?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    &format!(
                        "UPDATE {k}.data_subject_retention SET retain_until = $1::text::date, trigger_name = $2, \
                         retain_days_after_trigger = $3::bigint, trigger_occurred_on = NULL, status = 'active', \
                         record_version = record_version + 1, last_updated_datetime = $4, last_updated_datetime_epoch = $5::bigint, \
                         last_updated_by_sm_memb_id = $6::text::uuid WHERE retention_id = $7::text::uuid"
                    ),
                    &[&until, &trigger, &days, &now, &epoch, &actor.actor_id, &id],
                )
                .map_err(dbe)?;
                id
            }
            None => {
                let id = self.uuid()?;
                tx.execute(
                    &format!(
                        "INSERT INTO {k}.data_subject_retention (retention_id, org_id, data_subject_id, key_label, basis_ref, \
                         retain_until, trigger_name, retain_days_after_trigger, created_datetime, created_datetime_epoch, \
                         created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6::text::date, \
                         $7, $8::bigint, $9, $10::bigint, $11::text::uuid)"
                    ),
                    &[
                        &id,
                        &org_id,
                        &data_subject_id,
                        &key_label,
                        &basis_ref,
                        &until,
                        &trigger,
                        &days,
                        &now,
                        &epoch,
                        &actor.actor_id,
                    ],
                )
                .map_err(dbe)?;
                id
            }
        };
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "retention_set",
            Self::reference(actor, basis_ref),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(id)
    }

    /// Records that the application's trigger occurred (e.g., `loan_settled` on the settlement
    /// date); returns the number of constraints whose retention period now runs.
    pub fn record_trigger(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        trigger_name: &str,
        occurred_on: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        if !is_date(occurred_on) || trigger_name.is_empty() {
            return Err(ProvisioningError::Invalid("trigger_name or occurred_on"));
        }
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, epoch) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_retention SET trigger_occurred_on = $1::text::date, record_version = record_version + 1, \
                     last_updated_datetime = $2, last_updated_datetime_epoch = $3::bigint, last_updated_by_sm_memb_id = $4::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $5::text::uuid AND data_subject_id = $6::text::uuid AND trigger_name = $7 \
                     AND status = 'active' AND trigger_occurred_on IS NULL",
                    self.k
                ),
                &[
                    &occurred_on,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                    &trigger_name,
                ],
            )
            .map_err(dbe)?;
        let reference = format!("trigger:{trigger_name}:{occurred_on}");
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            None,
            "trigger_recorded",
            Self::reference(actor, &reference),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    /// Releases a constraint (e.g., the obligation ended early); returns the number released.
    pub fn release_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, epoch) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_retention SET status = 'released', record_version = record_version + 1, \
                     last_updated_datetime = $1, last_updated_datetime_epoch = $2::bigint, last_updated_by_sm_memb_id = $3::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $4::text::uuid AND data_subject_id = $5::text::uuid \
                     AND key_label IS NOT DISTINCT FROM $6 AND basis_ref = $7 AND status = 'active'",
                    self.k
                ),
                &[
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                    &key_label,
                    &basis_ref,
                ],
            )
            .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "retention_released",
            Self::reference(actor, basis_ref),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    // ------------------------------------------------------------------------- legal holds

    /// Places a legal hold on every key of a data subject (e.g., litigation); erasure of those
    /// keys is deferred until the hold is released. The reason (1 to 200 characters) must not
    /// contain personal data. Returns the number of keys held.
    pub fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_ref(reason, "reason")?;
        self.hold(org_id, data_subject_id, Some(reason), actor)
    }

    /// Releases a data subject's legal hold and records `hold_released`; a deferred erasure then
    /// runs at the next [`Self::process_due`]. Returns the number of keys released.
    pub fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        self.hold(org_id, data_subject_id, None, actor)
    }

    fn hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: Option<&str>,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, epoch) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_keys SET legal_hold = $1, legal_hold_reason = $2, \
                     last_updated_datetime = $3, last_updated_datetime_epoch = $4::bigint, \
                     last_updated_by_sm_memb_id = $5::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $6::text::uuid AND data_subject_id = $7::text::uuid",
                    self.s
                ),
                &[
                    &reason.is_some(),
                    &reason,
                    &now,
                    &epoch,
                    &actor.actor_id,
                    &org_id,
                    &data_subject_id,
                ],
            )
            .map_err(dbe)?;
        if reason.is_none() && n > 0 {
            self.event(
                &mut tx,
                org_id,
                data_subject_id,
                None,
                "hold_released",
                Self::reference(actor, "legal hold released"),
                actor,
            )?;
        }
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    // ------------------------------------------------------------------------- requests

    /// Records an erasure request (for one label, or all) and erases every label in scope whose
    /// constraints have passed on `today` (`YYYY-MM-DD`); the rest is deferred.
    pub fn request_erasure(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        check_ref(request_ref, "request_ref")?;
        if !is_date(today) {
            return Err(ProvisioningError::Invalid("today"));
        }
        let id = self.uuid()?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, epoch) = Self::now();
        tx.execute(
            &format!(
                "INSERT INTO {}.data_subject_erasure_requests (request_id, org_id, data_subject_id, key_label, request_ref, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, \
                 $3::text::uuid, $4, $5, $6, $7::bigint, $8::text::uuid)",
                self.k
            ),
            &[
                &id,
                &org_id,
                &data_subject_id,
                &key_label,
                &request_ref,
                &now,
                &epoch,
                &actor.actor_id,
            ],
        )
        .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            key_label,
            "requested",
            request_ref,
            actor,
        )?;
        let decision = self.process(
            &mut tx,
            &id,
            org_id,
            data_subject_id,
            key_label,
            request_ref,
            today,
            actor,
            true,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(decision)
    }

    /// Erases what has become erasable in up to `limit` pending requests (run daily). Requests
    /// waiting for a trigger or a legal hold are re-checked on every run. Returns what was
    /// erased, so the application can clear the subject's blind indexes for those labels
    /// (`StorageBinding::clear_blind_indexes_for_subject`) and erase its own mapping data.
    pub fn process_due(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        check_actor(actor)?;
        if !is_date(today) {
            return Err(ProvisioningError::Invalid("today"));
        }
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let due = client
            .query(
                &format!(
                    "SELECT request_id::text FROM {}.data_subject_erasure_requests WHERE status = 'pending' \
                     AND (next_due_date IS NULL OR next_due_date <= $1::text::date) ORDER BY request_id LIMIT $2::bigint",
                    self.k
                ),
                &[&today, &i64::from(limit)],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| text(r, 0))
            .collect::<ProvisioningResult<Vec<_>>>()?;
        let mut erased: Vec<ErasedLabel> = Vec::new();
        for request_id in due {
            let mut tx = client.transaction().map_err(dbe)?;
            // Lock the request; a concurrent run may have completed or cancelled it.
            let row = tx
                .query_opt(
                    &format!(
                        "SELECT org_id::text, data_subject_id::text, key_label, request_ref FROM {}.data_subject_erasure_requests \
                         WHERE request_id = $1::text::uuid AND status = 'pending' FOR UPDATE",
                        self.k
                    ),
                    &[&request_id],
                )
                .map_err(dbe)?;
            let Some(row) = row else {
                tx.rollback().map_err(dbe)?;
                continue;
            };
            let (org, subject, label, request_ref) = (
                opt_text(&row, 0)?,
                text(&row, 1)?,
                opt_text(&row, 2)?,
                text(&row, 3)?,
            );
            let d = self.process(
                &mut tx,
                &request_id,
                org.as_deref(),
                &subject,
                label.as_deref(),
                &request_ref,
                today,
                actor,
                false,
            )?;
            erased.extend(d.erased.into_iter().map(|key_label| ErasedLabel {
                request_id: request_id.clone(),
                org_id: org.clone(),
                data_subject_id: subject.clone(),
                key_label,
            }));
            tx.commit().map_err(dbe)?;
        }
        Ok(erased)
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        tx: &mut Transaction<'_>,
        request_id: &str,
        org_id: Option<&str>,
        data_subject_id: &str,
        scope: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
        initial: bool,
    ) -> ProvisioningResult<ErasureDecision> {
        let (k, s) = (&self.k, &self.s);
        let mut labels: Vec<(String, bool)> = tx
            .query(
                &format!(
                    "SELECT key_label, legal_hold FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                     AND data_subject_id = $2::text::uuid AND ($3::text IS NULL OR key_label = $3::text) ORDER BY key_label FOR UPDATE"
                ),
                &[&org_id, &data_subject_id, &scope],
            )
            .map_err(dbe)?
            .iter()
            .map(|r| Ok((text(r, 0)?, col::<bool>(r, 1)?)))
            .collect::<ProvisioningResult<Vec<_>>>()?;
        // A label named in the request is erased (tombstoned) even if it holds no key yet.
        if let Some(l) = scope
            && labels.is_empty()
        {
            labels.push((l.to_owned(), false));
        }
        let rows = tx
            .query(
                &format!(
                    "SELECT key_label, basis_ref, retain_until::text, trigger_name, retain_days_after_trigger,                      trigger_occurred_on::text FROM {k}.data_subject_retention                      WHERE org_id IS NOT DISTINCT FROM $1::text::uuid AND data_subject_id = $2::text::uuid AND status = 'active'"
                ),
                &[&org_id, &data_subject_id],
            )
            .map_err(dbe)?;
        let mut constraints: Vec<RetentionConstraint> = Vec::new();
        for r in &rows {
            let days = col::<Option<i64>>(r, 4)?
                .map(|d| {
                    u32::try_from(d).map_err(|_| {
                        ProvisioningError::Store(StoreError::data("retain_days_after_trigger"))
                    })
                })
                .transpose()?;
            let rule = match (opt_text(r, 2)?, opt_text(r, 3)?, days) {
                (Some(d), _, _) => RetentionRule::Until(d),
                (None, Some(trigger), Some(days)) => RetentionRule::AfterTrigger { trigger, days },
                _ => continue,
            };
            constraints.push(RetentionConstraint {
                key_label: opt_text(r, 0)?,
                basis_ref: text(r, 1)?,
                rule,
                trigger_occurred_on: opt_text(r, 5)?,
            });
        }

        let (now, epoch) = Self::now();
        let mut decision = ErasureDecision {
            request_id: request_id.to_owned(),
            erased: Vec::new(),
            deferred: Vec::new(),
            completed: false,
        };
        let mut next_due: Option<String> = None;
        for (label, legal_hold) in labels {
            match decide(&constraints, &label, legal_hold, today) {
                LabelDecision::Erasable => {
                    tx.execute(
                        &format!(
                            "DELETE FROM {s}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                             AND data_subject_id = $2::text::uuid AND key_label = $3"
                        ),
                        &[&org_id, &data_subject_id, &label],
                    )
                    .map_err(dbe)?;
                    let tombstoned = tx
                        .query_opt(
                            &format!(
                                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                                 AND data_subject_id = $2::text::uuid AND key_label = $3 AND reinstated_datetime IS NULL LIMIT 1"
                            ),
                            &[&org_id, &data_subject_id, &label],
                        )
                        .map_err(dbe)?;
                    if tombstoned.is_none() {
                        tx.execute(
                            &format!(
                                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, request_id, \
                                 erased_datetime, created_by_sm_memb_id) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, \
                                 $5::text::uuid, $6, $7::text::uuid)"
                            ),
                            &[
                                &self.uuid()?,
                                &org_id,
                                &data_subject_id,
                                &label,
                                &request_id,
                                &now,
                                &actor.actor_id,
                            ],
                        )
                        .map_err(dbe)?;
                    }
                    self.event(
                        tx,
                        org_id,
                        data_subject_id,
                        Some(&label),
                        "executed",
                        request_ref,
                        actor,
                    )?;
                    decision.erased.push(label);
                }
                d @ LabelDecision::Deferred { .. } => {
                    if let Some(due) = d.next_due()
                        && next_due.as_ref().is_none_or(|n| due < *n)
                    {
                        next_due = Some(due);
                    }
                    let LabelDecision::Deferred {
                        until,
                        bases,
                        legal_hold,
                    } = d
                    else {
                        continue;
                    };
                    if legal_hold {
                        tx.execute(
                            &format!(
                                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred' WHERE org_id IS NOT DISTINCT FROM \
                                 $1::text::uuid AND data_subject_id = $2::text::uuid AND key_label = $3"
                            ),
                            &[&org_id, &data_subject_id, &label],
                        )
                        .map_err(dbe)?;
                    }
                    if initial {
                        self.event(
                            tx,
                            org_id,
                            data_subject_id,
                            Some(&label),
                            deferral_outcome(legal_hold),
                            request_ref,
                            actor,
                        )?;
                    }
                    decision.deferred.push(Deferral {
                        key_label: label,
                        until,
                        bases,
                        legal_hold,
                    });
                }
            }
        }
        decision.completed = decision.deferred.is_empty();
        let status = if decision.completed {
            "completed"
        } else {
            "pending"
        };
        let completed = decision.completed.then_some(now);
        tx.execute(
            &format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = $1, next_due_date = $2::text::date, \
                 completed_datetime = $3::timestamp, record_version = record_version + 1, last_updated_datetime = $4, \
                 last_updated_datetime_epoch = $5::bigint, last_updated_by_sm_memb_id = $6::text::uuid \
                 WHERE request_id = $7::text::uuid"
            ),
            &[
                &status,
                &next_due,
                &completed,
                &now,
                &epoch,
                &actor.actor_id,
                &request_id,
            ],
        )
        .map_err(dbe)?;
        Ok(decision)
    }

    /// Cancels a pending request.
    pub fn cancel_request(
        &self,
        request_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        check_actor(actor)?;
        check_ref(reason, "reason")?;
        // A malformed identifier cannot name a request (as on MySQL, where it is not found).
        if !pqc_agility_core::ids::is_canonical_uuid(request_id) {
            return Err(ProvisioningError::NotFound("erasure request"));
        }
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let row = tx
            .query_opt(
                &format!(
                    "SELECT org_id::text, data_subject_id::text, key_label, status FROM {k}.data_subject_erasure_requests \
                     WHERE request_id = $1::text::uuid FOR UPDATE"
                ),
                &[&request_id],
            )
            .map_err(dbe)?
            .ok_or(ProvisioningError::NotFound("erasure request"))?;
        let (org, subject, label, status) = (
            opt_text(&row, 0)?,
            text(&row, 1)?,
            opt_text(&row, 2)?,
            text(&row, 3)?,
        );
        if status != "pending" {
            return Err(ProvisioningError::Transition(
                "only a pending request can be cancelled",
            ));
        }
        let (now, epoch) = Self::now();
        tx.execute(
            &format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                 last_updated_datetime = $1, last_updated_datetime_epoch = $2::bigint, last_updated_by_sm_memb_id = $3::text::uuid \
                 WHERE request_id = $4::text::uuid"
            ),
            &[&now, &epoch, &actor.actor_id, &request_id],
        )
        .map_err(dbe)?;
        self.event(
            &mut tx,
            org.as_deref(),
            &subject,
            label.as_deref(),
            "cancelled",
            reason,
            actor,
        )?;
        tx.commit().map_err(dbe)
    }

    /// Lifts the tombstone of a label (the application decided the identifier may be used again);
    /// returns the number of tombstones lifted.
    pub fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        check_actor(actor)?;
        check_subject(org_id, data_subject_id)?;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(dbe)?;
        let (now, _) = Self::now();
        let n = tx
            .execute(
                &format!(
                    "UPDATE {}.data_subject_tombstones SET reinstated_datetime = $1, reinstated_by_sm_memb_id = $2::text::uuid \
                     WHERE org_id IS NOT DISTINCT FROM $3::text::uuid AND data_subject_id = $4::text::uuid AND key_label = $5 \
                     AND reinstated_datetime IS NULL",
                    self.k
                ),
                &[&now, &actor.actor_id, &org_id, &data_subject_id, &key_label],
            )
            .map_err(dbe)?;
        self.event(
            &mut tx,
            org_id,
            data_subject_id,
            Some(key_label),
            "reinstated",
            Self::reference(actor, "reinstated"),
            actor,
        )?;
        tx.commit().map_err(dbe)?;
        Ok(n)
    }

    /// After a restore of `security_subject_keys`, deletes again every subject key erased by an
    /// event at or after `since_epoch_ms` (a backup's time); returns the number of keys deleted.
    /// The events live in `security_keys`, which is backed up separately.
    pub fn replay_erasure_events(&self, since_epoch_ms: u64) -> ProvisioningResult<u64> {
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        let events = client
            .query(
                &format!(
                    "SELECT org_id::text, data_subject_id::text, key_label FROM {}.data_subject_erasure_events \
                     WHERE outcome = 'executed' AND event_datetime_epoch >= $1::bigint ORDER BY erasure_event_id",
                    self.k
                ),
                &[&i64::try_from(since_epoch_ms).unwrap_or(i64::MAX)],
            )
            .map_err(dbe)?;
        let mut deleted: u64 = 0;
        for r in &events {
            let (org, subject, label) = (opt_text(r, 0)?, text(r, 1)?, opt_text(r, 2)?);
            let n = client
                .execute(
                    &format!(
                        "DELETE FROM {}.data_subject_keys WHERE org_id IS NOT DISTINCT FROM $1::text::uuid \
                         AND data_subject_id = $2::text::uuid AND ($3::text IS NULL OR key_label = $3::text)",
                        self.s
                    ),
                    &[&org, &subject, &label],
                )
                .map_err(dbe)?;
            deleted = deleted.saturating_add(n);
        }
        Ok(deleted)
    }
}
