//! Retention-aware erasure service (`IErasureService`, Blueprint Section 9.8) for MySQL.
//!
//! Runs under the erasure operator credential (`pqca_erasure_operator`). The application supplies
//! retention constraints with a basis reference; the library interprets no regulation. Each
//! operation is one transaction across `security_subject_keys` and `security_keys` and appends to
//! `data_subject_erasure_events`:
//!
//! * a request is recorded at once; every key label in scope whose constraints have passed (and
//!   that has no legal hold) is erased: the wrapped subject key is deleted and a tombstone written;
//!   the remaining labels are deferred and the request records when to look again;
//! * [`MySqlErasureService::process_due`] (a scheduled job) completes deferred requests when due;
//! * a tombstone keeps the surrogate identifier and blocks new subject keys until reinstated;
//! * [`MySqlErasureService::replay_erasure_events`] re-applies executed erasures after a restore.
//!
//! The application clears the subject's blind indexes in its own stores and erases its own
//! mapping data (e.g., email to identifier).

use std::sync::Arc;

use mysql::prelude::Queryable;
use mysql::{Transaction, TxOpts};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::StoreError;
use pqc_agility_core::erasure::{
    check_optional_label, check_ref, check_subject, deferral_outcome, retention_rule_columns,
};
use pqc_agility_core::retention::{
    LabelDecision, RetentionConstraint, RetentionRule, decide, is_date,
};

use crate::provisioning::{ActorContext, ProvisioningError, ProvisioningResult};

// The result types are shared with the other store adapters.
use crate::{ident, time};
pub use pqc_agility_core::erasure::{Deferral, ErasedLabel, ErasureDecision};

fn dbe(e: mysql::Error) -> ProvisioningError {
    ProvisioningError::Store(crate::db(e))
}

/// The erasure service.
pub struct MySqlErasureService {
    pool: crate::MySqlPool,
    k: String,
    s: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for MySqlErasureService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MySqlErasureService")
    }
}

type ConstraintRow = (
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<String>,
);

fn check_actor(actor: &ActorContext) -> ProvisioningResult<()> {
    actor
        .check()
        .map_err(|_| ProvisioningError::Invalid("actor_id or correlation_id"))
}

impl MySqlErasureService {
    /// Uses `pool` (erasure operator credential); schemas are normally `security_keys` and
    /// `security_subject_keys`.
    pub fn new(
        pool: crate::MySqlPool,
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

    fn uuid(&self) -> ProvisioningResult<String> {
        self.chain
            .new_uuid_v7(time::now_ms())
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
        let ms = time::now_ms();
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            org_id.into(),
            data_subject_id.into(),
            key_label.into(),
            outcome.into(),
            request_ref.chars().take(200).collect::<String>().into(),
            actor.actor_id.as_str().into(),
            time::datetime(ms).into(),
            i64::try_from(ms).unwrap_or(i64::MAX).into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {}.data_subject_erasure_events (erasure_event_id, org_id, data_subject_id, key_label, outcome, \
                 request_ref, actor_sm_memb_id, event_datetime, event_datetime_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
        )
        .map_err(dbe)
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
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let ms = time::now_ms();
        let (now, epoch) = (time::datetime(ms), i64::try_from(ms).unwrap_or(i64::MAX));
        let existing: Option<String> = tx
            .exec_first(
                format!(
                    "SELECT retention_id FROM {k}.data_subject_retention WHERE org_id <=> ? AND data_subject_id = ? \
                     AND key_label <=> ? AND basis_ref = ? FOR UPDATE"
                ),
                (org_id, data_subject_id, key_label, basis_ref),
            )
            .map_err(dbe)?;
        let id = match existing {
            Some(id) => {
                let params: Vec<mysql::Value> = vec![
                    until.into(),
                    trigger.into(),
                    days.into(),
                    now.as_str().into(),
                    epoch.into(),
                    actor.actor_id.as_str().into(),
                    id.as_str().into(),
                ];
                tx.exec_drop(
                    format!(
                        "UPDATE {k}.data_subject_retention SET retain_until = ?, trigger_name = ?, retain_days_after_trigger = ?, \
                         trigger_occurred_on = NULL, status = 'active', record_version = record_version + 1, last_updated_datetime = ?, \
                         last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE retention_id = ?"
                    ),
                    params,
                )
                .map_err(dbe)?;
                id
            }
            None => {
                let id = self.uuid()?;
                let params: Vec<mysql::Value> = vec![
                    id.as_str().into(),
                    org_id.into(),
                    data_subject_id.into(),
                    key_label.into(),
                    basis_ref.into(),
                    until.into(),
                    trigger.into(),
                    days.into(),
                    now.as_str().into(),
                    epoch.into(),
                    actor.actor_id.as_str().into(),
                ];
                tx.exec_drop(
                    format!(
                        "INSERT INTO {k}.data_subject_retention (retention_id, org_id, data_subject_id, key_label, basis_ref, retain_until, \
                         trigger_name, retain_days_after_trigger, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    params,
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let ms = time::now_ms();
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_retention SET trigger_occurred_on = ?, record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND trigger_name = ? AND status = 'active' AND trigger_occurred_on IS NULL",
                self.k
            ),
            (occurred_on, time::datetime(ms), i64::try_from(ms).unwrap_or(i64::MAX), &actor.actor_id, org_id, data_subject_id, trigger_name),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let ms = time::now_ms();
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_retention SET status = 'released', record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label <=> ? AND basis_ref = ? AND status = 'active'",
                self.k
            ),
            (time::datetime(ms), i64::try_from(ms).unwrap_or(i64::MAX), &actor.actor_id, org_id, data_subject_id, key_label, basis_ref),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let ms = time::now_ms();
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_keys SET legal_hold = ?, legal_hold_reason = ?, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ?",
                self.s
            ),
            (
                reason.is_some(),
                reason,
                time::datetime(ms),
                i64::try_from(ms).unwrap_or(i64::MAX),
                &actor.actor_id,
                org_id,
                data_subject_id,
            ),
        )
        .map_err(dbe)?;
        // Every matched row changes (the update time), so this is the number of keys.
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let ms = time::now_ms();
        let params: Vec<mysql::Value> = vec![
            id.as_str().into(),
            org_id.into(),
            data_subject_id.into(),
            key_label.into(),
            request_ref.into(),
            time::datetime(ms).into(),
            i64::try_from(ms).unwrap_or(i64::MAX).into(),
            actor.actor_id.as_str().into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {}.data_subject_erasure_requests (request_id, org_id, data_subject_id, key_label, request_ref, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let due: Vec<String> = conn
            .exec(
                format!(
                    "SELECT request_id FROM {}.data_subject_erasure_requests WHERE status = 'pending' \
                     AND (next_due_date IS NULL OR next_due_date <= ?) ORDER BY request_id LIMIT ?",
                    self.k
                ),
                (today, limit),
            )
            .map_err(dbe)?;
        let mut erased: Vec<ErasedLabel> = Vec::new();
        for request_id in due {
            let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
            // Lock the request; a concurrent run may have completed or cancelled it.
            let row: Option<(Option<String>, String, Option<String>, String)> = tx
                .exec_first(
                    format!(
                        "SELECT org_id, data_subject_id, key_label, request_ref FROM {}.data_subject_erasure_requests \
                         WHERE request_id = ? AND status = 'pending' FOR UPDATE",
                        self.k
                    ),
                    (&request_id,),
                )
                .map_err(dbe)?;
            let Some((org, subject, label, request_ref)) = row else {
                tx.rollback().map_err(dbe)?;
                continue;
            };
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
            .exec(
                format!(
                    "SELECT key_label, legal_hold FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? \
                     AND (? IS NULL OR key_label = ?) ORDER BY key_label FOR UPDATE"
                ),
                (org_id, data_subject_id, scope, scope),
            )
            .map_err(dbe)?;
        // A label named in the request is erased (tombstoned) even if it holds no key yet.
        if let Some(l) = scope
            && labels.is_empty()
        {
            labels.push((l.to_owned(), false));
        }
        let rows: Vec<ConstraintRow> = tx
            .exec(
                format!(
                    "SELECT key_label, basis_ref, CAST(retain_until AS CHAR), trigger_name, retain_days_after_trigger, \
                     CAST(trigger_occurred_on AS CHAR) FROM {k}.data_subject_retention \
                     WHERE org_id <=> ? AND data_subject_id = ? AND status = 'active'"
                ),
                (org_id, data_subject_id),
            )
            .map_err(dbe)?;
        let constraints: Vec<RetentionConstraint> = rows
            .into_iter()
            .filter_map(|(key_label, basis_ref, until, trigger, days, occurred)| {
                let rule = match (until, trigger, days) {
                    (Some(d), _, _) => RetentionRule::Until(d),
                    (None, Some(trigger), Some(days)) => {
                        RetentionRule::AfterTrigger { trigger, days }
                    }
                    _ => return None,
                };
                Some(RetentionConstraint {
                    key_label,
                    basis_ref,
                    rule,
                    trigger_occurred_on: occurred,
                })
            })
            .collect();

        let ms = time::now_ms();
        let (now, epoch) = (time::datetime(ms), i64::try_from(ms).unwrap_or(i64::MAX));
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
                    tx.exec_drop(
                        format!("DELETE FROM {s}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ?"),
                        (org_id, data_subject_id, &label),
                    )
                    .map_err(dbe)?;
                    let tombstoned: Option<u8> = tx
                        .exec_first(
                            format!(
                                "SELECT 1 FROM {k}.data_subject_tombstones WHERE org_id <=> ? AND data_subject_id = ? \
                                 AND key_label = ? AND reinstated_datetime IS NULL LIMIT 1"
                            ),
                            (org_id, data_subject_id, &label),
                        )
                        .map_err(dbe)?;
                    if tombstoned.is_none() {
                        let params: Vec<mysql::Value> = vec![
                            self.uuid()?.into(),
                            org_id.into(),
                            data_subject_id.into(),
                            label.as_str().into(),
                            request_id.into(),
                            now.as_str().into(),
                            actor.actor_id.as_str().into(),
                        ];
                        tx.exec_drop(
                            format!(
                                "INSERT INTO {k}.data_subject_tombstones (tombstone_id, org_id, data_subject_id, key_label, request_id, \
                                 erased_datetime, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)"
                            ),
                            params,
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
                        tx.exec_drop(
                            format!(
                                "UPDATE {s}.data_subject_keys SET status = 'erasure_deferred' WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ?"
                            ),
                            (org_id, data_subject_id, &label),
                        )
                        .map_err(dbe)?;
                    }
                    if initial {
                        let outcome = deferral_outcome(legal_hold);
                        self.event(
                            tx,
                            org_id,
                            data_subject_id,
                            Some(&label),
                            outcome,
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
        tx.exec_drop(
            format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = ?, next_due_date = ?, completed_datetime = ?, \
                 record_version = record_version + 1, last_updated_datetime = ?, last_updated_datetime_epoch = ?, \
                 last_updated_by_sm_memb_id = ? WHERE request_id = ?"
            ),
            (status, next_due, decision.completed.then(|| now.clone()), &now, epoch, &actor.actor_id, request_id),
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
        let k = &self.k;
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        let row: Option<(Option<String>, String, Option<String>, String)> = tx
            .exec_first(
                format!(
                    "SELECT org_id, data_subject_id, key_label, status FROM {k}.data_subject_erasure_requests WHERE request_id = ? FOR UPDATE"
                ),
                (request_id,),
            )
            .map_err(dbe)?;
        let (org, subject, label, status) =
            row.ok_or(ProvisioningError::NotFound("erasure request"))?;
        if status != "pending" {
            return Err(ProvisioningError::Transition(
                "only a pending request can be cancelled",
            ));
        }
        let ms = time::now_ms();
        tx.exec_drop(
            format!(
                "UPDATE {k}.data_subject_erasure_requests SET status = 'cancelled', record_version = record_version + 1, \
                 last_updated_datetime = ?, last_updated_datetime_epoch = ?, last_updated_by_sm_memb_id = ? WHERE request_id = ?"
            ),
            (time::datetime(ms), i64::try_from(ms).unwrap_or(i64::MAX), &actor.actor_id, request_id),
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(dbe)?;
        tx.exec_drop(
            format!(
                "UPDATE {}.data_subject_tombstones SET reinstated_datetime = ?, reinstated_by_sm_memb_id = ? \
                 WHERE org_id <=> ? AND data_subject_id = ? AND key_label = ? AND reinstated_datetime IS NULL",
                self.k
            ),
            (time::datetime(time::now_ms()), &actor.actor_id, org_id, data_subject_id, key_label),
        )
        .map_err(dbe)?;
        let n = tx.affected_rows();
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
        let mut conn = self.pool.get_conn().map_err(dbe)?;
        let events: Vec<(Option<String>, String, Option<String>)> = conn
            .exec(
                format!(
                    "SELECT org_id, data_subject_id, key_label FROM {}.data_subject_erasure_events \
                     WHERE outcome = 'executed' AND event_datetime_epoch >= ? ORDER BY erasure_event_id",
                    self.k
                ),
                (i64::try_from(since_epoch_ms).unwrap_or(i64::MAX),),
            )
            .map_err(dbe)?;
        let mut deleted: u64 = 0;
        for (org, subject, label) in events {
            conn.exec_drop(
                format!(
                    "DELETE FROM {}.data_subject_keys WHERE org_id <=> ? AND data_subject_id = ? AND (? IS NULL OR key_label = ?)",
                    self.s
                ),
                (org.as_deref(), &subject, label.as_deref(), label.as_deref()),
            )
            .map_err(dbe)?;
            deleted = deleted.saturating_add(conn.affected_rows());
        }
        Ok(deleted)
    }
}
