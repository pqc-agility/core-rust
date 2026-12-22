//! Retention-aware erasure (Blueprint Section 9.8) from the deployment configuration.
//!
//! The erasure service runs under its own database user (the `pqca_erasure_operator` role): the
//! configuration's `database.env_prefix` names that user's settings. Retention comes first:
//! a label is erased only when no retention rule and no legal hold keeps it.

use pqc_agility_core::provisioning::{ActorContext, ProvisioningResult};

pub use pqc_agility_core::erasure::{Deferral, ErasedLabel, ErasureDecision};
pub use pqc_agility_core::retention::RetentionRule;

use crate::{DatabaseKind, Deployment, Result};

/// The erasure service over the configured database (erasure operator credential).
pub enum Erasure {
    /// PostgreSQL.
    Postgres(pqc_agility_store_postgres::erasure::PgErasureService),
    /// MySQL or MariaDB.
    MySql(pqc_agility_store_mysql::erasure::MySqlErasureService),
}

impl std::fmt::Debug for Erasure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Postgres(_) => "Erasure(PostgreSQL)",
            Self::MySql(_) => "Erasure(MySQL)",
        })
    }
}

macro_rules! both {
    ($self:ident, $s:ident => $call:expr) => {
        match $self {
            Self::Postgres($s) => $call,
            Self::MySql($s) => $call,
        }
    };
}

impl Erasure {
    /// Opens the erasure service from a deployment configuration; the key and subject-key
    /// schemas come from `{env_prefix}_KEYS_SCHEMA` and `{env_prefix}_SUBJECT_SCHEMA`.
    pub fn from_config(config_json: &str) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let chain = d.chain()?;
        Ok(if d.database == DatabaseKind::Postgres {
            let cfg = d.pg_config()?;
            Self::Postgres(pqc_agility_store_postgres::erasure::PgErasureService::new(
                cfg.pool()?,
                &cfg.keys_schema,
                &cfg.subject_schema,
                chain,
            )?)
        } else {
            let cfg = d.mysql_config()?;
            Self::MySql(pqc_agility_store_mysql::erasure::MySqlErasureService::new(
                cfg.pool()?,
                &cfg.keys_schema,
                &cfg.subject_schema,
                chain,
            )?)
        })
    }

    /// Records a retention rule for a data subject (`key_label` `None`: every label); returns
    /// the constraint identifier.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::ActorContext;
    /// # use pqc_agility::erasure::{Erasure, RetentionRule};
    /// # fn example(erasure: &Erasure, actor: &ActorContext, org_id: &str, customer_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // Anti-money-laundering records are kept until the end of 2031.
    /// erasure.set_retention(Some(org_id), customer_id, Some("kyc-pii"), "AML record keeping",
    ///     &RetentionRule::Until("2031-12-31".into()), actor)?;
    /// // The customer asks to be forgotten: what can go goes now, the rest is deferred.
    /// let decision = erasure.request_erasure(Some(org_id), customer_id, None, "DSR-2026-001",
    ///     "2026-12-22", actor)?;
    /// println!("erased {:?}, kept {}", decision.erased, decision.deferred.len());
    /// // A scheduled job completes deferred erasures once their retention ends.
    /// let erased = erasure.process_due("2032-01-01", 100, actor)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Erasure with retention](https://pqcagility.dev/docs/guides/erasure/).
    pub fn set_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        rule: &RetentionRule,
        actor: &ActorContext,
    ) -> ProvisioningResult<String> {
        both!(self, s => s.set_retention(org_id, data_subject_id, key_label, basis_ref, rule, actor))
    }

    /// Records that the application's trigger occurred (e.g., `loan_settled` on the settlement
    /// date, for `RetentionRule::AfterTrigger`); returns the number of constraints whose
    /// retention period now runs.
    pub fn record_trigger(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        trigger_name: &str,
        occurred_on: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.record_trigger(org_id, data_subject_id, trigger_name, occurred_on, actor))
    }

    /// Releases a retention rule (e.g., the obligation ended early); returns the number released.
    pub fn release_retention(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        basis_ref: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.release_retention(org_id, data_subject_id, key_label, basis_ref, actor))
    }

    /// Requests erasure (`key_label` `None`: every label): erases what no rule or legal hold
    /// keeps, and defers the rest.
    pub fn request_erasure(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: Option<&str>,
        request_ref: &str,
        today: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<ErasureDecision> {
        both!(self, s => s.request_erasure(org_id, data_subject_id, key_label, request_ref, today, actor))
    }

    /// The scheduled job: erases deferred labels whose retention has ended (at most `limit`
    /// requests); returns the labels erased, so the application can clear their blind indexes.
    pub fn process_due(
        &self,
        today: &str,
        limit: u32,
        actor: &ActorContext,
    ) -> ProvisioningResult<Vec<ErasedLabel>> {
        both!(self, s => s.process_due(today, limit, actor))
    }

    /// Cancels a pending request.
    pub fn cancel_request(
        &self,
        request_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<()> {
        both!(self, s => s.cancel_request(request_id, reason, actor))
    }

    /// Places a legal hold on every key of a data subject; erasure of those keys is deferred
    /// until the hold is released. The reason must not contain personal data. Returns the number
    /// of keys held.
    pub fn set_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        reason: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.set_legal_hold(org_id, data_subject_id, reason, actor))
    }

    /// Releases a data subject's legal hold; a deferred erasure then runs at the next
    /// [`Self::process_due`]. Returns the number of keys released.
    pub fn release_legal_hold(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.release_legal_hold(org_id, data_subject_id, actor))
    }

    /// Lifts the tombstone of an erased label (the application decided the identifier may be
    /// used again); returns the number of tombstones lifted.
    pub fn reinstate(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_label: &str,
        actor: &ActorContext,
    ) -> ProvisioningResult<u64> {
        both!(self, s => s.reinstate(org_id, data_subject_id, key_label, actor))
    }
}
