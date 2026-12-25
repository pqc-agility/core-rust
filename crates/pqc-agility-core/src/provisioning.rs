//! Types and rules shared by the provisioning services of every store adapter
//! (`ICryptoAgilityProvisioning`, contracts Section 2).
//!
//! Sans-I/O: requests, settings, results, the audit entry an operation appends, and the allowed
//! lifecycle and workflow transitions. Each database adapter runs these inside its own
//! transactions, so the same request is accepted or refused identically on every database.

use crate::crypto_core::KeyStatus;
use crate::engine::StoreError;
use crate::ids::is_canonical_uuid;

/// Provisioning failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisioningError {
    /// Invalid request (the message names the field, never a secret).
    Invalid(&'static str),
    /// The record does not exist.
    NotFound(&'static str),
    /// The requested lifecycle or state transition is not allowed.
    Transition(&'static str),
    /// Two-person rule: the approver must differ from the requester.
    SameActor,
    /// The algorithm is not a supported registry entry of the required type.
    Algorithm(String),
    /// The assigned policy profiles do not permit the request (or none is assigned).
    Policy(String),
    /// Database or secret-store failure.
    Store(StoreError),
}

impl std::fmt::Display for ProvisioningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid request: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Transition(m) => write!(f, "transition not allowed: {m}"),
            Self::SameActor => f.write_str("the approver must differ from the requester"),
            Self::Algorithm(a) => write!(f, "algorithm not allowed: {a}"),
            Self::Policy(m) => write!(f, "policy: {m}"),
            Self::Store(m) => write!(f, "store failure: {m}"),
        }
    }
}

impl std::error::Error for ProvisioningError {}

impl From<StoreError> for ProvisioningError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// Result type of provisioning operations.
pub type ProvisioningResult<T> = Result<T, ProvisioningError>;

/// Who is acting, for audit and approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorContext {
    /// `sm_memb_id` of the person or service.
    pub actor_id: String,
    /// Change ticket or approval reference.
    pub request_ref: Option<String>,
    /// Correlation identifier for tracing.
    pub correlation_id: String,
}

impl ActorContext {
    /// Both identifiers must be canonical UUIDs.
    pub fn check(&self) -> ProvisioningResult<()> {
        if !is_canonical_uuid(&self.actor_id) {
            return Err(ProvisioningError::Invalid("actor_id"));
        }
        if !is_canonical_uuid(&self.correlation_id) {
            return Err(ProvisioningError::Invalid("correlation_id"));
        }
        Ok(())
    }
}

/// Settings (contracts Section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisioningConfig {
    /// `allow_key_destruction` (default `false`): permits `disabled -> destroyed`.
    pub allow_key_destruction: bool,
    /// `profile = production` (default): refuses the development secret store.
    pub production: bool,
    /// Check new key versions against the assigned policy profiles (default `true`).
    pub enforce_policy: bool,
    /// Provider inventory observations older than this many days before the evaluation date are
    /// ignored by validated-module findings (default 7).
    pub inventory_window_days: u32,
}

impl Default for ProvisioningConfig {
    fn default() -> Self {
        Self {
            allow_key_destruction: false,
            production: true,
            enforce_policy: true,
            inventory_window_days: 7,
        }
    }
}

/// The subject of a profile assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignmentSubject {
    /// Applies to every tenant without its own assignment.
    Default,
    /// A tenant.
    Tenant(String),
    /// A counterparty (policy for its channels).
    Counterparty {
        /// Holding tenant.
        org_id: Option<String>,
        /// The counterparty.
        counterparty_id: String,
    },
}

impl AssignmentSubject {
    /// (`subject_type`, `org_id`, `counterparty_id`), with the identifiers checked.
    pub fn columns(&self) -> ProvisioningResult<(&'static str, Option<&str>, Option<&str>)> {
        let cols = match self {
            Self::Default => ("default", None, None),
            Self::Tenant(org) => ("tenant", Some(org.as_str()), None),
            Self::Counterparty {
                org_id,
                counterparty_id,
            } => (
                "counterparty",
                org_id.as_deref(),
                Some(counterparty_id.as_str()),
            ),
        };
        opt_uuid(cols.1, "org_id")?;
        opt_uuid(cols.2, "counterparty_id")?;
        Ok(cols)
    }
}

/// Result of a policy evaluation run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvaluationReport {
    /// New `proposed` transition actions.
    pub proposed: u64,
    /// Findings already covered by an open action.
    pub already_open: u64,
    /// Tenants with active keys but no assigned profile (and no default).
    pub unassigned_orgs: u64,
    /// Rows that differ from their latest history snapshot.
    pub out_of_band: u64,
    /// Provider inventory observations considered (latest per node, service, and provider).
    pub inventory_observations: u64,
    /// Open actions about a key version that a rotation has since cut over, now `done`.
    pub closed: u64,
}

/// Transition action states that still need work.
pub const ACTION_OPEN_STATES: [&str; 3] = ["proposed", "approved", "in_progress"];

/// Every transition action state.
pub const ACTION_STATES: [&str; 5] = ["proposed", "approved", "in_progress", "done", "dismissed"];

/// Most transition actions one `list_actions` call returns.
pub const MAX_ACTIONS_LISTED: u32 = 500;

/// Which transition actions to list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionFilter {
    /// States to include; empty means the open ones ([`ACTION_OPEN_STATES`]).
    pub states: Vec<String>,
    /// Only this tenant's actions.
    pub org_id: Option<String>,
    /// Only actions about this key label.
    pub key_label: Option<String>,
    /// Paging: only actions after this `action_id` (ids are UUIDv7, so in creation order).
    pub after: Option<String>,
    /// At most this many, 1 to [`MAX_ACTIONS_LISTED`].
    pub limit: u32,
}

impl Default for ActionFilter {
    fn default() -> Self {
        Self {
            states: Vec::new(),
            org_id: None,
            key_label: None,
            after: None,
            limit: 100,
        }
    }
}

impl ActionFilter {
    /// Checks the filter and returns the states to include.
    pub fn checked_states(&self) -> ProvisioningResult<Vec<&str>> {
        opt_uuid(self.org_id.as_deref(), "org_id")?;
        opt_uuid(self.after.as_deref(), "after")?;
        if !(1..=MAX_ACTIONS_LISTED).contains(&self.limit) {
            return Err(ProvisioningError::Invalid("limit (1 to 500)"));
        }
        if self
            .key_label
            .as_deref()
            .is_some_and(|l| l.is_empty() || l.len() > 200)
        {
            return Err(ProvisioningError::Invalid("key_label"));
        }
        if self.states.is_empty() {
            return Ok(ACTION_OPEN_STATES.to_vec());
        }
        self.states
            .iter()
            .map(|s| {
                ACTION_STATES
                    .iter()
                    .copied()
                    .find(|known| known == s)
                    .ok_or(ProvisioningError::Invalid("state"))
            })
            .collect()
    }
}

/// A transition action: a policy finding and the work it asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionAction {
    /// UUIDv7.
    pub action_id: String,
    /// Tenant; `None` for application scope or a deployment finding.
    pub org_id: Option<String>,
    /// Key label the finding concerns, if any.
    pub key_label: Option<String>,
    /// Key version the finding concerns, if any.
    pub key_version: Option<u32>,
    /// `algorithm_not_permitted`, `milestone_due`, `out_of_band_change`, and the others.
    pub finding_type: String,
    /// `violation`, `non_conformance`, `advisory`, or `watch`.
    pub severity: String,
    /// What was found.
    pub description: String,
    /// What to change, when the policy says.
    pub proposed_change: Option<String>,
    /// The authority's date (`YYYY-MM-DD`).
    pub external_due_date: Option<String>,
    /// The planning date, ahead of the authority's (`YYYY-MM-DD`).
    pub internal_due_date: Option<String>,
    /// `proposed`, `approved`, `in_progress`, `done`, or `dismissed`.
    pub state: String,
    /// Why the state was last changed.
    pub state_reason: Option<String>,
    /// When it was found (`YYYY-MM-DD HH:MM:SS`, UTC).
    pub created: String,
}

/// A new lock-step key version set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVersionRequest {
    /// Tenant; `None` for application scope.
    pub org_id: Option<String>,
    /// Purpose label.
    pub key_label: String,
    /// Cipher (`AES-256-CTR`).
    pub encryption_algorithm: String,
    /// KEM for Mode B.
    pub kem_algorithm: Option<String>,
    /// Signature or MAC algorithm.
    pub ds_algorithm: String,
    /// Blind-index MAC, for labels that protect searchable fields.
    pub blind_index_algorithm: Option<String>,
    /// Mode C key-encryption key (Mode A labels only).
    pub subject_kek: bool,
}

impl KeyVersionRequest {
    /// Request checks that need no database.
    pub fn check(&self) -> ProvisioningResult<()> {
        crate::ids::validate_key_label(&self.key_label)
            .map_err(|_| ProvisioningError::Invalid("key_label"))?;
        opt_uuid(self.org_id.as_deref(), "org_id")?;
        if self.subject_kek && self.kem_algorithm.is_some() {
            return Err(ProvisioningError::Invalid(
                "a Mode C KEK requires a Mode A label",
            ));
        }
        Ok(())
    }

    /// Every algorithm the version uses, for the policy check (the Mode C KEK wraps with
    /// `AES-256-KW`).
    pub fn algorithms(&self) -> Vec<&str> {
        let mut out = vec![
            self.encryption_algorithm.as_str(),
            self.ds_algorithm.as_str(),
        ];
        out.extend(self.kem_algorithm.as_deref());
        out.extend(self.blind_index_algorithm.as_deref());
        if self.subject_kek {
            out.push("AES-256-KW");
        }
        out
    }
}

/// Field policy to insert or update (`field_crypto_policies`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPolicySpec {
    /// `service_name`.
    pub service_name: String,
    /// `table_name`.
    pub table_name: String,
    /// `column_name`.
    pub column_name: String,
    /// `classification`.
    pub classification: String,
    /// `key_label`.
    pub key_label: String,
    /// `key_scope = data_subject`.
    pub data_subject_scope: bool,
    /// `blind_index_mode`.
    pub blind_index_mode: String,
    /// `normalization_rule`.
    pub normalization_rule: Option<String>,
    /// `compound_bi_columns_json`.
    pub compound_columns: Vec<String>,
    /// `status = active` (otherwise `retired`).
    pub active: bool,
}

/// Wire channel policy to insert or update (`wire_channel_policies`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePolicySpec {
    /// Tenant.
    pub org_id: Option<String>,
    /// Counterparty; `None` for internal traffic.
    pub counterparty_id: Option<String>,
    /// `b2b`, `ws`, `wt`, `webhook`.
    pub channel: String,
    /// `inbound`, `outbound`, `both`.
    pub direction: String,
    /// Own signing key label.
    pub signer_key_label: String,
    /// Payload protection key label.
    pub recipient_key_label: String,
    /// Replay window.
    pub replay_window_seconds: u32,
    /// `enabled`.
    pub enabled: bool,
}

/// A partner's public keys for one label and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterpartyKeyImport {
    /// The counterparty.
    pub counterparty_id: String,
    /// Label the partner uses in envelopes.
    pub key_label: String,
    /// Version the partner uses in envelopes.
    pub key_version: u32,
    /// KEM public key, with the cipher and KEM algorithm (to encrypt to the partner).
    pub encryption: Option<(String, String, Vec<u8>)>,
    /// Signature public key with its algorithm (to verify the partner).
    pub signature: Option<(String, Vec<u8>)>,
}

/// One audit event an operation appends (the adapter adds the identifier, actor, time, and the
/// chain hashes).
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry<'a> {
    /// `event_type`.
    pub event_type: &'a str,
    /// Tenant.
    pub org_id: Option<&'a str>,
    /// Key label.
    pub key_label: Option<&'a str>,
    /// Key version.
    pub key_version: Option<u32>,
    /// Changed table.
    pub target_table: Option<&'a str>,
    /// Changed row.
    pub target_id: Option<&'a str>,
    /// Previous value.
    pub old_value: Option<&'a str>,
    /// New value.
    pub new_value: Option<&'a str>,
    /// Details (an object; the adapter adds `correlation_id`).
    pub details: serde_json::Value,
}

impl<'a> AuditEntry<'a> {
    /// An entry of a type with no other fields.
    pub fn new(event_type: &'a str) -> Self {
        Self {
            event_type,
            org_id: None,
            key_label: None,
            key_version: None,
            target_table: None,
            target_id: None,
            old_value: None,
            new_value: None,
            details: serde_json::Value::Null,
        }
    }
}

/// Tables whose rows have append-only history (table, primary key column).
pub const TRACKED_TABLES: [(&str, &str); 8] = [
    ("message_encryption_keys", "mek_id"),
    ("message_digital_signature_keys", "mdsk_id"),
    ("message_blind_index_keys", "mbik_id"),
    ("counterparties", "counterparty_id"),
    ("field_crypto_policies", "field_policy_id"),
    ("wire_channel_policies", "wire_policy_id"),
    ("rotation_jobs", "rotation_job_id"),
    ("crypto_transition_actions", "action_id"),
];

/// Metadata columns of every history table (the rest mirror the tracked table).
pub const HISTORY_META: [&str; 6] = [
    "history_id",
    "change_type",
    "changed_datetime",
    "changed_datetime_epoch",
    "changed_by_sm_memb_id",
    "audit_event_id",
];

/// The audit chain name.
pub const AUDIT_CHAIN: &str = "key_lifecycle_audit_log";

/// The database value of a key status.
pub fn status_str(s: KeyStatus) -> &'static str {
    match s {
        KeyStatus::Active => "active",
        KeyStatus::VerifyDecryptOnly => "verify_decrypt_only",
        KeyStatus::CompromisedRevoked => "compromised_revoked",
        KeyStatus::Disabled => "disabled",
        KeyStatus::Destroyed => "destroyed",
    }
}

/// Key lifecycle: `active -> verify_decrypt_only -> disabled`; any (except `destroyed`) `->
/// compromised_revoked`; `disabled -> destroyed` only with `allow_key_destruction`.
pub fn check_key_status_change(
    from: &str,
    to: &str,
    allow_key_destruction: bool,
) -> ProvisioningResult<()> {
    let allowed = match (from, to) {
        ("active", "verify_decrypt_only") | ("verify_decrypt_only", "disabled") => true,
        ("destroyed", _) => false,
        (_, "compromised_revoked") => from != "compromised_revoked",
        ("disabled", "destroyed") => {
            if !allow_key_destruction {
                return Err(ProvisioningError::Transition(
                    "key destruction is disabled (allow_key_destruction = false)",
                ));
            }
            true
        }
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(ProvisioningError::Transition(
            "not an allowed key status transition",
        ))
    }
}

/// Transition actions: `proposed -> approved | dismissed`, `approved -> in_progress | done |
/// dismissed`, `in_progress -> done | dismissed`.
pub fn check_action_state_change(from: &str, to: &str) -> ProvisioningResult<()> {
    if matches!(
        (from, to),
        ("proposed", "approved" | "dismissed")
            | ("approved", "in_progress" | "done" | "dismissed")
            | ("in_progress", "done" | "dismissed")
    ) {
        Ok(())
    } else {
        Err(ProvisioningError::Transition(
            "not an allowed transition action state change",
        ))
    }
}

/// Rotation job states from which a job can be cancelled.
pub const ROTATION_CANCELLABLE: [&str; 6] = [
    "planned",
    "approved",
    "running",
    "validating",
    "ready_for_cutover",
    "failed",
];

/// A rotation job step: the current state must be one of `from_states`; an approval must come
/// from someone other than the person who planned the job.
pub fn check_rotation_step(
    state: &str,
    from_states: &[&str],
    approve: bool,
    triggered_by: &str,
    actor: &ActorContext,
) -> ProvisioningResult<()> {
    if !from_states.contains(&state) {
        return Err(ProvisioningError::Transition(
            "rotation job is not in a state that allows this step",
        ));
    }
    if approve && triggered_by == actor.actor_id {
        return Err(ProvisioningError::SameActor);
    }
    Ok(())
}

/// A counterparty status: `active`, `suspended`, `offboarded`; an offboarded one cannot change.
pub fn check_counterparty_status_change(
    from: &str,
    to: &str,
    reason: &str,
) -> ProvisioningResult<()> {
    if !["active", "suspended", "offboarded"].contains(&to) || reason.trim().is_empty() {
        return Err(ProvisioningError::Invalid("status or reason"));
    }
    if from == "offboarded" {
        return Err(ProvisioningError::Transition(
            "an offboarded counterparty cannot change status",
        ));
    }
    Ok(())
}

/// An optional identifier must be a canonical UUID.
pub fn opt_uuid(v: Option<&str>, field: &'static str) -> ProvisioningResult<()> {
    match v {
        Some(id) if !is_canonical_uuid(id) => Err(ProvisioningError::Invalid(field)),
        _ => Ok(()),
    }
}

/// Lowercase hexadecimal.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A stored 64-character row hash.
pub fn unhex32(s: &str) -> ProvisioningResult<[u8; 32]> {
    let mut out = [0u8; 32];
    if s.len() != 64 || !s.is_ascii() {
        return Err(ProvisioningError::Store(StoreError::data(
            "malformed row hash",
        )));
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let at = i
            .checked_mul(2)
            .ok_or(ProvisioningError::Store(StoreError::data("hash")))?;
        let byte = s
            .get(at..at.saturating_add(2))
            .ok_or(ProvisioningError::Store(StoreError::data("hash")))?;
        *slot = u8::from_str_radix(byte, 16)
            .map_err(|_| ProvisioningError::Store(StoreError::data("malformed row hash")))?;
    }
    Ok(out)
}

/// Clips text to `max` characters (description columns).
pub fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The out-of-band finding for a row that differs from its latest history snapshot.
pub fn out_of_band_finding(
    profile: &crate::policy::Profile,
    table: &str,
    row_id: &str,
) -> crate::policy::Finding {
    crate::policy::Finding {
        finding_type: crate::policy::FindingType::OutOfBandChange,
        severity: crate::policy::Severity::NonConformance,
        profile: profile.name.clone(),
        profile_id: profile.id.clone(),
        org_id: None,
        key_label: None,
        key_version: None,
        algorithm: None,
        publication: None,
        publication_id: None,
        rule_id: None,
        milestone: None,
        requirement: None,
        description: format!(
            "{table} row {row_id} differs from its latest history snapshot (changed outside the library)"
        ),
        proposed_change: Some(
            "review the change; restore the row or record it through the provisioning service"
                .into(),
        ),
        external_due_date: None,
        internal_due_date: None,
    }
}

/// Deployment findings repeat for every tenant that shares a profile: keeps one of each.
pub fn dedupe_findings(findings: &mut Vec<crate::policy::Finding>) {
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|f| {
        seen.insert((
            f.profile_id.clone(),
            f.org_id.clone(),
            f.finding_type,
            f.description.clone(),
        ))
    });
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn key_status_lifecycle() {
        check_key_status_change("active", "verify_decrypt_only", false).unwrap();
        check_key_status_change("verify_decrypt_only", "disabled", false).unwrap();
        check_key_status_change("disabled", "compromised_revoked", false).unwrap();
        assert!(check_key_status_change("active", "disabled", false).is_err());
        assert!(check_key_status_change("destroyed", "compromised_revoked", false).is_err());
        assert!(
            check_key_status_change("compromised_revoked", "compromised_revoked", false).is_err()
        );
        assert!(check_key_status_change("disabled", "destroyed", false).is_err());
        check_key_status_change("disabled", "destroyed", true).unwrap();
    }

    #[test]
    fn workflows() {
        check_action_state_change("proposed", "approved").unwrap();
        assert!(check_action_state_change("done", "approved").is_err());
        let a = ActorContext {
            actor_id: "0190f1a2-0000-7000-8000-000000000001".into(),
            request_ref: None,
            correlation_id: "0190f1a2-0000-7000-8000-000000000002".into(),
        };
        a.check().unwrap();
        assert_eq!(
            check_rotation_step("planned", &["planned"], true, &a.actor_id, &a),
            Err(ProvisioningError::SameActor)
        );
        assert!(check_counterparty_status_change("offboarded", "active", "x").is_err());
        assert_eq!(unhex32(&hex(&[7u8; 32])).unwrap(), [7u8; 32]);
        assert!(unhex32("zz").is_err());
    }
}
