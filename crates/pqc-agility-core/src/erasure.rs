//! Types and request checks shared by the erasure services of every store adapter
//! (`IErasureService`, Blueprint Section 9.8). The retention decision itself is
//! [`crate::retention::decide`].

use crate::ids::{is_canonical_uuid, validate_key_label};
use crate::provisioning::{ProvisioningError, ProvisioningResult};
use crate::retention::{RetentionRule, is_date};

/// Why a label is still kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deferral {
    /// Key label.
    pub key_label: String,
    /// Last retained day; `None` while a trigger or a legal hold is outstanding.
    pub until: Option<String>,
    /// Basis references of the constraints still in force.
    pub bases: Vec<String>,
    /// A legal hold applies.
    pub legal_hold: bool,
}

/// A label erased by the scheduled job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasedLabel {
    /// The request.
    pub request_id: String,
    /// Organization.
    pub org_id: Option<String>,
    /// Data subject.
    pub data_subject_id: String,
    /// Key label.
    pub key_label: String,
}

/// Outcome of a request (or of processing it again).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureDecision {
    /// The request.
    pub request_id: String,
    /// Labels erased by this call.
    pub erased: Vec<String>,
    /// Labels still kept.
    pub deferred: Vec<Deferral>,
    /// Every label in scope has been erased.
    pub completed: bool,
}

/// The subject (and tenant, if any) must be canonical UUIDs.
pub fn check_subject(org_id: Option<&str>, data_subject_id: &str) -> ProvisioningResult<()> {
    if !is_canonical_uuid(data_subject_id) || org_id.is_some_and(|o| !is_canonical_uuid(o)) {
        return Err(ProvisioningError::Invalid("org_id or data_subject_id"));
    }
    Ok(())
}

/// A reference (basis, request, reason) is 1 to 200 characters.
pub fn check_ref(r: &str, field: &'static str) -> ProvisioningResult<()> {
    if r.trim().is_empty() || r.chars().count() > 200 {
        return Err(ProvisioningError::Invalid(field));
    }
    Ok(())
}

/// The stored columns of a retention rule: (`retain_until`, `trigger_name`,
/// `retain_days_after_trigger`). A trigger name is lowercase letters, digits, and underscores,
/// starting with a letter.
pub fn retention_rule_columns(
    rule: &RetentionRule,
) -> ProvisioningResult<(Option<&str>, Option<&str>, Option<u32>)> {
    match rule {
        RetentionRule::Until(d) if is_date(d) => Ok((Some(d.as_str()), None, None)),
        RetentionRule::AfterTrigger { trigger, days }
            if trigger.starts_with(|c: char| c.is_ascii_lowercase())
                && trigger
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            Ok((None, Some(trigger.as_str()), Some(*days)))
        }
        _ => Err(ProvisioningError::Invalid("retention rule")),
    }
}

/// An optional key label must be valid.
pub fn check_optional_label(key_label: Option<&str>) -> ProvisioningResult<()> {
    if let Some(l) = key_label {
        validate_key_label(l).map_err(|_| ProvisioningError::Invalid("key_label"))?;
    }
    Ok(())
}

/// The event outcome recorded when a label is deferred.
pub fn deferral_outcome(legal_hold: bool) -> &'static str {
    if legal_hold {
        "deferred_legal_hold"
    } else {
        "deferred_retention"
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn checks() {
        assert!(check_subject(None, "not-a-uuid").is_err());
        check_subject(None, "0190f1a2-0000-7000-8000-000000000001").unwrap();
        assert!(check_ref("", "x").is_err());
        assert!(check_ref(&"a".repeat(201), "x").is_err());
        assert_eq!(
            retention_rule_columns(&RetentionRule::Until("2030-12-31".into())).unwrap(),
            (Some("2030-12-31"), None, None)
        );
        let rule = RetentionRule::AfterTrigger {
            trigger: "loan_settled".into(),
            days: 30,
        };
        assert_eq!(
            retention_rule_columns(&rule).unwrap(),
            (None, Some("loan_settled"), Some(30))
        );
        for bad in ["", "Loan", "9x", "loan-settled"] {
            let rule = RetentionRule::AfterTrigger {
                trigger: bad.into(),
                days: 1,
            };
            assert!(retention_rule_columns(&rule).is_err(), "{bad}");
        }
    }
}
