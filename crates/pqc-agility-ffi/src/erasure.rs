//! The erasure handle: retention-aware erasure (Blueprint Section 9.8) under the erasure
//! operator's own database user (`pqca_erasure_operator`).

use pqca::erasure::{Deferral, ErasedLabel, Erasure, RetentionRule};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{FfiError, FfiResult, actor, opt_str, opt_u32, parse, str_field, u32_field};

/// The erasure handle (erasure operator credential).
pub struct ErasureHandle {
    inner: Erasure,
}

impl std::fmt::Debug for ErasureHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErasureHandle")
    }
}

/// `{"until": "YYYY-MM-DD"}` or `{"trigger": "loan_settled", "days": 30}`.
fn rule(req: &Value) -> FfiResult<RetentionRule> {
    let r = req
        .get("rule")
        .filter(|v| v.is_object())
        .ok_or_else(|| FfiError::request("rule is required"))?;
    match (opt_str(r, "until")?, opt_str(r, "trigger")?) {
        (Some(until), None) if r.get("days").is_none() => Ok(RetentionRule::Until(until.into())),
        (None, Some(trigger)) => Ok(RetentionRule::AfterTrigger {
            trigger: trigger.into(),
            days: u32_field(r, "days")?,
        }),
        _ => Err(FfiError::request(
            "rule is {\"until\": date} or {\"trigger\": name, \"days\": n}",
        )),
    }
}

fn deferral_json(d: &Deferral) -> Value {
    json!({
        "key_label": d.key_label,
        "until": d.until,
        "bases": d.bases,
        "legal_hold": d.legal_hold,
    })
}

fn erased_json(e: &ErasedLabel) -> Value {
    json!({
        "request_id": e.request_id,
        "org_id": e.org_id,
        "data_subject_id": e.data_subject_id,
        "key_label": e.key_label,
    })
}

impl ErasureHandle {
    /// Opens the erasure service from a deployment configuration; `database.env_prefix` names
    /// the erasure operator's database settings.
    pub fn open(config_json: &str) -> FfiResult<Self> {
        Ok(Self {
            inner: Erasure::from_config(config_json)?,
        })
    }

    /// Runs an operation: `set_retention`, `record_trigger`, `release_retention`,
    /// `set_legal_hold`, `release_legal_hold`, `request_erasure`, `process_due`,
    /// `cancel_request`, `reinstate`. Returns the response JSON.
    pub fn call(&self, operation: &str, request_json: &str) -> FfiResult<Zeroizing<String>> {
        if let Some(out) = crate::operations::gate(crate::operations::ERASURE, operation)? {
            return Ok(out);
        }
        let req = parse(request_json)?;
        crate::operations::check_fields(crate::operations::ERASURE_FIELDS, operation, &req)?;
        let org = opt_str(&req, "org_id")?;
        let subject = || str_field(&req, "data_subject_id");
        let e = &self.inner;
        let out = match operation {
            "set_retention" => {
                let id = e.set_retention(
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "basis_ref")?,
                    &rule(&req)?,
                    &actor(&req)?,
                )?;
                json!({ "constraint_id": id }).to_string()
            }
            "record_trigger" => {
                let n = e.record_trigger(
                    org,
                    subject()?,
                    str_field(&req, "trigger_name")?,
                    str_field(&req, "occurred_on")?,
                    &actor(&req)?,
                )?;
                json!({ "constraints": n }).to_string()
            }
            "release_retention" => {
                let n = e.release_retention(
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "basis_ref")?,
                    &actor(&req)?,
                )?;
                json!({ "released": n }).to_string()
            }
            "request_erasure" => {
                let d = e.request_erasure(
                    org,
                    subject()?,
                    opt_str(&req, "key_label")?,
                    str_field(&req, "request_ref")?,
                    str_field(&req, "today")?,
                    &actor(&req)?,
                )?;
                json!({
                    "request_id": d.request_id,
                    "erased": d.erased,
                    "deferred": d.deferred.iter().map(deferral_json).collect::<Vec<_>>(),
                    "completed": d.completed,
                })
                .to_string()
            }
            "process_due" => {
                let erased = e.process_due(
                    str_field(&req, "today")?,
                    opt_u32(&req, "limit")?.unwrap_or(100),
                    &actor(&req)?,
                )?;
                json!({ "erased": erased.iter().map(erased_json).collect::<Vec<_>>() }).to_string()
            }
            "set_legal_hold" => {
                let n =
                    e.set_legal_hold(org, subject()?, str_field(&req, "reason")?, &actor(&req)?)?;
                json!({ "keys": n }).to_string()
            }
            "release_legal_hold" => {
                let n = e.release_legal_hold(org, subject()?, &actor(&req)?)?;
                json!({ "keys": n }).to_string()
            }
            "cancel_request" => {
                e.cancel_request(
                    str_field(&req, "request_id")?,
                    str_field(&req, "reason")?,
                    &actor(&req)?,
                )?;
                "{}".to_owned()
            }
            "reinstate" => {
                let n = e.reinstate(
                    org,
                    subject()?,
                    str_field(&req, "key_label")?,
                    &actor(&req)?,
                )?;
                json!({ "reinstated": n }).to_string()
            }
            other => return Err(crate::unknown_operation(other)),
        };
        Ok(Zeroizing::new(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        assert_eq!(
            rule(&json!({"rule": {"until": "2031-12-31"}})).unwrap(),
            RetentionRule::Until("2031-12-31".into())
        );
        assert_eq!(
            rule(&json!({"rule": {"trigger": "loan_settled", "days": 30}})).unwrap(),
            RetentionRule::AfterTrigger {
                trigger: "loan_settled".into(),
                days: 30
            }
        );
        for bad in [
            json!({}),
            json!({"rule": {}}),
            json!({"rule": {"until": "2031-12-31", "trigger": "x", "days": 1}}),
            json!({"rule": {"until": "2031-12-31", "days": 1}}),
            json!({"rule": {"trigger": "x"}}),
        ] {
            assert_eq!(rule(&bad).unwrap_err().reason, "invalid_request", "{bad}");
        }
    }
}
