//! Rotation over the C ABI: the job steps (provisioning handle) and the batches (engine handle).
//!
//! A batch request names the layout of the field's values (`layout`) and, for a rotation into
//! another database, that database's environment prefix (`target_env_prefix`). The engine handle
//! binds each layout once (checked against the database catalog) and keeps it.
//!
//! The validation report travels as JSON between batches: `validate_batch` takes the report so
//! far and returns the merged one; on the last batch it also counts the values on both sides and
//! returns the `checks` to pass to `record_checks`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pqc_agility_core::crypto_core::Reason;
use pqc_agility_core::engine::{
    Engine, RotationBatch, RotationProgress, ValidationCheck, ValidationReport,
};
use pqc_agility_core::storage::RecordPk;
use pqca::rotation::{InlineField, InlineTable, Layout, RotationTarget};
use serde_json::{Value, json};

use crate::{FfiError, FfiResult, actor, bool_field, opt_str, str_field, strings, u32_field};

/// Refuses keys a request object does not define.
fn only_keys(v: &Value, section: &str, allowed: &[&str]) -> FfiResult<()> {
    crate::only_keys(v, section, allowed).map_err(|e| FfiError::request(e.message))
}

/// Bound layouts kept by an engine handle; at most this many (then the oldest are dropped).
const MAX_TARGETS: usize = 32;

/// The layouts an engine handle has bound, by request.
#[derive(Default)]
pub(crate) struct Targets {
    bound: Mutex<HashMap<String, Arc<RotationTarget>>>,
}

impl Targets {
    /// The bound target for this request's `layout` and `target_env_prefix`, binding it first if
    /// needed.
    fn get(&self, config: &str, req: &Value) -> FfiResult<Arc<RotationTarget>> {
        let layout_json = req
            .get("layout")
            .filter(|v| v.is_object())
            .ok_or_else(|| FfiError::request("layout is required"))?;
        let prefix = opt_str(req, "target_env_prefix")?;
        // serde_json objects are ordered by key, so equal layouts give equal keys.
        let key = format!("{layout_json}\n{}", prefix.unwrap_or(""));
        if let Some(t) = self.lock().get(&key) {
            return Ok(t.clone());
        }
        let layout = layout(layout_json)?;
        let target = Arc::new(RotationTarget::from_config(config, &layout, prefix)?);
        let mut bound = self.lock();
        if bound.len() >= MAX_TARGETS {
            bound.clear();
        }
        bound.insert(key, target.clone());
        Ok(target)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<RotationTarget>>> {
        // A panic while holding the lock leaves the map usable: entries are inserted whole.
        self.bound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `{"kind": "inline", "table", "pk_columns", "org_column", "subject_column",
/// "row_version_column", "fields": [{"column", "searchable", "ds_column", "bi_column",
/// "label_column", "version_column"}]}` or `{"kind": "sidecar", "table"}`.
fn layout(v: &Value) -> FfiResult<Layout> {
    match str_field(v, "kind")? {
        "sidecar" => {
            only_keys(v, "layout", &["kind", "table"])?;
            Ok(Layout::Sidecar {
                table: str_field(v, "table")?.to_owned(),
            })
        }
        "inline" => {
            only_keys(
                v,
                "layout",
                &[
                    "kind",
                    "table",
                    "pk_columns",
                    "org_column",
                    "subject_column",
                    "row_version_column",
                    "fields",
                ],
            )?;
            let pk = strings(v, "pk_columns")?;
            if pk.is_empty() {
                return Err(FfiError::request("layout.pk_columns is required"));
            }
            let pk: Vec<&str> = pk.iter().map(String::as_str).collect();
            let mut t = InlineTable::new(str_field(v, "table")?, &pk);
            // `org_column`: absent means `org_id`; null means a single-tenant table.
            match v.get("org_column") {
                None => {}
                Some(Value::Null) => t = t.org_column(None),
                Some(Value::String(c)) => t = t.org_column(Some(c)),
                Some(_) => return Err(FfiError::request("layout.org_column must be a string")),
            }
            if let Some(c) = opt_str(v, "subject_column")? {
                t = t.subject_column(c);
            }
            if let Some(c) = opt_str(v, "row_version_column")? {
                t = t.row_version_column(c);
            }
            let fields = v
                .get("fields")
                .and_then(Value::as_array)
                .filter(|f| !f.is_empty())
                .ok_or_else(|| FfiError::request("layout.fields is required"))?;
            for f in fields {
                only_keys(
                    f,
                    "layout.fields",
                    &[
                        "column",
                        "searchable",
                        "ds_column",
                        "bi_column",
                        "label_column",
                        "version_column",
                    ],
                )?;
                let mut field = InlineField::new(str_field(f, "column")?);
                if bool_field(f, "searchable", false)? {
                    field = field.searchable();
                }
                if let Some(c) = opt_str(f, "ds_column")? {
                    c.clone_into(&mut field.ds_column);
                }
                if let Some(c) = opt_str(f, "bi_column")? {
                    field.bi_column = Some(c.to_owned());
                }
                match (opt_str(f, "label_column")?, opt_str(f, "version_column")?) {
                    (None, None) => {}
                    (Some(l), Some(ver)) => field = field.key_columns(l, ver),
                    _ => {
                        return Err(FfiError::request(
                            "layout.fields: label_column and version_column go together",
                        ));
                    }
                }
                t = t.field(field);
            }
            Ok(Layout::Inline(t))
        }
        _ => Err(FfiError::request("layout.kind must be inline or sidecar")),
    }
}

fn record_pk(v: &Value, key: &str) -> FfiResult<Option<RecordPk>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => {
            let pk = strings(v, key)?;
            if pk.is_empty() {
                return Err(FfiError::request(format!("{key} must not be empty")));
            }
            Ok(Some(pk))
        }
    }
}

fn batch(req: &Value) -> FfiResult<RotationBatch> {
    Ok(RotationBatch {
        table: str_field(req, "table")?.to_owned(),
        column: str_field(req, "column")?.to_owned(),
        org_id: opt_str(req, "org_id")?.map(str::to_owned),
        target_version: u32_field(req, "target_version")?,
        after: record_pk(req, "after")?,
        limit: u32_field(req, "limit")?,
    })
}

const REASONS: &[Reason] = &[
    Reason::SignatureInvalid,
    Reason::MacInvalid,
    Reason::DecryptionFailed,
    Reason::KeyStatusNotUsable,
    Reason::BindingMismatch,
    Reason::AlgorithmMismatch,
    Reason::ValueMalformed,
    Reason::ProviderUnavailable,
    Reason::InvalidInput,
    Reason::ProviderFailure,
    Reason::EnvelopeMalformed,
    Reason::ContextMismatch,
    Reason::StaleTimestamp,
    Reason::SequenceNotIncreasing,
    Reason::ReplayDetected,
    Reason::KeyNotFound,
    Reason::StoreUnavailable,
    Reason::StoreConflict,
    Reason::StoreBusy,
    Reason::StoreRefused,
    Reason::StoreDataInvalid,
    Reason::FingerprintMismatch,
    Reason::PolicyNotFound,
    Reason::PolicyNotSupported,
    Reason::IoFailed,
    Reason::SubjectErased,
    Reason::SubjectKeyMismatch,
    Reason::SubjectValueUncommitted,
    Reason::DecryptionKeyMissing,
];

fn reason(s: &str) -> FfiResult<Reason> {
    REASONS
        .iter()
        .copied()
        .find(|r| r.as_str() == s)
        .ok_or_else(|| FfiError::request("unknown reason in report"))
}

fn failures_json(f: &[(RecordPk, Reason)]) -> Value {
    f.iter()
        .map(|(pk, r)| json!({ "record_pk": pk, "reason": r.as_str() }))
        .collect()
}

fn progress_json(p: &RotationProgress) -> Value {
    json!({
        "rotated": p.rotated,
        "failed": failures_json(&p.failed),
        "next_after": p.next_after,
        "done": p.done,
    })
}

fn report_json(r: &ValidationReport) -> Value {
    json!({
        "source_values": r.source_values,
        "compared": r.compared,
        "verified": r.verified,
        "not_rotated": r.not_rotated,
        "signature_failures": r.signature_failures,
        "plaintext_mismatches": r.plaintext_mismatches,
        "blind_index_mismatches": r.blind_index_mismatches,
        "unreadable_at_source": failures_json(&r.unreadable_at_source),
        "blind_index_checked": r.blind_index_checked,
        "next_after": r.next_after,
        "done": r.done,
    })
}

fn report_from_json(v: &Value) -> FfiResult<ValidationReport> {
    let n = |k: &str| -> FfiResult<u64> {
        v.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| FfiError::request(format!("report.{k} is required")))
    };
    let pks = |k: &str| -> FfiResult<Vec<RecordPk>> {
        match v.get(k) {
            Some(Value::Array(a)) => a
                .iter()
                .map(|pk| {
                    serde_json::from_value::<RecordPk>(pk.clone())
                        .map_err(|_| FfiError::request(format!("report.{k} is malformed")))
                })
                .collect(),
            _ => Err(FfiError::request(format!("report.{k} is required"))),
        }
    };
    let unreadable = match v.get("unreadable_at_source") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|e| {
                let pk = record_pk(e, "record_pk")?
                    .ok_or_else(|| FfiError::request("report.unreadable_at_source is malformed"))?;
                Ok((pk, reason(str_field(e, "reason")?)?))
            })
            .collect::<FfiResult<Vec<_>>>()?,
        _ => {
            return Err(FfiError::request("report.unreadable_at_source is required"));
        }
    };
    Ok(ValidationReport {
        source_values: n("source_values")?,
        compared: n("compared")?,
        verified: n("verified")?,
        not_rotated: pks("not_rotated")?,
        signature_failures: pks("signature_failures")?,
        plaintext_mismatches: pks("plaintext_mismatches")?,
        blind_index_mismatches: pks("blind_index_mismatches")?,
        unreadable_at_source: unreadable,
        blind_index_checked: bool_field(v, "blind_index_checked", false)?,
        next_after: record_pk(v, "next_after")?,
        done: bool_field(v, "done", false)?,
    })
}

fn checks_json(checks: &[ValidationCheck]) -> Value {
    checks
        .iter()
        .map(|c| {
            json!({
                "check_type": c.check_type,
                "expected": c.expected,
                "actual": c.actual,
                "passed": c.passed,
            })
        })
        .collect()
}

const CHECK_TYPES: &[&str] = &[
    "row_count",
    "signature_verification",
    "plaintext_hash_comparison",
    "blind_index_result_set",
];

fn checks_from_json(req: &Value) -> FfiResult<Vec<ValidationCheck>> {
    let a = req
        .get("checks")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| FfiError::request("checks is required"))?;
    a.iter()
        .map(|c| {
            let t = str_field(c, "check_type")?;
            let check_type = CHECK_TYPES
                .iter()
                .copied()
                .find(|k| *k == t)
                .ok_or_else(|| FfiError::request("unknown check_type"))?;
            Ok(ValidationCheck {
                check_type,
                expected: str_field(c, "expected")?.to_owned(),
                actual: str_field(c, "actual")?.to_owned(),
                passed: c
                    .get("passed")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| FfiError::request("checks: passed is required"))?,
            })
        })
        .collect()
}

/// Engine operations: `rotate_batch`, `validate_batch`, `count_subject_values`.
pub(crate) fn engine_call(
    engine: &Engine,
    config: &str,
    targets: &Targets,
    operation: &str,
    req: &Value,
) -> FfiResult<Option<String>> {
    Ok(Some(match operation {
        "rotate_batch" => {
            let target = targets.get(config, req)?;
            let p = target.rotate_batch(engine, &batch(req)?)?;
            progress_json(&p).to_string()
        }
        "validate_batch" => {
            let target = targets.get(config, req)?;
            let b = batch(req)?;
            let this = target.validate_batch(engine, &b)?;
            let mut report = match req.get("report").filter(|v| !v.is_null()) {
                Some(r) => report_from_json(r)?,
                None => ValidationReport::default(),
            };
            report.merge(this);
            let checks = if report.done {
                let (source, target_count) =
                    target.count_values(engine, &b.table, &b.column, b.org_id.as_deref())?;
                checks_json(&report.checks(source, target_count))
            } else {
                Value::Null
            };
            json!({ "report": report_json(&report), "checks": checks }).to_string()
        }
        "count_subject_values" => {
            let target = targets.get(config, req)?;
            let after = record_pk(req, "after")?;
            let c = target.count_subject_values(
                engine,
                str_field(req, "table")?,
                str_field(req, "column")?,
                opt_str(req, "org_id")?,
                after.as_deref(),
                u32_field(req, "limit")?,
            )?;
            json!({
                "committed": c.committed,
                "uncommitted": c.uncommitted,
                "unverifiable": failures_json(&c.unverifiable),
                "next_after": c.next_after,
                "done": c.done,
            })
            .to_string()
        }
        _ => return Ok(None),
    }))
}

/// Provisioning operations: the rotation job steps.
pub(crate) fn provisioning_call(
    p: &pqca::Provisioning,
    operation: &str,
    req: &Value,
) -> FfiResult<Option<String>> {
    let job = || str_field(req, "job_id");
    Ok(Some(match operation {
        "plan_rotation" => {
            let a = actor(req)?;
            let id = p.plan_rotation(
                opt_str(req, "org_id")?,
                str_field(req, "key_label")?,
                u32_field(req, "from_version")?,
                u32_field(req, "to_version")?,
                str_field(req, "source_replica_ref")?,
                str_field(req, "target_database_ref")?,
                &a,
            )?;
            json!({ "job_id": id }).to_string()
        }
        "approve_rotation" => {
            p.approve_rotation(job()?, &actor(req)?)?;
            "{}".to_owned()
        }
        "start_rotation" => {
            p.start_rotation(job()?, &actor(req)?)?;
            "{}".to_owned()
        }
        "cancel_rotation" => {
            p.cancel_rotation(job()?, &actor(req)?)?;
            "{}".to_owned()
        }
        "record_checks" => {
            let checks = checks_from_json(req)?;
            p.record_checks(job()?, str_field(req, "table_name")?, &checks, &actor(req)?)?;
            "{}".to_owned()
        }
        "complete_validation" => {
            let passed = p.complete_validation(job()?, &actor(req)?)?;
            json!({ "passed": passed }).to_string()
        }
        "cut_over" => {
            p.cut_over(job()?, str_field(req, "reason")?, &actor(req)?)?;
            "{}".to_owned()
        }
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts() {
        let l = layout(&json!({
            "kind": "inline",
            "table": "customers",
            "pk_columns": ["customer_id"],
            "fields": [{"column": "email", "searchable": true}],
        }))
        .unwrap();
        let expected = InlineTable::new("customers", &["customer_id"])
            .field(InlineField::new("email").searchable());
        assert_eq!(l, Layout::Inline(expected));

        let l = layout(&json!({
            "kind": "inline",
            "table": "t",
            "pk_columns": ["a", "b"],
            "org_column": null,
            "subject_column": "subject_id",
            "fields": [{"column": "x", "label_column": "x_label", "version_column": "x_version"}],
        }))
        .unwrap();
        let Layout::Inline(t) = l else { panic!() };
        assert_eq!(t.org_column, None);
        assert_eq!(t.subject_column.as_deref(), Some("subject_id"));
        assert_eq!(t.fields[0].label_column, "x_label");

        assert_eq!(
            layout(&json!({"kind": "sidecar", "table": "crypto_envelopes"})).unwrap(),
            Layout::Sidecar {
                table: "crypto_envelopes".into()
            }
        );
        for bad in [
            json!({"kind": "other", "table": "t"}),
            json!({"kind": "sidecar", "table": "t", "extra": 1}),
            json!({"kind": "inline", "table": "t", "pk_columns": [], "fields": [{"column": "x"}]}),
            json!({"kind": "inline", "table": "t", "pk_columns": ["a"], "fields": []}),
            json!({"kind": "inline", "table": "t", "pk_columns": ["a"],
                   "fields": [{"column": "x", "label_column": "l"}]}),
        ] {
            assert_eq!(layout(&bad).unwrap_err().reason, "invalid_request", "{bad}");
        }
    }

    #[test]
    fn report_round_trip() {
        let r = ValidationReport {
            source_values: 5,
            compared: 4,
            verified: 3,
            not_rotated: vec![vec!["1".into()]],
            signature_failures: vec![],
            plaintext_mismatches: vec![vec!["2".into()]],
            blind_index_mismatches: vec![],
            unreadable_at_source: vec![(vec!["3".into()], Reason::SubjectErased)],
            blind_index_checked: true,
            next_after: Some(vec!["5".into()]),
            done: false,
        };
        assert_eq!(report_from_json(&report_json(&r)).unwrap(), r);
        assert!(report_from_json(&json!({})).is_err());
    }

    #[test]
    fn checks_round_trip() {
        let r = ValidationReport {
            compared: 2,
            verified: 2,
            blind_index_checked: true,
            done: true,
            ..ValidationReport::default()
        };
        let checks = r.checks(2, 2);
        let back = checks_from_json(&json!({ "checks": checks_json(&checks) })).unwrap();
        assert_eq!(back, checks);
        let bad = json!({"checks": [{"check_type": "other", "expected": "1", "actual": "1", "passed": true}]});
        assert!(checks_from_json(&bad).is_err());
    }

    /// Fails to compile when a reason is added, so `REASONS` is kept complete.
    fn _every_reason_listed(r: Reason) {
        match r {
            Reason::SignatureInvalid
            | Reason::MacInvalid
            | Reason::DecryptionFailed
            | Reason::KeyStatusNotUsable
            | Reason::BindingMismatch
            | Reason::AlgorithmMismatch
            | Reason::ValueMalformed
            | Reason::ProviderUnavailable
            | Reason::InvalidInput
            | Reason::ProviderFailure
            | Reason::EnvelopeMalformed
            | Reason::ContextMismatch
            | Reason::StaleTimestamp
            | Reason::SequenceNotIncreasing
            | Reason::ReplayDetected
            | Reason::KeyNotFound
            | Reason::StoreUnavailable
            | Reason::StoreConflict
            | Reason::StoreBusy
            | Reason::StoreRefused
            | Reason::StoreDataInvalid
            | Reason::FingerprintMismatch
            | Reason::PolicyNotFound
            | Reason::PolicyNotSupported
            | Reason::IoFailed
            | Reason::SubjectErased
            | Reason::SubjectKeyMismatch
            | Reason::SubjectValueUncommitted
            | Reason::DecryptionKeyMissing => {}
        }
    }

    #[test]
    fn every_reason_parses() {
        for r in REASONS {
            assert_eq!(reason(r.as_str()).unwrap(), *r);
        }
    }
}
