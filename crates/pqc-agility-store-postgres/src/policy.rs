//! Reads the policy tables (`schema/postgresql/02_policy.sql`) into a
//! [`PolicySnapshot`] and resolves profile assignments.
//! Read-only; prepared statements only. Identifiers, dates, and timestamps are read as text, so
//! they reach the core in the same canonical form as from the MySQL adapter.
//!
//! **Assignments:** for a subject, the assignments sharing the latest `effective_from` on or
//! before the date form the active set (several profiles can apply at once; a later set replaces
//! an earlier one). A tenant's own assignments take precedence over the `default` assignments.

use std::collections::BTreeMap;

use postgres::GenericClient;
use pqc_agility_core::engine::StoreError;
use pqc_agility_core::policy::{
    AlgorithmRule, Milestone, PolicySnapshot, Profile, Publication, Requirement, RuleStatus,
};
use pqc_agility_core::provisioning::{ProvisioningError, ProvisioningResult};

use crate::col;

pub(crate) fn dbe(e: postgres::Error) -> ProvisioningError {
    ProvisioningError::Store(crate::db(e))
}

fn text(row: &postgres::Row, i: usize) -> ProvisioningResult<String> {
    Ok(col::<String>(row, i)?)
}

fn opt_text(row: &postgres::Row, i: usize) -> ProvisioningResult<Option<String>> {
    Ok(col::<Option<String>>(row, i)?)
}

fn pairs(conn: &mut impl GenericClient, sql: &str) -> ProvisioningResult<Vec<(String, String)>> {
    conn.query(sql, &[])
        .map_err(dbe)?
        .iter()
        .map(|r| Ok((text(r, 0)?, text(r, 1)?)))
        .collect()
}

/// Loads the current policy data.
pub fn load_snapshot(conn: &mut impl GenericClient, k: &str) -> ProvisioningResult<PolicySnapshot> {
    let live_pub = format!(
        "p.lifecycle_status NOT IN ('superseded', 'withdrawn') AND NOT EXISTS \
         (SELECT 1 FROM {k}.policy_publications x WHERE x.supersedes_publication_id = p.publication_id)"
    );
    let publications = conn
        .query(
            &format!(
                "SELECT p.publication_id::text, p.short_ref, p.legal_force, p.publication_category \
                 FROM {k}.policy_publications p WHERE {live_pub}"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| {
            Ok(Publication {
                id: Some(text(r, 0)?),
                short_ref: text(r, 1)?,
                legal_force: text(r, 2)?,
                category: text(r, 3)?,
            })
        })
        .collect::<ProvisioningResult<Vec<_>>>()?;

    let rules = conn
        .query(
            &format!(
                "SELECT r.rule_id::text, p.short_ref, a.algorithm_name, r.rule_status, r.recommendation, r.effective_from::text \
                 FROM {k}.publication_algorithm_rules r \
                 JOIN {k}.policy_publications p ON p.publication_id = r.publication_id \
                 JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = r.algorithm_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_algorithm_rules x WHERE x.supersedes_rule_id = r.rule_id)"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| {
            Ok(AlgorithmRule {
                id: Some(text(r, 0)?),
                publication: text(r, 1)?,
                algorithm: text(r, 2)?,
                status: RuleStatus::parse(&text(r, 3)?)
                    .ok_or(ProvisioningError::Store(StoreError::data("rule_status")))?,
                recommendation: text(r, 4)?,
                effective_from: text(r, 5)?,
            })
        })
        .collect::<ProvisioningResult<Vec<_>>>()?;

    let milestones = conn
        .query(
            &format!(
                "SELECT m.milestone_id::text, p.short_ref, m.milestone_type, m.due_date::text, m.description \
                 FROM {k}.publication_milestones m JOIN {k}.policy_publications p ON p.publication_id = m.publication_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_milestones x WHERE x.supersedes_milestone_id = m.milestone_id)"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| {
            let id = text(r, 0)?;
            Ok(Milestone {
                key: id.clone(),
                id: Some(id),
                publication: text(r, 1)?,
                milestone_type: text(r, 2)?,
                due_date: text(r, 3)?,
                description: text(r, 4)?,
            })
        })
        .collect::<ProvisioningResult<Vec<_>>>()?;

    let requirements = conn
        .query(
            &format!(
                "SELECT q.requirement_id::text, p.short_ref, q.requirement_type, q.description, q.due_date::text \
                 FROM {k}.publication_requirements q JOIN {k}.policy_publications p ON p.publication_id = q.publication_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_requirements x WHERE x.supersedes_requirement_id = q.requirement_id)"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| {
            let id = text(r, 0)?;
            Ok(Requirement {
                key: id.clone(),
                id: Some(id),
                publication: text(r, 1)?,
                requirement_type: text(r, 2)?,
                description: text(r, 3)?,
                due_date: opt_text(r, 4)?,
            })
        })
        .collect::<ProvisioningResult<Vec<_>>>()?;

    let followed = pairs(
        conn,
        &format!(
            "SELECT pp.profile_id::text, p.short_ref FROM {k}.crypto_policy_profile_publications pp \
             JOIN {k}.policy_publications p ON p.publication_id = pp.publication_id WHERE {live_pub}"
        ),
    )?;
    let enabled = pairs(
        conn,
        &format!(
            "SELECT s.profile_id::text, a.algorithm_name FROM {k}.crypto_policy_profile_algorithm_settings s \
             JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = s.algorithm_id WHERE s.enabled"
        ),
    )?;
    let defaults = conn
        .query(
            &format!(
                "SELECT d.profile_id::text, d.purpose, a.algorithm_name FROM {k}.crypto_policy_profile_defaults d \
                 JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = d.algorithm_id"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| Ok((text(r, 0)?, text(r, 1)?, text(r, 2)?)))
        .collect::<ProvisioningResult<Vec<_>>>()?;
    let profiles = conn
        .query(
            &format!(
                "SELECT profile_id::text, profile_name, planning_lead_time_months::bigint, require_validated_module, \
                 minimum_security_category::bigint FROM {k}.crypto_policy_profiles WHERE status = 'active'"
            ),
            &[],
        )
        .map_err(dbe)?
        .iter()
        .map(|r| {
            let id = text(r, 0)?;
            let lead = u32::try_from(col::<i64>(r, 2)?)
                .map_err(|_| ProvisioningError::Store(StoreError::data("planning_lead_time_months")))?;
            let minimum = u8::try_from(col::<i64>(r, 4)?)
                .map_err(|_| ProvisioningError::Store(StoreError::data("minimum_security_category")))?;
            Ok(Profile {
                publications: followed
                    .iter()
                    .filter(|(p, _)| *p == id)
                    .map(|(_, s)| s.clone())
                    .collect(),
                enabled: enabled
                    .iter()
                    .filter(|(p, _)| *p == id)
                    .map(|(_, a)| a.clone())
                    .collect(),
                defaults: defaults
                    .iter()
                    .filter(|(p, _, _)| *p == id)
                    .map(|(_, purpose, a)| (purpose.clone(), a.clone()))
                    .collect::<BTreeMap<_, _>>(),
                name: text(r, 1)?,
                planning_lead_time_months: lead,
                require_validated_module: col::<bool>(r, 3)?,
                minimum_security_category: minimum,
                id: Some(id),
            })
        })
        .collect::<ProvisioningResult<Vec<_>>>()?;
    Ok(PolicySnapshot {
        publications,
        rules,
        milestones,
        requirements,
        profiles,
    })
}

/// Profile identifiers assigned to a tenant (or the default assignment) on a date (`YYYY-MM-DD`).
pub fn assigned_profiles(
    conn: &mut impl GenericClient,
    k: &str,
    org_id: Option<&str>,
    date: &str,
) -> ProvisioningResult<Vec<String>> {
    let until = format!("{date} 23:59:59.999999");
    let latest_set = |rows: Vec<postgres::Row>| -> ProvisioningResult<Vec<String>> {
        let rows = rows
            .iter()
            .map(|r| Ok((text(r, 0)?, text(r, 1)?)))
            .collect::<ProvisioningResult<Vec<_>>>()?;
        let latest = rows.iter().map(|(_, at)| at.clone()).max();
        Ok(rows
            .into_iter()
            .filter(|(_, at)| Some(at) == latest.as_ref())
            .map(|(id, _)| id)
            .collect())
    };
    if let Some(org) = org_id {
        let rows = conn
            .query(
                &format!(
                    "SELECT profile_id::text, effective_from::text FROM {k}.crypto_policy_profile_assignments \
                     WHERE subject_type = 'tenant' AND org_id = $1::text::uuid AND effective_from <= $2::text::timestamp"
                ),
                &[&org, &until],
            )
            .map_err(dbe)?;
        if !rows.is_empty() {
            return latest_set(rows);
        }
    }
    let rows = conn
        .query(
            &format!(
                "SELECT profile_id::text, effective_from::text FROM {k}.crypto_policy_profile_assignments \
                 WHERE subject_type = 'default' AND effective_from <= $1::text::timestamp"
            ),
            &[&until],
        )
        .map_err(dbe)?;
    latest_set(rows)
}
