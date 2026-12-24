//! Reads the policy tables (`schema/mysql/02_policy.sql`) into a
//! [`PolicySnapshot`] and resolves profile assignments.
//! Read-only; prepared statements only.
//!
//! **Assignments:** for a subject, the assignments sharing the latest `effective_from` on or
//! before the date form the active set (several profiles can apply at once; a later set replaces
//! an earlier one). A tenant's own assignments take precedence over the `default` assignments.

use std::collections::BTreeMap;

use mysql::prelude::Queryable;
use pqc_agility_core::engine::StoreError;
use pqc_agility_core::policy::{
    AlgorithmRule, Milestone, PolicySnapshot, Profile, Publication, Requirement, RuleStatus,
};

use crate::provisioning::{ProvisioningError, ProvisioningResult};

fn dbe(e: mysql::Error) -> ProvisioningError {
    ProvisioningError::Store(crate::db(e))
}

/// Loads the current policy data.
pub fn load_snapshot(conn: &mut impl Queryable, k: &str) -> ProvisioningResult<PolicySnapshot> {
    let live_pub = format!(
        "p.lifecycle_status NOT IN ('superseded', 'withdrawn') AND NOT EXISTS \
         (SELECT 1 FROM {k}.policy_publications x WHERE x.supersedes_publication_id = p.publication_id)"
    );
    let publications: Vec<(String, String, String, String)> = conn
        .exec(
            format!("SELECT p.publication_id, p.short_ref, p.legal_force, p.publication_category FROM {k}.policy_publications p WHERE {live_pub}"),
            (),
        )
        .map_err(dbe)?;
    let publications = publications
        .into_iter()
        .map(|(id, short_ref, legal_force, category)| Publication {
            id: Some(id),
            short_ref,
            legal_force,
            category,
        })
        .collect();

    let rules: Vec<(String, String, String, String, String, String)> = conn
        .exec(
            format!(
                "SELECT r.rule_id, p.short_ref, a.algorithm_name, r.rule_status, r.recommendation, CAST(r.effective_from AS CHAR) \
                 FROM {k}.publication_algorithm_rules r \
                 JOIN {k}.policy_publications p ON p.publication_id = r.publication_id \
                 JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = r.algorithm_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_algorithm_rules x WHERE x.supersedes_rule_id = r.rule_id)"
            ),
            (),
        )
        .map_err(dbe)?;
    let rules = rules
        .into_iter()
        .map(
            |(id, publication, algorithm, status, recommendation, effective_from)| {
                Ok(AlgorithmRule {
                    id: Some(id),
                    publication,
                    algorithm,
                    status: RuleStatus::parse(&status)
                        .ok_or(ProvisioningError::Store(StoreError::data("rule_status")))?,
                    recommendation,
                    effective_from,
                })
            },
        )
        .collect::<ProvisioningResult<Vec<_>>>()?;

    let milestones: Vec<(String, String, String, String, String)> = conn
        .exec(
            format!(
                "SELECT m.milestone_id, p.short_ref, m.milestone_type, CAST(m.due_date AS CHAR), m.description \
                 FROM {k}.publication_milestones m JOIN {k}.policy_publications p ON p.publication_id = m.publication_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_milestones x WHERE x.supersedes_milestone_id = m.milestone_id)"
            ),
            (),
        )
        .map_err(dbe)?;
    let milestones = milestones
        .into_iter()
        .map(
            |(id, publication, milestone_type, due_date, description)| Milestone {
                key: id.clone(),
                id: Some(id),
                publication,
                milestone_type,
                due_date,
                description,
            },
        )
        .collect();

    let requirements: Vec<(String, String, String, String, Option<String>)> = conn
        .exec(
            format!(
                "SELECT q.requirement_id, p.short_ref, q.requirement_type, q.description, CAST(q.due_date AS CHAR) \
                 FROM {k}.publication_requirements q JOIN {k}.policy_publications p ON p.publication_id = q.publication_id \
                 WHERE {live_pub} AND NOT EXISTS (SELECT 1 FROM {k}.publication_requirements x WHERE x.supersedes_requirement_id = q.requirement_id)"
            ),
            (),
        )
        .map_err(dbe)?;
    let requirements = requirements
        .into_iter()
        .map(
            |(id, publication, requirement_type, description, due_date)| Requirement {
                key: id.clone(),
                id: Some(id),
                publication,
                requirement_type,
                description,
                due_date,
            },
        )
        .collect();

    let profile_rows: Vec<(String, String, u32, bool, u8)> = conn
        .exec(
            format!(
                "SELECT profile_id, profile_name, planning_lead_time_months, require_validated_module, minimum_security_category \
                 FROM {k}.crypto_policy_profiles WHERE status = 'active'"
            ),
            (),
        )
        .map_err(dbe)?;
    let followed: Vec<(String, String)> = conn
        .exec(
            format!(
                "SELECT pp.profile_id, p.short_ref FROM {k}.crypto_policy_profile_publications pp \
                 JOIN {k}.policy_publications p ON p.publication_id = pp.publication_id WHERE {live_pub}"
            ),
            (),
        )
        .map_err(dbe)?;
    let enabled: Vec<(String, String)> = conn
        .exec(
            format!(
                "SELECT s.profile_id, a.algorithm_name FROM {k}.crypto_policy_profile_algorithm_settings s \
                 JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = s.algorithm_id WHERE s.enabled = 1"
            ),
            (),
        )
        .map_err(dbe)?;
    let defaults: Vec<(String, String, String)> = conn
        .exec(
            format!(
                "SELECT d.profile_id, d.purpose, a.algorithm_name FROM {k}.crypto_policy_profile_defaults d \
                 JOIN {k}.crypto_algorithm_registry a ON a.algorithm_id = d.algorithm_id"
            ),
            (),
        )
        .map_err(dbe)?;
    let profiles = profile_rows
        .into_iter()
        .map(|(id, name, lead, validated, minimum)| Profile {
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
            id: Some(id),
            name,
            planning_lead_time_months: lead,
            require_validated_module: validated,
            minimum_security_category: minimum,
        })
        .collect();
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
    conn: &mut impl Queryable,
    k: &str,
    org_id: Option<&str>,
    date: &str,
) -> ProvisioningResult<Vec<String>> {
    let until = format!("{date} 23:59:59.999999");
    let latest_set = |rows: Vec<(String, String)>| -> Vec<String> {
        let latest = rows.iter().map(|(_, at)| at.clone()).max();
        rows.into_iter()
            .filter(|(_, at)| Some(at) == latest.as_ref())
            .map(|(id, _)| id)
            .collect()
    };
    if let Some(org) = org_id {
        let rows: Vec<(String, String)> = conn
            .exec(
                format!(
                    "SELECT profile_id, CAST(effective_from AS CHAR) FROM {k}.crypto_policy_profile_assignments \
                     WHERE subject_type = 'tenant' AND org_id = ? AND effective_from <= ?"
                ),
                (org, &until),
            )
            .map_err(dbe)?;
        if !rows.is_empty() {
            return Ok(latest_set(rows));
        }
    }
    let rows: Vec<(String, String)> = conn
        .exec(
            format!(
                "SELECT profile_id, CAST(effective_from AS CHAR) FROM {k}.crypto_policy_profile_assignments \
                 WHERE subject_type = 'default' AND effective_from <= ?"
            ),
            (&until,),
        )
        .map_err(dbe)?;
    Ok(latest_set(rows))
}
