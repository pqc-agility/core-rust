//! Policy resolution and evaluation (Blueprint Sections 7.3–7.5; contracts `IPolicyEvaluator`).
//!
//! Sans-I/O: adapters build a [`PolicySnapshot`] from a policy data pack ([`PolicySnapshot::from_pack_json`])
//! or from a database; this module resolves algorithm statuses, checks algorithms for new key
//! versions, and produces findings. It never changes keys; findings become transition actions
//! that an administrator approves.
//!
//! * **Rules over time:** per followed publication, the non-superseded rule with the latest
//!   `effective_from` on or before the date.
//! * **Strictest wins:** the effective status is the most restrictive across followed
//!   publications that address the algorithm (`approved` < `acceptable` < `approved_hybrid_only`
//!   < `legacy_use` < `deprecated` < `disallowed`); the earliest milestone wins.
//! * **New key versions** need an algorithm that every assigned profile enables and whose
//!   effective status is `approved` or `acceptable` under each, and whose NIST security category
//!   reaches each profile's minimum ([`nist_security_category`], Blueprint Section 7.7).
//! * **Severity** follows the deciding publication's legal force (Section 7.5).

use std::collections::{BTreeMap, BTreeSet};

/// Registry algorithms with their type and NIST IR 8547 security category (Tables 1-8), as in
/// `crypto_algorithm_registry` (`schema/mysql/05_seed_algorithm_registry.sql`; checked against the
/// conformance vectors). Hybrids and composites take their post-quantum component's category;
/// hashes their collision category; classical algorithms, MACs, and KDFs have none.
const REGISTRY_CATEGORIES: &[(&str, &str, Option<u8>)] = &[
    ("AES-256-CTR", "cipher", Some(5)),
    ("XCHACHA20", "cipher", None),
    ("ML-KEM-768", "kem", Some(3)),
    ("ML-KEM-1024", "kem", Some(5)),
    ("X25519", "kem", None),
    ("X25519MLKEM768", "kem", Some(3)),
    ("X-WING", "kem", Some(3)),
    ("HQC-KEM", "kem", None),
    ("ML-DSA-65", "signature", Some(3)),
    ("ML-DSA-87", "signature", Some(5)),
    ("SLH-DSA-SHA2-128s", "signature", Some(1)),
    ("SLH-DSA-SHA2-192s", "signature", Some(3)),
    ("SLH-DSA-SHA2-256s", "signature", Some(5)),
    ("Ed25519", "signature", None),
    ("Ed448", "signature", None),
    ("ECDSA-P384", "signature", None),
    ("RSA-4096", "signature", None),
    ("MLDSA65-Ed25519-SHA512", "signature", Some(3)),
    ("MLDSA87-ECDSA-P384-SHA512", "signature", Some(5)),
    ("MLDSA87-Ed448-SHAKE256", "signature", Some(5)),
    ("HMAC-SHA256", "mac", None),
    ("HMAC-SHA384", "mac", None),
    ("HMAC-SHA512", "mac", None),
    ("KMAC256", "mac", None),
    ("HKDF-SHA-256", "kdf", None),
    ("AES-256-KW", "key_wrap", Some(5)),
    ("SHA-512", "hash", Some(5)),
    ("SHA-384", "hash", Some(4)),
    ("SHA-256", "hash", Some(2)),
];

/// Algorithm types a profile's minimum security category applies to (Blueprint Section 7.7).
const FLOORED_TYPES: &[&str] = &["cipher", "kem", "signature", "key_wrap"];

/// The minimum security category of a profile that does not declare one.
pub const DEFAULT_MINIMUM_SECURITY_CATEGORY: u8 = 3;

/// The NIST IR 8547 security category (1-5) of a registry algorithm, or `None` when NIST assigns
/// none (classical, MAC, KDF, not NIST-standardized) or the algorithm is not in the registry.
pub fn nist_security_category(algorithm: &str) -> Option<u8> {
    REGISTRY_CATEGORIES
        .iter()
        .find(|(n, _, _)| *n == algorithm)
        .and_then(|(_, _, c)| *c)
}

/// The registry type of an algorithm (`cipher`, `kem`, `signature`, `mac`, `kdf`, `key_wrap`,
/// `hash`), or `None` when it is not in the registry.
pub fn registry_algorithm_type(algorithm: &str) -> Option<&'static str> {
    REGISTRY_CATEGORIES
        .iter()
        .find(|(n, _, _)| *n == algorithm)
        .map(|(_, t, _)| *t)
}

/// The category of an algorithm that is below `minimum`, when the minimum applies to its type.
fn below_minimum(algorithm: &str, minimum: u8) -> Option<u8> {
    let ty = registry_algorithm_type(algorithm)?;
    let category = nist_security_category(algorithm)?;
    (FLOORED_TYPES.contains(&ty) && category < minimum).then_some(category)
}

/// Rule status, ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleStatus {
    /// `approved`.
    Approved,
    /// `acceptable`.
    Acceptable,
    /// `approved_hybrid_only`: only as a component of a post-quantum hybrid or composite.
    ApprovedHybridOnly,
    /// `legacy_use`: existing data only.
    LegacyUse,
    /// `deprecated`.
    Deprecated,
    /// `disallowed`.
    Disallowed,
}

impl RuleStatus {
    /// Parses a registry value.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "approved" => Self::Approved,
            "acceptable" => Self::Acceptable,
            "approved_hybrid_only" => Self::ApprovedHybridOnly,
            "legacy_use" => Self::LegacyUse,
            "deprecated" => Self::Deprecated,
            "disallowed" => Self::Disallowed,
            _ => return None,
        })
    }

    /// The registry value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Acceptable => "acceptable",
            Self::ApprovedHybridOnly => "approved_hybrid_only",
            Self::LegacyUse => "legacy_use",
            Self::Deprecated => "deprecated",
            Self::Disallowed => "disallowed",
        }
    }

    /// Whether a new key version may use the algorithm directly.
    pub fn permits_new_keys(self) -> bool {
        matches!(self, Self::Approved | Self::Acceptable)
    }
}

/// A publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    /// Database identifier, when loaded from a database.
    pub id: Option<String>,
    /// `short_ref` (e.g., `FIPS 203`).
    pub short_ref: String,
    /// `legal_force`.
    pub legal_force: String,
    /// `publication_category`.
    pub category: String,
}

/// A non-superseded algorithm rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmRule {
    /// Database identifier.
    pub id: Option<String>,
    /// Publication `short_ref`.
    pub publication: String,
    /// Algorithm name.
    pub algorithm: String,
    /// Status.
    pub status: RuleStatus,
    /// `recommendation` (`recommended_default`, `recommended`, `none`).
    pub recommendation: String,
    /// `YYYY-MM-DD`.
    pub effective_from: String,
}

/// A milestone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Milestone {
    /// Database identifier.
    pub id: Option<String>,
    /// Pack key (or the database identifier).
    pub key: String,
    /// Publication `short_ref`.
    pub publication: String,
    /// `milestone_type`.
    pub milestone_type: String,
    /// `YYYY-MM-DD`.
    pub due_date: String,
    /// Description.
    pub description: String,
}

/// A non-algorithm requirement (checklist item).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// Database identifier.
    pub id: Option<String>,
    /// Pack key (or the database identifier).
    pub key: String,
    /// Publication `short_ref`.
    pub publication: String,
    /// `requirement_type`.
    pub requirement_type: String,
    /// Description.
    pub description: String,
    /// `YYYY-MM-DD`, if dated.
    pub due_date: Option<String>,
}

/// A profile and its algorithm settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Database identifier.
    pub id: Option<String>,
    /// `profile_name`.
    pub name: String,
    /// Followed publications (`short_ref`).
    pub publications: Vec<String>,
    /// Months subtracted from external due dates.
    pub planning_lead_time_months: u32,
    /// Validated cryptographic modules required.
    pub require_validated_module: bool,
    /// Lowest NIST security category for a new key version's cipher, KEM, signature, and key
    /// wrap (Blueprint Section 7.7).
    pub minimum_security_category: u8,
    /// Algorithms enabled for new key versions.
    pub enabled: BTreeSet<String>,
    /// Default algorithm per purpose.
    pub defaults: BTreeMap<String, String>,
}

/// Everything the evaluator needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Publications.
    pub publications: Vec<Publication>,
    /// Non-superseded algorithm rules.
    pub rules: Vec<AlgorithmRule>,
    /// Milestones.
    pub milestones: Vec<Milestone>,
    /// Requirements.
    pub requirements: Vec<Requirement>,
    /// Profiles.
    pub profiles: Vec<Profile>,
}

/// Policy failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Malformed pack or snapshot data.
    Malformed(String),
    /// The algorithm is not enabled by a profile.
    NotEnabled {
        /// Profile.
        profile: String,
        /// Algorithm.
        algorithm: String,
    },
    /// The algorithm's effective status does not permit new key versions.
    NotPermitted {
        /// Profile.
        profile: String,
        /// Algorithm.
        algorithm: String,
        /// Effective status, or `None` when no followed publication addresses it.
        status: Option<RuleStatus>,
    },
    /// The algorithm's NIST security category is below the profile's minimum.
    BelowMinimumCategory {
        /// Profile.
        profile: String,
        /// Algorithm.
        algorithm: String,
        /// The algorithm's category.
        category: u8,
        /// The profile's minimum.
        minimum: u8,
    },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed policy data: {m}"),
            Self::NotEnabled { profile, algorithm } => {
                write!(f, "{algorithm} is not enabled by profile {profile}")
            }
            Self::NotPermitted {
                profile,
                algorithm,
                status,
            } => match status {
                Some(s) => write!(f, "{algorithm} is {} under profile {profile}", s.as_str()),
                None => write!(
                    f,
                    "no publication followed by profile {profile} addresses {algorithm}"
                ),
            },
            Self::BelowMinimumCategory {
                profile,
                algorithm,
                category,
                minimum,
            } => write!(
                f,
                "{algorithm} is NIST security category {category}, below the minimum {minimum} of profile {profile}"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

/// The resolution of one algorithm under one profile on one date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution<'a> {
    /// Applicable rule per followed publication that addresses the algorithm.
    pub publication_rules: BTreeMap<String, &'a AlgorithmRule>,
    /// Most restrictive status, if any publication addresses the algorithm.
    pub effective_status: Option<RuleStatus>,
    /// The rule that sets the effective status.
    pub deciding_rule: Option<&'a AlgorithmRule>,
    /// Enabled in the profile's settings.
    pub enabled_for_new_keys: bool,
    /// Purposes for which it is the profile default.
    pub default_for_purposes: Vec<String>,
}

/// Finding types (`crypto_transition_actions.finding_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FindingType {
    /// A key version uses an algorithm whose status no longer permits it.
    AlgorithmNotPermitted,
    /// The algorithm may only be used inside a post-quantum hybrid or composite.
    HybridRequired,
    /// A milestone or a scheduled rule change is due.
    MilestoneDue,
    /// A non-algorithm requirement applies.
    RequirementDue,
    /// The profile enables an algorithm its publications do not permit.
    NonEndorsedAlgorithmEnabled,
    /// A profile requires a validated module, and a deployment or key version does not use one.
    ValidatedModuleRequired,
    /// A key version or an enabled algorithm is below the profile's minimum security category.
    BelowMinimumSecurityCategory,
    /// A row was changed outside the library.
    OutOfBandChange,
    /// Other (e.g., a key uses an algorithm the profile no longer enables).
    Other,
}

impl FindingType {
    /// The database value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlgorithmNotPermitted => "algorithm_not_permitted",
            Self::HybridRequired => "hybrid_required",
            Self::MilestoneDue => "milestone_due",
            Self::RequirementDue => "requirement_due",
            Self::NonEndorsedAlgorithmEnabled => "non_endorsed_algorithm_enabled",
            Self::ValidatedModuleRequired => "validated_module_required",
            Self::BelowMinimumSecurityCategory => "below_minimum_security_category",
            Self::OutOfBandChange => "out_of_band_change",
            Self::Other => "other",
        }
    }
}

/// Severity (Section 7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Binding publications.
    Violation,
    /// De facto standards and cryptographic baselines.
    NonConformance,
    /// Transition guidance and advisory publications.
    Advisory,
    /// Proposed publications and those not yet in force.
    Watch,
}

impl Severity {
    /// The database value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Violation => "violation",
            Self::NonConformance => "non_conformance",
            Self::Advisory => "advisory",
            Self::Watch => "watch",
        }
    }

    /// Severity of findings sourced from a publication.
    pub fn of(p: &Publication) -> Self {
        if p.category == "proposed" || p.legal_force == "not_yet_in_force" {
            Self::Watch
        } else if p.legal_force == "binding" || p.legal_force == "binding_within_scope" {
            Self::Violation
        } else if p.legal_force == "de_facto" || p.category == "cryptographic_baseline" {
            Self::NonConformance
        } else {
            Self::Advisory
        }
    }
}

/// A key version in use (input to [`PolicySnapshot::evaluate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVersionUse {
    /// Tenant.
    pub org_id: Option<String>,
    /// Label.
    pub key_label: String,
    /// Version.
    pub key_version: u32,
    /// Algorithms of the version's key set.
    pub algorithms: Vec<String>,
}

/// What a provider serves for a service on a node (latest `crypto_provider_inventory`
/// observation; input to [`PolicySnapshot::evaluate_modules`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderUse {
    /// Service.
    pub service_name: String,
    /// Node (host, pod, or instance).
    pub node_id: String,
    /// The observation.
    pub observation: crate::chain::ProviderObservation,
}

/// One finding (a proposed transition action).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Type.
    pub finding_type: FindingType,
    /// Severity.
    pub severity: Severity,
    /// Profile name.
    pub profile: String,
    /// Profile database identifier.
    pub profile_id: Option<String>,
    /// Tenant, for key findings.
    pub org_id: Option<String>,
    /// Key label, for key findings.
    pub key_label: Option<String>,
    /// Key version, for key findings.
    pub key_version: Option<u32>,
    /// Algorithm, for algorithm findings.
    pub algorithm: Option<String>,
    /// Source publication.
    pub publication: Option<String>,
    /// Source publication identifier.
    pub publication_id: Option<String>,
    /// Source rule identifier.
    pub rule_id: Option<String>,
    /// Source milestone identifier (or key).
    pub milestone: Option<String>,
    /// Source requirement identifier (or key).
    pub requirement: Option<String>,
    /// What was found.
    pub description: String,
    /// Proposed change.
    pub proposed_change: Option<String>,
    /// External due date (`YYYY-MM-DD`).
    pub external_due_date: Option<String>,
    /// Internal due date: external minus the profile's planning lead time.
    pub internal_due_date: Option<String>,
}

fn malformed(m: impl Into<String>) -> PolicyError {
    PolicyError::Malformed(m.into())
}

fn s<'v>(v: &'v serde_json::Value, k: &str) -> Result<&'v str, PolicyError> {
    v.get(k)
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed(format!("missing {k}")))
}

fn date_ok(d: &str) -> bool {
    parse_date(d).is_some()
}

fn parse_date(d: &str) -> Option<(i64, u32, u32)> {
    let mut it = d.split('-');
    let (y, m, day) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || y.len() != 4 || m.len() != 2 || day.len() != 2 {
        return None;
    }
    let (y, m, day): (i64, u32, u32) = (y.parse().ok()?, m.parse().ok()?, day.parse().ok()?);
    ((1..=12).contains(&m) && day >= 1 && day <= days_in_month(y, m)).then_some((y, m, day))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `date` minus `months`, clamping the day to the target month's length.
pub fn minus_months(date: &str, months: u32) -> Option<String> {
    let (y, m, d) = parse_date(date)?;
    let total = y
        .checked_mul(12)?
        .checked_add(i64::from(m))?
        .checked_sub(1)?
        .checked_sub(i64::from(months))?;
    let (ny, nm) = (
        total.div_euclid(12),
        u32::try_from(total.rem_euclid(12)).ok()?.checked_add(1)?,
    );
    Some(format!(
        "{ny:04}-{nm:02}-{:02}",
        d.min(days_in_month(ny, nm))
    ))
}

impl PolicySnapshot {
    /// Builds a snapshot from a policy data pack (`policy-packs/*/pack.json`), dropping superseded
    /// rules.
    pub fn from_pack_json(json: &str) -> Result<Self, PolicyError> {
        if json.len() > crate::limits::MAX_POLICY_PACK {
            return Err(malformed("pack exceeds the size limit"));
        }
        let pack: serde_json::Value = crate::json::from_str_strict(json).map_err(|e| match e {
            crate::json::StrictJsonError::DuplicateKey => {
                malformed("pack has a name twice in one object")
            }
            crate::json::StrictJsonError::Syntax => malformed("pack is not JSON"),
        })?;
        let arr = |k: &str| {
            pack.get(k)
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
        };
        let publications = arr("publications")
            .iter()
            .map(|p| {
                Ok(Publication {
                    id: None,
                    short_ref: s(p, "short_ref")?.to_owned(),
                    legal_force: s(p, "legal_force")?.to_owned(),
                    category: s(p, "publication_category")?.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, PolicyError>>()?;
        let rule_key = |r: &serde_json::Value| -> Result<String, PolicyError> {
            let base = format!(
                "{}|{}|{}",
                s(r, "publication")?,
                s(r, "algorithm_name")?,
                s(r, "effective_from")?
            );
            Ok(match r.get("revision").and_then(|v| v.as_u64()) {
                Some(n) if n != 1 => format!("{base}|r{n}"),
                _ => base,
            })
        };
        let raw_rules = arr("algorithm_rules");
        let superseded: BTreeSet<String> = raw_rules
            .iter()
            .filter_map(|r| {
                r.get("supersedes")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .collect();
        let mut rules = Vec::new();
        for r in &raw_rules {
            if superseded.contains(&rule_key(r)?) {
                continue;
            }
            let effective_from = s(r, "effective_from")?.to_owned();
            if !date_ok(&effective_from) {
                return Err(malformed("rule effective_from"));
            }
            rules.push(AlgorithmRule {
                id: None,
                publication: s(r, "publication")?.to_owned(),
                algorithm: s(r, "algorithm_name")?.to_owned(),
                status: RuleStatus::parse(s(r, "rule_status")?)
                    .ok_or_else(|| malformed("rule_status"))?,
                recommendation: r
                    .get("recommendation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("none")
                    .to_owned(),
                effective_from,
            });
        }
        let milestones = arr("milestones")
            .iter()
            .map(|m| {
                Ok(Milestone {
                    id: None,
                    key: s(m, "key")?.to_owned(),
                    publication: s(m, "publication")?.to_owned(),
                    milestone_type: s(m, "milestone_type")?.to_owned(),
                    due_date: s(m, "due_date")?.to_owned(),
                    description: m
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, PolicyError>>()?;
        let requirements = arr("requirements")
            .iter()
            .map(|q| {
                Ok(Requirement {
                    id: None,
                    key: s(q, "key")?.to_owned(),
                    publication: s(q, "publication")?.to_owned(),
                    requirement_type: s(q, "requirement_type")?.to_owned(),
                    description: s(q, "description")?.to_owned(),
                    due_date: q
                        .get("due_date")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                })
            })
            .collect::<Result<Vec<_>, PolicyError>>()?;
        let sets = pack
            .get("algorithm_setting_sets")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let profiles = arr("profiles")
            .iter()
            .map(|p| {
                let set = sets
                    .get(s(p, "algorithm_settings")?)
                    .ok_or_else(|| malformed("algorithm_settings"))?;
                let strings = |v: Option<&serde_json::Value>| -> BTreeSet<String> {
                    v.and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let defaults = set
                    .get("defaults")
                    .and_then(|d| d.as_object())
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Profile {
                    id: None,
                    name: s(p, "profile_name")?.to_owned(),
                    publications: strings(p.get("publications")).into_iter().collect(),
                    planning_lead_time_months: p
                        .get("planning_lead_time_months")
                        .and_then(|v| v.as_u64())
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    require_validated_module: p
                        .get("require_validated_module")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    minimum_security_category: match p.get("minimum_security_category") {
                        None => DEFAULT_MINIMUM_SECURITY_CATEGORY,
                        Some(v) => v
                            .as_u64()
                            .and_then(|v| u8::try_from(v).ok())
                            .filter(|v| (1..=5).contains(v))
                            .ok_or_else(|| malformed("minimum_security_category"))?,
                    },
                    enabled: strings(set.get("enabled")),
                    defaults,
                })
            })
            .collect::<Result<Vec<_>, PolicyError>>()?;
        Ok(Self {
            publications,
            rules,
            milestones,
            requirements,
            profiles,
        })
    }

    /// A profile by name.
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// A profile by database identifier.
    pub fn profile_by_id(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id.as_deref() == Some(id))
    }

    fn publication(&self, short_ref: &str) -> Option<&Publication> {
        self.publications.iter().find(|p| p.short_ref == short_ref)
    }

    /// Resolves an algorithm under a profile on a date (`YYYY-MM-DD`).
    pub fn resolve<'a>(&'a self, profile: &Profile, algorithm: &str, date: &str) -> Resolution<'a> {
        let mut publication_rules = BTreeMap::new();
        for publication in &profile.publications {
            let latest = self
                .rules
                .iter()
                .filter(|r| {
                    &r.publication == publication
                        && r.algorithm == algorithm
                        && r.effective_from.as_str() <= date
                })
                .max_by(|a, b| a.effective_from.cmp(&b.effective_from));
            if let Some(rule) = latest {
                publication_rules.insert(publication.clone(), rule);
            }
        }
        let deciding_rule = publication_rules.values().copied().max_by_key(|r| r.status);
        Resolution {
            effective_status: deciding_rule.map(|r| r.status),
            deciding_rule,
            publication_rules,
            enabled_for_new_keys: profile.enabled.contains(algorithm),
            default_for_purposes: profile
                .defaults
                .iter()
                .filter(|(_, a)| a.as_str() == algorithm)
                .map(|(p, _)| p.clone())
                .collect(),
        }
    }

    /// The earliest milestone of a type across a profile's publications.
    pub fn earliest_milestone(
        &self,
        profile: &Profile,
        milestone_type: &str,
    ) -> Option<&Milestone> {
        self.milestones
            .iter()
            .filter(|m| {
                m.milestone_type == milestone_type && profile.publications.contains(&m.publication)
            })
            .min_by(|a, b| a.due_date.cmp(&b.due_date))
    }

    /// Checks an algorithm for a new key version under every assigned profile.
    pub fn check_new_key(
        &self,
        profiles: &[&Profile],
        algorithm: &str,
        date: &str,
    ) -> Result<(), PolicyError> {
        if profiles.is_empty() {
            return Err(malformed("no policy profile is assigned"));
        }
        for p in profiles {
            let r = self.resolve(p, algorithm, date);
            if !r.enabled_for_new_keys {
                return Err(PolicyError::NotEnabled {
                    profile: p.name.clone(),
                    algorithm: algorithm.to_owned(),
                });
            }
            if !r.effective_status.is_some_and(RuleStatus::permits_new_keys) {
                return Err(PolicyError::NotPermitted {
                    profile: p.name.clone(),
                    algorithm: algorithm.to_owned(),
                    status: r.effective_status,
                });
            }
            if let Some(category) = below_minimum(algorithm, p.minimum_security_category) {
                return Err(PolicyError::BelowMinimumCategory {
                    profile: p.name.clone(),
                    algorithm: algorithm.to_owned(),
                    category,
                    minimum: p.minimum_security_category,
                });
            }
        }
        Ok(())
    }

    fn finding(
        &self,
        profile: &Profile,
        finding_type: FindingType,
        source: Option<&str>,
        description: String,
    ) -> Finding {
        let publication = source.and_then(|p| self.publication(p));
        Finding {
            finding_type,
            severity: publication.map_or(Severity::Advisory, Severity::of),
            profile: profile.name.clone(),
            profile_id: profile.id.clone(),
            org_id: None,
            key_label: None,
            key_version: None,
            algorithm: None,
            publication: source.map(str::to_owned),
            publication_id: publication.and_then(|p| p.id.clone()),
            rule_id: None,
            milestone: None,
            requirement: None,
            description,
            proposed_change: None,
            external_due_date: None,
            internal_due_date: None,
        }
    }

    fn with_due(mut f: Finding, profile: &Profile, due: &str) -> Finding {
        f.external_due_date = Some(due.to_owned());
        f.internal_due_date = minus_months(due, profile.planning_lead_time_months);
        f
    }

    /// Compares key versions in use with the profiles' policy on `date` and returns findings:
    /// per key and algorithm (not permitted, post-quantum hybrid required, no longer enabled,
    /// scheduled restriction), and per profile (upcoming milestones, requirements, enabled
    /// algorithms its publications do not permit).
    pub fn evaluate(
        &self,
        profiles: &[&Profile],
        date: &str,
        keys: &[KeyVersionUse],
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        for profile in profiles {
            for key in keys {
                for alg in &key.algorithms {
                    if let Some(category) = below_minimum(alg, profile.minimum_security_category) {
                        let mut f = self.finding(
                            profile,
                            FindingType::BelowMinimumSecurityCategory,
                            None,
                            format!(
                                "key label {} version {} uses {alg}, NIST security category {category}, below the minimum {} of profile {}",
                                key.key_label,
                                key.key_version,
                                profile.minimum_security_category,
                                profile.name
                            ),
                        );
                        f.proposed_change = Some(format!(
                            "provision {} version {} with algorithms of category {} or higher, and rotate",
                            key.key_label,
                            key.key_version.saturating_add(1),
                            profile.minimum_security_category
                        ));
                        Self::attach_key(&mut f, key, alg);
                        out.push(f);
                    }
                    let r = self.resolve(profile, alg, date);
                    let deciding = r.deciding_rule.map(|x| x.publication.as_str());
                    let label = format!("key label {} version {}", key.key_label, key.key_version);
                    let finding = match r.effective_status {
                        Some(
                            RuleStatus::Deprecated | RuleStatus::Disallowed | RuleStatus::LegacyUse,
                        ) => {
                            let status = r.effective_status.map_or("", RuleStatus::as_str);
                            Some((
                                FindingType::AlgorithmNotPermitted,
                                deciding,
                                format!(
                                    "{label} uses {alg}, which is {status} under {}",
                                    deciding.unwrap_or("?")
                                ),
                            ))
                        }
                        Some(RuleStatus::ApprovedHybridOnly) => Some((
                            FindingType::HybridRequired,
                            deciding,
                            format!(
                                "{label} uses {alg} on its own; {} permits it only in a hybrid or composite",
                                deciding.unwrap_or("?")
                            ),
                        )),
                        _ if !r.enabled_for_new_keys => Some((
                            FindingType::Other,
                            None,
                            format!(
                                "{label} uses {alg}, which profile {} no longer enables for new key versions",
                                profile.name
                            ),
                        )),
                        _ => None,
                    };
                    if let Some((ty, source, description)) = finding {
                        let mut f = self.finding(profile, ty, source, description);
                        f.rule_id = r.deciding_rule.and_then(|x| x.id.clone());
                        f.proposed_change = Some(format!(
                            "provision {} version {} with an algorithm the profile enables and permits, and rotate",
                            key.key_label,
                            key.key_version.saturating_add(1)
                        ));
                        Self::attach_key(&mut f, key, alg);
                        out.push(f);
                        // Already not permitted: a later restriction adds nothing.
                        if ty != FindingType::Other {
                            continue;
                        }
                    }
                    // A scheduled rule change that will stop new use of the algorithm.
                    let upcoming = self
                        .rules
                        .iter()
                        .filter(|x| {
                            x.algorithm == *alg
                                && profile.publications.contains(&x.publication)
                                && x.effective_from.as_str() > date
                                && !x.status.permits_new_keys()
                        })
                        .min_by(|a, b| a.effective_from.cmp(&b.effective_from));
                    if let Some(rule) = upcoming {
                        let description = format!(
                            "{label} uses {alg}, which becomes {} under {} on {}",
                            rule.status.as_str(),
                            rule.publication,
                            rule.effective_from
                        );
                        let mut f = Self::with_due(
                            self.finding(
                                profile,
                                FindingType::MilestoneDue,
                                Some(&rule.publication),
                                description,
                            ),
                            profile,
                            &rule.effective_from,
                        );
                        f.rule_id = rule.id.clone();
                        f.proposed_change = Some(format!(
                            "plan the rotation of {} before the internal due date",
                            key.key_label
                        ));
                        Self::attach_key(&mut f, key, alg);
                        out.push(f);
                    }
                }
            }
            for m in self.milestones.iter().filter(|m| {
                profile.publications.contains(&m.publication) && m.due_date.as_str() >= date
            }) {
                let description = format!(
                    "{} milestone ({}): {}",
                    m.publication, m.milestone_type, m.description
                );
                let mut f = Self::with_due(
                    self.finding(
                        profile,
                        FindingType::MilestoneDue,
                        Some(&m.publication),
                        description,
                    ),
                    profile,
                    &m.due_date,
                );
                f.milestone = Some(m.id.clone().unwrap_or_else(|| m.key.clone()));
                out.push(f);
            }
            for q in self
                .requirements
                .iter()
                .filter(|q| profile.publications.contains(&q.publication))
            {
                let description = format!(
                    "{} requirement ({}): {}",
                    q.publication, q.requirement_type, q.description
                );
                let mut f = self.finding(
                    profile,
                    FindingType::RequirementDue,
                    Some(&q.publication),
                    description,
                );
                if let Some(d) = &q.due_date {
                    f = Self::with_due(f, profile, d);
                }
                f.requirement = Some(q.id.clone().unwrap_or_else(|| q.key.clone()));
                out.push(f);
            }
            for alg in &profile.enabled {
                if let Some(category) = below_minimum(alg, profile.minimum_security_category) {
                    let mut f = self.finding(
                        profile,
                        FindingType::BelowMinimumSecurityCategory,
                        None,
                        format!(
                            "profile {} enables {alg}, NIST security category {category}, below its minimum {}",
                            profile.name, profile.minimum_security_category
                        ),
                    );
                    f.algorithm = Some(alg.clone());
                    f.proposed_change = Some(format!("disable {alg} in profile {}", profile.name));
                    out.push(f);
                }
                let r = self.resolve(profile, alg, date);
                if !r.effective_status.is_some_and(RuleStatus::permits_new_keys) {
                    let description = match r.effective_status {
                        Some(st) => format!(
                            "profile {} enables {alg}, which is {}",
                            profile.name,
                            st.as_str()
                        ),
                        None => format!(
                            "profile {} enables {alg}, which no followed publication addresses",
                            profile.name
                        ),
                    };
                    let mut f = self.finding(
                        profile,
                        FindingType::NonEndorsedAlgorithmEnabled,
                        r.deciding_rule.map(|x| x.publication.as_str()),
                        description,
                    );
                    f.algorithm = Some(alg.clone());
                    f.rule_id = r.deciding_rule.and_then(|x| x.id.clone());
                    f.proposed_change = Some(format!("disable {alg} in profile {}", profile.name));
                    out.push(f);
                }
            }
        }
        out
    }

    /// Validated-module findings (Section 6.2) for profiles that set `require_validated_module`:
    /// * per service and provider: algorithms served directly, or as the post-quantum component of
    ///   a post-quantum hybrid or composite, outside a validated module (classical components may
    ///   run outside, NIST IR 8547 Section 3.2);
    /// * per key version: an algorithm that no observed validated module serves (only when there
    ///   are observations).
    pub fn evaluate_modules(
        &self,
        profiles: &[&Profile],
        uses: &[ProviderUse],
        keys: &[KeyVersionUse],
    ) -> Vec<Finding> {
        use crate::chain::ServedRole;
        let mut out = Vec::new();
        let counts = |a: &crate::chain::ServedAlgorithm| a.role != ServedRole::ClassicalComponent;
        // Stable descriptions (no node counts), so repeated evaluations match open actions.
        let mut outside: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
        let mut validated: BTreeSet<&str> = BTreeSet::new();
        for u in uses {
            let o = &u.observation;
            for a in o.algorithms.iter().filter(|a| counts(a)) {
                if a.validated {
                    validated.insert(&a.algorithm);
                } else {
                    outside
                        .entry((
                            u.service_name.clone(),
                            o.provider_name.clone(),
                            o.provider_version.clone(),
                        ))
                        .or_default()
                        .insert(a.algorithm.clone());
                }
            }
        }
        for profile in profiles.iter().filter(|p| p.require_validated_module) {
            for ((service, provider, version), algs) in &outside {
                let list = algs.iter().cloned().collect::<Vec<_>>().join(", ");
                let mut f = self.finding(
                    profile,
                    FindingType::ValidatedModuleRequired,
                    None,
                    format!(
                        "service {service} serves {list} through {provider} {version} outside a validated module; profile {} requires one",
                        profile.name
                    ),
                );
                f.severity = Severity::Violation;
                f.proposed_change = Some(
                    "run the service on a validated provider (e.g., the OpenSSL FIPS provider or aws-lc-rs with FIPS) with require_validated_module enabled"
                        .into(),
                );
                out.push(f);
            }
            if uses.is_empty() {
                continue;
            }
            for key in keys {
                for alg in key
                    .algorithms
                    .iter()
                    .filter(|a| !validated.contains(a.as_str()))
                {
                    let mut f = self.finding(
                        profile,
                        FindingType::ValidatedModuleRequired,
                        None,
                        format!(
                            "key label {} version {} uses {alg}, which no observed validated module serves; profile {} requires one",
                            key.key_label, key.key_version, profile.name
                        ),
                    );
                    f.severity = Severity::Violation;
                    f.proposed_change = Some(format!(
                        "serve {alg} from a validated module, or provision {} version {} with algorithms the module approves, and rotate",
                        key.key_label,
                        key.key_version.saturating_add(1)
                    ));
                    Self::attach_key(&mut f, key, alg);
                    out.push(f);
                }
            }
        }
        out
    }

    fn attach_key(f: &mut Finding, key: &KeyVersionUse, alg: &str) {
        f.org_id = key.org_id.clone();
        f.key_label = Some(key.key_label.clone());
        f.key_version = Some(key.key_version);
        f.algorithm = Some(alg.to_owned());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn months_and_dates() {
        assert_eq!(minus_months("2030-12-31", 18).unwrap(), "2029-06-30");
        assert_eq!(minus_months("2030-03-31", 1).unwrap(), "2030-02-28");
        assert_eq!(minus_months("2032-03-31", 1).unwrap(), "2032-02-29");
        assert_eq!(minus_months("2030-01-15", 0).unwrap(), "2030-01-15");
        assert!(minus_months("2030-02-30", 1).is_none());
        assert!(RuleStatus::Approved < RuleStatus::Disallowed);
    }
}
