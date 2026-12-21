//! The live cryptographic bill of materials (`ICbomExporter`, Blueprint Section 4.3): renders the
//! key metadata and the provider inventory as a CycloneDX 1.6 document.
//!
//! The document never contains key material or secret-store references. Tenant identifiers and
//! node names are left out unless [`CbomOptions`] asks for them; key versions that differ only in
//! those are counted instead. It covers what goes through the library and nothing else.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::policy::{ProviderUse, nist_security_category, registry_algorithm_type};
use crate::provider::Backend;
use crate::{composite, hybrid};

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CbomPurpose {
    /// Encrypts values, directly or through a KEM.
    Encryption,
    /// Wraps the keys of data subjects (Mode C).
    SubjectKeyWrap,
    /// Signs or authenticates values.
    Authentication,
    /// Computes blind indexes.
    BlindIndex,
}

impl CbomPurpose {
    /// The name used in the document.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Encryption => "encryption",
            Self::SubjectKeyWrap => "subject-key-wrap",
            Self::Authentication => "authentication",
            Self::BlindIndex => "blind-index",
        }
    }
}

/// One key of a key version, from the metadata store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbomKey {
    /// Tenant.
    pub org_id: Option<String>,
    /// The key belongs to a counterparty (only its public key is held).
    pub counterparty: bool,
    /// Label.
    pub key_label: String,
    /// Version.
    pub key_version: u32,
    /// Purpose.
    pub purpose: CbomPurpose,
    /// The key's own algorithm first (the KEM in Mode B), then others used with it.
    pub algorithms: Vec<String>,
    /// `is_active_status` as stored.
    pub status: String,
    /// Creation time (ISO 8601, UTC).
    pub created: Option<String>,
}

/// What to include beyond the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CbomOptions {
    /// List keys per tenant, with the tenant identifier.
    pub include_tenants: bool,
    /// List the node names of each service.
    pub include_nodes: bool,
}

/// The state a CBOM is rendered from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbomInput {
    /// Serial number: a UUID, new for every document.
    pub serial_uuid: String,
    /// Time of the export (ISO 8601, UTC).
    pub timestamp: String,
    /// All key versions, in every status.
    pub keys: Vec<CbomKey>,
    /// The latest provider observations.
    pub providers: Vec<ProviderUse>,
}

type KeyGroup<'a> = (
    &'a str,
    u32,
    CbomPurpose,
    bool,
    &'a [String],
    &'a str,
    Option<&'a str>,
);

fn property(name: &str, value: impl Into<String>) -> Value {
    json!({ "name": format!("pqc-agility:{name}"), "value": value.into() })
}

fn algorithm_ref(name: &str) -> String {
    format!("crypto/algorithm/{name}")
}

/// A classical public-key algorithm: broken by a large quantum computer when used on its own.
/// These are the registry's KEMs and signatures without a category; HQC has none yet because its
/// standard is not final.
fn is_quantum_vulnerable(name: &str) -> bool {
    matches!(registry_algorithm_type(name), Some("kem" | "signature"))
        && nist_security_category(name).is_none()
        && name != "HQC-KEM"
}

fn components_of(name: &str) -> Option<(&'static str, &'static str)> {
    if name == hybrid::X25519_MLKEM768 {
        Some((hybrid::PQ_COMPONENT, hybrid::CLASSICAL_COMPONENT))
    } else {
        composite::combination(name).map(|c| (c.pq, c.classical))
    }
}

fn algorithm_component(name: &str, in_use: bool) -> Value {
    let (primitive, functions): (&str, &[&str]) = match (registry_algorithm_type(name), name) {
        (Some("cipher"), "XCHACHA20") => ("stream-cipher", &["encrypt", "decrypt"]),
        (Some("cipher"), _) => ("block-cipher", &["encrypt", "decrypt"]),
        (Some("kem"), "X25519") => ("key-agree", &["keyderive"]),
        (Some("kem"), _) => ("kem", &["encapsulate", "decapsulate"]),
        (Some("signature"), _) => ("signature", &["sign", "verify"]),
        (Some("mac"), _) => ("mac", &["tag"]),
        (Some("kdf"), _) => ("kdf", &["keyderive"]),
        (Some("hash"), _) => ("hash", &["digest"]),
        (Some("key_wrap"), _) => ("other", &["encrypt", "decrypt"]),
        _ => ("unknown", &["unknown"]),
    };
    let mut p = Map::new();
    p.insert("primitive".into(), json!(primitive));
    p.insert("cryptoFunctions".into(), json!(functions));
    if name == "AES-256-CTR" {
        p.insert("mode".into(), json!("ctr"));
    }
    if is_quantum_vulnerable(name) {
        p.insert("nistQuantumSecurityLevel".into(), json!(0));
    } else if let Some(category) = nist_security_category(name) {
        p.insert("nistQuantumSecurityLevel".into(), json!(category));
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": algorithm_ref(name),
        "name": name,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": p },
        "properties": [
            property("in-use", in_use.to_string()),
            property("quantum-vulnerable", is_quantum_vulnerable(name).to_string()),
        ],
    })
}

/// The CycloneDX (NIST SP 800-57) state of a stored key status.
fn key_state(status: &str) -> Option<&'static str> {
    match status {
        "active" => Some("active"),
        // Still processes values protected earlier, never new ones.
        "verify_decrypt_only" | "disabled" => Some("deactivated"),
        "compromised_revoked" => Some("compromised"),
        "destroyed" => Some("destroyed"),
        _ => None,
    }
}

fn key_type(purpose: CbomPurpose, algorithm: &str, counterparty: bool) -> &'static str {
    let public_key_algorithm = matches!(
        registry_algorithm_type(algorithm),
        Some("kem" | "signature")
    );
    match (purpose, public_key_algorithm, counterparty) {
        (_, true, true) => "public-key",
        (_, true, false) => "private-key",
        _ => "secret-key",
    }
}

fn dependency(reference: &str, field: &str, on: &BTreeSet<String>) -> Value {
    let mut d = Map::new();
    d.insert("ref".into(), json!(reference));
    if !on.is_empty() {
        d.insert(field.into(), json!(on));
    }
    Value::Object(d)
}

impl CbomPurpose {
    /// Parses the name used in the document.
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Encryption,
            Self::SubjectKeyWrap,
            Self::Authentication,
            Self::BlindIndex,
        ]
        .into_iter()
        .find(|p| p.as_str() == s)
    }
}

/// Renders the CBOM as CycloneDX 1.6 JSON. The order of the entries depends only on the input.
pub fn to_cyclonedx(input: &CbomInput, options: CbomOptions) -> String {
    let mut components: Vec<Value> = Vec::new();
    let mut dependencies: Vec<Value> = Vec::new();

    // Algorithms: used by a key, a part of one that is, or available from a provider.
    let mut algorithms: BTreeMap<&str, bool> = BTreeMap::new();
    for name in input.keys.iter().flat_map(|k| &k.algorithms) {
        algorithms.insert(name, true);
        if let Some((pq, classical)) = components_of(name) {
            algorithms.insert(pq, true);
            algorithms.insert(classical, true);
        }
    }
    for served in input
        .providers
        .iter()
        .flat_map(|p| &p.observation.algorithms)
    {
        algorithms.entry(&served.algorithm).or_insert(false);
    }
    for (name, in_use) in &algorithms {
        components.push(algorithm_component(name, *in_use));
        if let Some((pq, classical)) = components_of(name)
            && algorithms.contains_key(pq)
            && algorithms.contains_key(classical)
        {
            let parts = [algorithm_ref(pq), algorithm_ref(classical)].into();
            dependencies.push(dependency(&algorithm_ref(name), "dependsOn", &parts));
        }
    }

    // Keys, counted over tenants unless tenants are listed.
    let mut groups: BTreeMap<KeyGroup<'_>, (u64, Option<&str>)> = BTreeMap::new();
    for k in &input.keys {
        let tenant = k.org_id.as_deref().filter(|_| options.include_tenants);
        let entry = groups
            .entry((
                &k.key_label,
                k.key_version,
                k.purpose,
                k.counterparty,
                &k.algorithms,
                &k.status,
                tenant,
            ))
            .or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = match (entry.1, k.created.as_deref()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    for (n, (group, (count, created))) in groups.iter().enumerate() {
        let (label, version, purpose, counterparty, used, status, tenant) = *group;
        let reference = format!("crypto/key/{n}/{label}/v{version}/{}", purpose.as_str());
        let mut material = Map::new();
        if let Some(own) = used.first() {
            material.insert("type".into(), json!(key_type(purpose, own, counterparty)));
            material.insert("algorithmRef".into(), json!(algorithm_ref(own)));
        }
        if let Some(state) = key_state(status) {
            material.insert("state".into(), json!(state));
        }
        if let Some(created) = created {
            material.insert("creationDate".into(), json!(created));
        }
        let mut properties = vec![
            property("key-label", label),
            property("key-version", version.to_string()),
            property("purpose", purpose.as_str()),
            property("status", status),
            property("owner", if counterparty { "counterparty" } else { "self" }),
            property("keys", count.to_string()),
        ];
        properties.extend(tenant.map(|t| property("tenant", t)));
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": reference,
            "name": format!("{label} v{version} ({})", purpose.as_str()),
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": material,
            },
            "properties": properties,
        }));
        let on = used.iter().map(|a| algorithm_ref(a)).collect();
        dependencies.push(dependency(&reference, "dependsOn", &on));
    }

    // Cryptographic modules, and the services that use them.
    let mut modules: BTreeMap<String, (&ProviderUse, BTreeSet<String>)> = BTreeMap::new();
    let mut services: BTreeMap<&str, (BTreeSet<String>, BTreeSet<&str>)> = BTreeMap::new();
    for p in &input.providers {
        let o = &p.observation;
        let reference = format!(
            "crypto/module/{}@{}{}",
            o.provider_name,
            o.provider_version,
            if o.validated_module { "/validated" } else { "" }
        );
        let module = modules
            .entry(reference.clone())
            .or_insert_with(|| (p, BTreeSet::new()));
        module
            .1
            .extend(o.algorithms.iter().map(|a| algorithm_ref(&a.algorithm)));
        let service = services.entry(&p.service_name).or_default();
        service.0.insert(reference);
        service.1.insert(&p.node_id);
    }
    for (reference, (p, provides)) in &modules {
        let o = &p.observation;
        let backend = match o.backend {
            Backend::Native => "native",
            Backend::Core => "core",
        };
        let mut properties = vec![
            property("backend", backend),
            property("validated-module", o.validated_module.to_string()),
        ];
        properties.extend(
            o.cmvp_certificate
                .as_deref()
                .map(|c| property("cmvp-certificate", c)),
        );
        components.push(json!({
            "type": "library",
            "bom-ref": reference,
            "name": o.provider_name,
            "version": o.provider_version,
            "properties": properties,
        }));
        dependencies.push(dependency(reference, "provides", provides));
    }
    for (name, (uses, nodes)) in &services {
        let reference = format!("service/{name}");
        let mut properties = vec![property("nodes", nodes.len().to_string())];
        if options.include_nodes {
            properties.extend(nodes.iter().map(|n| property("node", *n)));
        }
        components.push(json!({
            "type": "application",
            "bom-ref": reference,
            "name": name,
            "properties": properties,
        }));
        dependencies.push(dependency(&reference, "dependsOn", uses));
    }

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", input.serial_uuid),
        "version": 1,
        "metadata": {
            "timestamp": input.timestamp,
            "tools": { "components": [{
                "type": "library",
                "name": "pqc-agility",
                "version": env!("CARGO_PKG_VERSION"),
            }]},
            "properties": [
                property("scope", "Only data protected through PQC Agility. TLS, other libraries, and purchased products are not covered."),
            ],
        },
        "components": components,
        "dependencies": dependencies,
    })
    .to_string()
}
