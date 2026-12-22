//! Provider chain and startup capability check (Blueprint Sections 6.1, 6.2, and 6.4).
//!
//! Providers are tried in order. For each enabled algorithm the chain selects the first provider
//! that supports it. Post-quantum hybrid and composite algorithms are composed in the core from
//! their components, which may come from different providers. When the policy profile requires a
//! validated module, only validated providers are eligible—except for the classical component of a
//! post-quantum hybrid or composite scheme, which NIST IR 8547 (Section 3.2) allows outside the
//! validated boundary as long as the post-quantum component is inside it.

use std::sync::Arc;

use crate::composite;
use crate::hybrid;
use crate::provider::{Backend, CryptoProvider, ProviderError, ProviderInfo};

/// How an algorithm is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Served directly by the provider at this index.
    Direct(usize),
    /// Composed in the core from a post-quantum and a classical component.
    Composed {
        /// Provider index serving the post-quantum component.
        pq: usize,
        /// Provider index serving the classical component.
        classical: usize,
    },
}

/// Result of the startup capability check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    /// Algorithms that resolved, with their resolution.
    pub resolved: Vec<(String, Resolution)>,
    /// Algorithms that could not be served, with the reason.
    pub unresolved: Vec<(String, ProviderError)>,
}

impl CapabilityReport {
    /// `true` if every enabled algorithm resolved.
    pub fn is_complete(&self) -> bool {
        self.unresolved.is_empty()
    }
}

/// How a provider serves an enabled algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServedRole {
    /// The provider implements the algorithm itself.
    Direct,
    /// The provider serves the post-quantum component of a post-quantum hybrid or composite.
    PqComponent,
    /// The provider serves the classical component of a post-quantum hybrid or composite (permitted
    /// outside a validated module, NIST IR 8547 Section 3.2).
    ClassicalComponent,
}

impl ServedRole {
    /// The inventory value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::PqComponent => "pq_component",
            Self::ClassicalComponent => "classical_component",
        }
    }

    /// Parses an inventory value.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "pq_component" => Some(Self::PqComponent),
            "classical_component" => Some(Self::ClassicalComponent),
            _ => None,
        }
    }
}

/// One enabled algorithm as a provider serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedAlgorithm {
    /// The enabled algorithm (`algorithm_name`; for a post-quantum hybrid or composite, its own
    /// name).
    pub algorithm: String,
    /// How the provider serves it.
    pub role: ServedRole,
    /// Whether the served part runs inside the provider's validated module.
    pub validated: bool,
}

/// What one provider serves on a node (`crypto_provider_inventory`, CBOM evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderObservation {
    /// Provider name.
    pub provider_name: String,
    /// Provider or module version.
    pub provider_version: String,
    /// Deployment architecture.
    pub backend: Backend,
    /// The provider runs inside a FIPS 140-3 validated module.
    pub validated_module: bool,
    /// CMVP certificate number, when known.
    pub cmvp_certificate: Option<String>,
    /// Algorithms served, in check order.
    pub algorithms: Vec<ServedAlgorithm>,
}

impl ProviderObservation {
    /// `algorithms_json`: `[{"algorithm": .., "role": .., "validated": ..}, ..]`.
    pub fn algorithms_json(&self) -> String {
        serde_json::Value::Array(
            self.algorithms
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "algorithm": a.algorithm,
                        "role": a.role.as_str(),
                        "validated": a.validated,
                    })
                })
                .collect(),
        )
        .to_string()
    }

    /// Parses `algorithms_json`.
    pub fn parse_algorithms_json(json: &str) -> Option<Vec<ServedAlgorithm>> {
        let v: serde_json::Value = serde_json::from_str(json).ok()?;
        v.as_array()?
            .iter()
            .map(|a| {
                Some(ServedAlgorithm {
                    algorithm: a.get("algorithm")?.as_str()?.to_owned(),
                    role: ServedRole::parse(a.get("role")?.as_str()?)?,
                    validated: a.get("validated")?.as_bool()?,
                })
            })
            .collect()
    }
}

/// Ordered list of providers.
pub struct ProviderChain {
    providers: Vec<Arc<dyn CryptoProvider>>,
    names: Vec<&'static str>,
    require_validated_module: bool,
}

impl ProviderChain {
    /// Builds a chain. `require_validated_module` comes from the policy profile (Section 6.2).
    pub fn new(providers: Vec<Arc<dyn CryptoProvider>>, require_validated_module: bool) -> Self {
        let names = providers.iter().map(|p| p.info().name).collect();
        Self {
            providers,
            names,
            require_validated_module,
        }
    }

    /// The provider with the given name (the owner named by a [`crate::provider::KeyHandle`]).
    pub fn by_name(&self, name: &str) -> Option<&dyn CryptoProvider> {
        self.names
            .iter()
            .position(|n| *n == name)
            .and_then(|i| self.providers.get(i))
            .map(|p| p.as_ref())
    }

    /// Descriptions of the providers, for the provider inventory.
    pub fn inventory(&self) -> Vec<ProviderInfo> {
        self.providers.iter().map(|p| p.info()).collect()
    }

    /// The provider at `index`, if there is one.
    pub fn provider(&self, index: usize) -> Option<&dyn CryptoProvider> {
        self.providers.get(index).map(|p| p.as_ref())
    }

    fn find(
        &self,
        algorithm: &str,
        must_be_validated: bool,
        needs_context: bool,
    ) -> Result<usize, ProviderError> {
        let mut implemented = false;
        for (i, p) in self.providers.iter().enumerate() {
            if !p.supports(algorithm) || (needs_context && !p.supports_signature_context(algorithm))
            {
                continue;
            }
            implemented = true;
            if !must_be_validated || p.is_validated(algorithm) {
                return Ok(i);
            }
        }
        Err(if implemented {
            ProviderError::NotValidated(algorithm.to_owned())
        } else {
            ProviderError::Unsupported(algorithm.to_owned())
        })
    }

    /// Resolves one algorithm.
    pub fn resolve(&self, algorithm: &str) -> Result<Resolution, ProviderError> {
        let composed = if algorithm == hybrid::X25519_MLKEM768 {
            Some((hybrid::PQ_COMPONENT, hybrid::CLASSICAL_COMPONENT, false))
        } else {
            composite::combination(algorithm).map(|c| (c.pq, c.classical, true))
        };
        match composed {
            Some((pq, classical, needs_context)) => Ok(Resolution::Composed {
                pq: self.find(pq, self.require_validated_module, needs_context)?,
                classical: self.find(classical, false, false)?,
            }),
            None => Ok(Resolution::Direct(self.find(
                algorithm,
                self.require_validated_module,
                false,
            )?)),
        }
    }

    /// A new UUIDv7 from the [process-wide generator](crate::ids::process_generator), with
    /// randomness from the first provider. `None` if no provider or randomness is available.
    pub fn new_uuid_v7(&self, now_ms: u64) -> Option<String> {
        let provider = self.provider(0)?;
        crate::ids::process_generator().next(now_ms, &mut |buf: &mut [u8]| match provider
            .random_bytes(buf.len())
        {
            Ok(r) if r.len() == buf.len() => {
                buf.copy_from_slice(&r);
                true
            }
            _ => false,
        })
    }

    /// Whether the chain was built to require a validated module.
    pub fn requires_validated_module(&self) -> bool {
        self.require_validated_module
    }

    /// What each provider serves according to a capability report, for the provider inventory:
    /// one observation per provider that serves at least one algorithm, in chain order.
    pub fn observe(&self, report: &CapabilityReport) -> Vec<ProviderObservation> {
        let mut served: Vec<Vec<ServedAlgorithm>> = vec![Vec::new(); self.providers.len()];
        let mut add = |index: usize, algorithm: &str, component: &str, role: ServedRole| {
            if let (Some(p), Some(list)) = (self.providers.get(index), served.get_mut(index)) {
                list.push(ServedAlgorithm {
                    algorithm: algorithm.to_owned(),
                    role,
                    validated: p.info().validated_module && p.is_validated(component),
                });
            }
        };
        for (algorithm, resolution) in &report.resolved {
            match resolution {
                Resolution::Direct(i) => add(*i, algorithm, algorithm, ServedRole::Direct),
                Resolution::Composed { pq, classical } => {
                    let (pq_name, classical_name) = if algorithm == hybrid::X25519_MLKEM768 {
                        (hybrid::PQ_COMPONENT, hybrid::CLASSICAL_COMPONENT)
                    } else {
                        match composite::combination(algorithm) {
                            Some(c) => (c.pq, c.classical),
                            None => continue,
                        }
                    };
                    add(*pq, algorithm, pq_name, ServedRole::PqComponent);
                    add(
                        *classical,
                        algorithm,
                        classical_name,
                        ServedRole::ClassicalComponent,
                    );
                }
            }
        }
        self.providers
            .iter()
            .zip(served)
            .filter(|(_, list)| !list.is_empty())
            .map(|(p, algorithms)| {
                let info = p.info();
                ProviderObservation {
                    provider_name: info.name.to_owned(),
                    provider_version: info.version,
                    backend: info.backend,
                    validated_module: info.validated_module,
                    cmvp_certificate: info.cmvp_certificate.map(str::to_owned),
                    algorithms,
                }
            })
            .collect()
    }

    /// Startup capability check: every algorithm enabled by the policy profile must resolve.
    /// The library refuses to start when the report is incomplete.
    pub fn check(&self, enabled_algorithms: &[&str]) -> CapabilityReport {
        let mut report = CapabilityReport {
            resolved: Vec::new(),
            unresolved: Vec::new(),
        };
        for a in enabled_algorithms {
            match self.resolve(a) {
                Ok(r) => report.resolved.push(((*a).to_owned(), r)),
                Err(e) => report.unresolved.push(((*a).to_owned(), e)),
            }
        }
        report
    }
}
