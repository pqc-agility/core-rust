//! HashiCorp Vault / OpenBao **KV version 2** adapter for the secrets-store ports
//! (`ISecretKeyStore` to read key material, `ISecretKeyWriter` for the provisioning service).
//!
//! * **Layout:** each secret is one KV entry `{mount}/data/{path_prefix}/{uuid}` holding
//!   `material_b64`, `kind` (`symmetric_key`, `private_key`, `public_key`), and `algorithm`. The
//!   reference recorded in the key metadata (`secret_key_ref` and similar) is the path below the
//!   mount, `{path_prefix}/{uuid}`, so moving the mount does not rewrite the metadata.
//! * **Writes never overwrite:** entries are created with check-and-set version 0, so a reference
//!   always names the material it was created with.
//! * **Confinement:** only references under the configured `path_prefix` are read or destroyed,
//!   so a modified metadata row cannot make the library read other secrets.
//! * **Destruction** removes every version and the metadata of the entry (`DELETE
//!   {mount}/metadata/{path}`); an entry that is already gone counts as destroyed.
//! * **Least privilege:** the runtime token needs `read` on `{mount}/data/{path_prefix}/*`; the
//!   provisioning token needs `create` there and `delete` on `{mount}/metadata/{path_prefix}/*`.
//! * **Transport and tokens:** see [`pqc_agility_vault_client`] (HTTPS with post-quantum hybrid
//!   TLS, no redirects, bounded retries, token files for Vault Agent / OpenBao Agent sinks).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::{
    SecretKeyStore, SecretKeyWriter, StoreError, StoreErrorKind, StoreResult,
};
pub use pqc_agility_vault_client::{
    KubernetesAuth, StaticToken, TokenFile, TokenSource, VaultConfig, VaultError, token_from_env,
};
use pqc_agility_vault_client::{Method, Response, VaultClient, env, valid_path, valid_segment};
use zeroize::Zeroizing;

/// `secret_store_provider` recorded for material stored by this adapter.
pub const PROVIDER_ID: &str = "vault_kv";

/// Largest secret accepted (well above any key in the registry).
const MAX_MATERIAL: usize = 64 * 1024;

/// KV settings. [`VaultKvConfig::from_env`] reads them from the environment.
#[derive(Debug, Clone)]
pub struct VaultKvConfig {
    /// Server settings.
    pub server: VaultConfig,
    /// KV version 2 mount (default `secret`).
    pub mount: String,
    /// Path below the mount for this library's entries (default `pqc-agility`).
    pub path_prefix: String,
}

impl VaultKvConfig {
    /// Server settings with the default mount and prefix.
    pub fn new(server: VaultConfig) -> Self {
        Self {
            server,
            mount: "secret".into(),
            path_prefix: "pqc-agility".into(),
        }
    }

    /// Reads the server settings ([`VaultConfig::from_env`]) and `{prefix}_KV_MOUNT`,
    /// `{prefix}_KV_PATH_PREFIX`.
    pub fn from_env(prefix: &str) -> Result<Self, VaultError> {
        let mut c = Self::new(VaultConfig::from_env(prefix)?);
        if let Some(m) = env(prefix, "KV_MOUNT") {
            c.mount = m;
        }
        if let Some(p) = env(prefix, "KV_PATH_PREFIX") {
            c.path_prefix = p;
        }
        Ok(c)
    }
}

/// The KV store (both ports).
pub struct VaultKvStore {
    client: VaultClient,
    mount: String,
    prefix: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for VaultKvStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKvStore")
            .field("mount", &self.mount)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

fn store_err(e: &VaultError) -> StoreError {
    let kind = match e {
        VaultError::Config(_) => StoreErrorKind::InvalidInput,
        VaultError::Refused(s) => StoreErrorKind::from_http_status(*s),
        VaultError::Token | VaultError::Unavailable | VaultError::Malformed => {
            StoreErrorKind::Unavailable
        }
    };
    StoreError::new(kind, format!("secrets store: {e}"))
}

fn rejected(what: &str, status: u16) -> StoreError {
    StoreError::new(
        StoreErrorKind::from_http_status(status),
        format!("{what} (HTTP {status})"),
    )
}

impl VaultKvStore {
    /// Creates the store. `chain` generates the identifiers of new entries (UUIDv7).
    pub fn new(
        config: &VaultKvConfig,
        token: Arc<dyn TokenSource>,
        chain: Arc<ProviderChain>,
    ) -> Result<Self, VaultError> {
        if !valid_path(&config.mount) || !valid_path(&config.path_prefix) {
            return Err(VaultError::Config(
                "mount or path prefix has invalid characters",
            ));
        }
        Ok(Self {
            client: VaultClient::new(&config.server, token, "pqc-agility-secrets-vault")?,
            mount: config.mount.clone(),
            prefix: config.path_prefix.clone(),
            chain,
        })
    }

    /// The reference must be `{path_prefix}/{segment}`.
    fn checked<'a>(&self, reference: &'a str) -> StoreResult<&'a str> {
        let rest = reference
            .strip_prefix(self.prefix.as_str())
            .and_then(|r| r.strip_prefix('/'))
            .ok_or(StoreError::invalid_input(
                "secret reference outside the configured prefix",
            ))?;
        if !valid_segment(rest) {
            return Err(StoreError::invalid_input("invalid secret reference"));
        }
        Ok(reference)
    }
}

impl SecretKeyStore for VaultKvStore {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        let r = self.checked(reference)?;
        let path = format!("{}/data/{r}", self.mount);
        match self
            .client
            .request(Method::Get, &path, None)
            .map_err(|e| store_err(&e))?
        {
            Response::Ok(json) => {
                let encoded = json
                    .get("data")
                    .and_then(|d| d.get("data"))
                    .and_then(|d| d.get("material_b64"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or(StoreError::data("secret entry without material"))?;
                let material = Zeroizing::new(
                    B64.decode(encoded)
                        .map_err(|_| StoreError::data("secret material is not Base64"))?,
                );
                if material.is_empty() || material.len() > MAX_MATERIAL {
                    return Err(StoreError::data("secret material has an invalid size"));
                }
                Ok(material)
            }
            Response::NotFound => Err(StoreError::data("secret not found")),
            Response::Rejected(s) => Err(rejected("secrets store refused the request", s)),
        }
    }
}

impl SecretKeyWriter for VaultKvStore {
    fn provider_id(&self) -> &str {
        PROVIDER_ID
    }

    fn store(&self, kind: &str, algorithm: &str, material: &[u8]) -> StoreResult<String> {
        if !matches!(kind, "symmetric_key" | "private_key" | "public_key") {
            return Err(StoreError::invalid_input("unknown secret kind"));
        }
        if material.is_empty() || material.len() > MAX_MATERIAL || algorithm.len() > 64 {
            return Err(StoreError::data("secret material has an invalid size"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let id = self
            .chain
            .new_uuid_v7(now)
            .ok_or(StoreError::unavailable("random"))?;
        let reference = format!("{}/{id}", self.prefix);
        let encoded = Zeroizing::new(B64.encode(material));
        let body = serde_json::json!({
            "options": { "cas": 0 },
            "data": { "material_b64": encoded.as_str(), "kind": kind, "algorithm": algorithm },
        });
        let path = format!("{}/data/{reference}", self.mount);
        match self
            .client
            .request(Method::Post, &path, Some(&body))
            .map_err(|e| store_err(&e))?
        {
            Response::Ok(_) => Ok(reference),
            Response::NotFound => Err(StoreError::invalid_input("KV mount not found")),
            Response::Rejected(s) => Err(rejected("secrets store refused the request", s)),
        }
    }

    fn destroy(&self, reference: &str) -> StoreResult<()> {
        let r = self.checked(reference)?;
        let path = format!("{}/metadata/{r}", self.mount);
        match self
            .client
            .request(Method::Delete, &path, None)
            .map_err(|e| store_err(&e))?
        {
            Response::Ok(_) | Response::NotFound => Ok(()),
            Response::Rejected(s) => Err(rejected("secrets store refused the request", s)),
        }
    }
}

/// Short-lived database users from the Vault / OpenBao **database secrets engine**
/// (`GET {mount}/creds/{role}`): each set of credentials is cached and replaced after two thirds
/// of its lease, and store adapters retire connections opened with it at that point, before the
/// secrets engine revokes the user. No database password is stored anywhere.
///
/// The token needs `read` on `{mount}/creds/{role}`.
pub struct VaultDatabaseCredentials {
    client: pqc_agility_vault_client::VaultClient,
    path: String,
    cached: std::sync::Mutex<Option<pqc_agility_core::credentials::DatabaseCredential>>,
}

impl std::fmt::Debug for VaultDatabaseCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultDatabaseCredentials")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl VaultDatabaseCredentials {
    /// Credentials of `role` from the secrets engine mounted at `mount` (default `database`).
    pub fn new(
        server: &VaultConfig,
        token: Arc<dyn TokenSource>,
        mount: &str,
        role: &str,
    ) -> Result<Self, VaultError> {
        if !valid_path(mount) || !valid_segment(role) {
            return Err(VaultError::Config(
                "database credentials mount or role is invalid",
            ));
        }
        Ok(Self {
            client: VaultClient::new(server, token, "pqc-agility-database-credentials")?,
            path: format!("{mount}/creds/{role}"),
            cached: std::sync::Mutex::new(None),
        })
    }
}

impl pqc_agility_core::credentials::DatabaseCredentials for VaultDatabaseCredentials {
    fn current(&self) -> StoreResult<pqc_agility_core::credentials::DatabaseCredential> {
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = cached.as_ref()
            && c.renew_at.is_some_and(|t| std::time::Instant::now() < t)
        {
            return Ok(c.clone());
        }
        let started = std::time::Instant::now();
        let json = match self
            .client
            .request(Method::Get, &self.path, None)
            .map_err(|e| store_err(&e))?
        {
            Response::Ok(json) => json,
            Response::NotFound => {
                return Err(StoreError::refused("database credentials role not found"));
            }
            Response::Rejected(s) => {
                return Err(rejected("database credentials refused", s));
            }
        };
        let field = |k: &str| {
            json.get("data")
                .and_then(|d| d.get(k))
                .and_then(serde_json::Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(StoreError::data("malformed database credentials"))
        };
        let lease = json
            .get("lease_duration")
            .and_then(serde_json::Value::as_u64)
            .filter(|l| *l > 0)
            .ok_or(StoreError::data("database credentials without a lease"))?;
        let credential = pqc_agility_core::credentials::DatabaseCredential {
            username: field("username")?.to_owned(),
            password: Zeroizing::new(field("password")?.to_owned()),
            renew_at: started
                .checked_add(std::time::Duration::from_secs(lease.saturating_mul(2) / 3)),
        };
        *cached = Some(credential.clone());
        Ok(credential)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn vault_errors_have_kinds() {
        assert_eq!(
            store_err(&VaultError::Refused(403)).kind(),
            StoreErrorKind::Refused
        );
        assert_eq!(
            store_err(&VaultError::Refused(429)).kind(),
            StoreErrorKind::Busy
        );
        assert_eq!(
            store_err(&VaultError::Refused(400)).kind(),
            StoreErrorKind::InvalidInput
        );
        assert_eq!(
            store_err(&VaultError::Unavailable).kind(),
            StoreErrorKind::Unavailable
        );
        assert_eq!(rejected("x", 412).kind(), StoreErrorKind::Conflict);
    }

    fn store() -> VaultKvStore {
        let mut server = VaultConfig::new("https://vault.internal:8200");
        server.retries = 0;
        let mut c = VaultKvConfig::new(server);
        c.path_prefix = "team-a/pqc".into();
        VaultKvStore::new(
            &c,
            Arc::new(StaticToken::new("t")),
            Arc::new(ProviderChain::new(Vec::new(), false)),
        )
        .unwrap()
    }

    #[test]
    fn references_are_confined_to_the_prefix() {
        let s = store();
        assert!(
            s.checked("team-a/pqc/0190f1a2-0000-7000-8000-000000000001")
                .is_ok()
        );
        for bad in [
            "team-a/other/x",
            "team-a/pqc",
            "team-a/pqc/",
            "team-a/pqc/../x",
            "team-a/pqc/a/b",
            "team-a/pqcx/y",
            "/team-a/pqc/x",
        ] {
            assert!(s.checked(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn configuration_is_validated() {
        let mut c = VaultKvConfig::new(VaultConfig::new("https://v:8200"));
        c.mount = "../sys".into();
        assert!(
            VaultKvStore::new(
                &c,
                Arc::new(StaticToken::new("t")),
                Arc::new(ProviderChain::new(Vec::new(), false))
            )
            .is_err()
        );
        assert!(store().store("password", "AES-256-CTR", &[1]).is_err());
    }
}
