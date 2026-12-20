//! HTTP client for HashiCorp Vault and OpenBao, shared by the Transit key-wrapping adapter and
//! the KV secrets-store adapter. Vault and OpenBao expose the same API, so one client serves both.
//!
//! * **Transport:** HTTPS only unless [`VaultConfig::allow_plain_http`] is set (development
//!   servers); TLS over aws-lc-rs with the hybrid `X25519MLKEM768` key exchange preferred;
//!   redirects are not followed, so the token is never forwarded; responses are size limited; a
//!   global timeout and bounded retries (transport failures and 5xx responses) apply.
//! * **Tokens:** a [`TokenSource`] supplies the token for each request: [`TokenFile`] (re-read on
//!   every request, so a Vault Agent or OpenBao Agent sink can renew it) or [`StaticToken`].
//! * **Errors** never carry the token, request bodies, or response bodies.
//! * **Blocking I/O:** call from a thread that may block.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

/// Largest response body accepted.
const MAX_RESPONSE_BYTES: u64 = 256 * 1024;

/// Client failures (no secrets in any variant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Invalid configuration (the message names the setting, never a secret).
    Config(&'static str),
    /// The token could not be obtained.
    Token,
    /// Transport failure, timeout, or a server error after retries.
    Unavailable,
    /// The server refused the request (4xx other than 404).
    Refused(u16),
    /// Unexpected response.
    Malformed,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "invalid Vault configuration: {m}"),
            Self::Token => f.write_str("Vault token unavailable"),
            Self::Unavailable => f.write_str("Vault unavailable"),
            Self::Refused(s) => write!(f, "Vault refused the request (HTTP {s})"),
            Self::Malformed => f.write_str("unexpected Vault response"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Supplies the token for each request (static, file-based, or an auth method implemented by
/// the application).
pub trait TokenSource: Send + Sync {
    /// The current token.
    fn token(&self) -> Result<Zeroizing<String>, VaultError>;
}

/// A fixed token.
pub struct StaticToken(Zeroizing<String>);

impl StaticToken {
    /// Wraps a token.
    pub fn new(token: impl Into<String>) -> Self {
        Self(Zeroizing::new(token.into()))
    }
}

impl TokenSource for StaticToken {
    fn token(&self) -> Result<Zeroizing<String>, VaultError> {
        Ok(self.0.clone())
    }
}

/// A token read from a file on every request.
pub struct TokenFile(PathBuf);

impl TokenFile {
    /// Reads the token from `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

impl TokenSource for TokenFile {
    fn token(&self) -> Result<Zeroizing<String>, VaultError> {
        let raw = Zeroizing::new(std::fs::read_to_string(&self.0).map_err(|_| VaultError::Token)?);
        let token = raw.trim();
        if token.is_empty() {
            return Err(VaultError::Token);
        }
        Ok(Zeroizing::new(token.to_owned()))
    }
}

/// Client settings. [`VaultConfig::from_env`] reads them from the environment.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// Server address, e.g. `https://vault.internal:8200` (no path).
    pub address: String,
    /// Vault Enterprise / OpenBao namespace (`X-Vault-Namespace`).
    pub namespace: Option<String>,
    /// Timeout for one request, connection included.
    pub timeout: Duration,
    /// Additional attempts after a transport failure or a 5xx response.
    pub retries: u32,
    /// PEM file with the CA certificates to trust instead of the Mozilla roots.
    pub ca_file: Option<PathBuf>,
    /// Permit `http://` (development servers only).
    pub allow_plain_http: bool,
}

impl VaultConfig {
    /// Defaults: 5-second timeout, 2 retries, Mozilla roots, HTTPS only.
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            namespace: None,
            timeout: Duration::from_secs(5),
            retries: 2,
            ca_file: None,
            allow_plain_http: false,
        }
    }

    /// Reads `{prefix}_ADDR` (required), `{prefix}_NAMESPACE`, `{prefix}_TIMEOUT_MS`,
    /// `{prefix}_RETRIES`, `{prefix}_CA_FILE`, and `{prefix}_ALLOW_PLAIN_HTTP` (`true`).
    pub fn from_env(prefix: &str) -> Result<Self, VaultError> {
        let var = |name: &str| env(prefix, name);
        let mut c = Self::new(var("ADDR").ok_or(VaultError::Config("ADDR is required"))?);
        c.namespace = var("NAMESPACE");
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout =
                Duration::from_millis(ms.parse().map_err(|_| VaultError::Config("TIMEOUT_MS"))?);
        }
        if let Some(r) = var("RETRIES") {
            c.retries = r.parse().map_err(|_| VaultError::Config("RETRIES"))?;
        }
        c.ca_file = var("CA_FILE").map(PathBuf::from);
        c.allow_plain_http = var("ALLOW_PLAIN_HTTP").is_some_and(|v| v == "true");
        Ok(c)
    }
}

/// `{prefix}_{name}`, when set and not empty.
pub fn env(prefix: &str, name: &str) -> Option<String> {
    std::env::var(format!("{prefix}_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
}

/// The token source named by the environment: `{prefix}_TOKEN_FILE` (preferred, for example a
/// Vault Agent sink) or `{prefix}_TOKEN`. Kubernetes authentication (`{prefix}_K8S_ROLE`) is not
/// available in this build and is refused by name.
pub fn token_from_env(prefix: &str) -> Result<Arc<dyn TokenSource>, VaultError> {
    if env(prefix, "K8S_ROLE").is_some() {
        return Err(VaultError::Config(
            "K8S_ROLE: Kubernetes authentication is not available in this build",
        ));
    }
    if let Some(path) = env(prefix, "TOKEN_FILE") {
        return Ok(Arc::new(TokenFile::new(path)));
    }
    if let Some(token) = env(prefix, "TOKEN") {
        return Ok(Arc::new(StaticToken::new(token)));
    }
    Err(VaultError::Config("TOKEN_FILE or TOKEN is required"))
}

/// An HTTP method the adapters use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST` with a JSON body.
    Post,
    /// `DELETE`.
    Delete,
}

/// The outcome of a request that reached the server.
#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    /// 2xx with a JSON body (`Null` for 204 or an empty body).
    Ok(serde_json::Value),
    /// 404.
    NotFound,
    /// Another 4xx (the caller decides what it means, e.g. Transit's 400 on a failed decrypt).
    Rejected(u16),
}

/// A Vault / OpenBao client.
pub struct VaultClient {
    agent: ureq::Agent,
    base: String,
    namespace: Option<String>,
    retries: u32,
    token: Arc<dyn TokenSource>,
}

impl std::fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

/// A URL path segment: letters, digits, `-`, `_`, `.` (not `.` or `..`).
pub fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A path of valid segments separated by `/`.
pub fn valid_path(s: &str) -> bool {
    s.split('/').all(valid_segment)
}

impl VaultClient {
    /// Creates the client. `user_agent` names the adapter.
    pub fn new(
        config: &VaultConfig,
        token: Arc<dyn TokenSource>,
        user_agent: &str,
    ) -> Result<Self, VaultError> {
        let base = config.address.trim_end_matches('/').to_owned();
        let plain_ok = config.allow_plain_http && base.starts_with("http://");
        if !(base.starts_with("https://") || plain_ok) {
            return Err(VaultError::Config("address must use https://"));
        }
        if config.timeout.is_zero() || config.retries > 10 {
            return Err(VaultError::Config(
                "timeout must be positive and retries at most 10",
            ));
        }
        let mut tls =
            ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(tls_provider());
        if let Some(path) = &config.ca_file {
            let pem = std::fs::read(path).map_err(|_| VaultError::Config("CA_FILE unreadable"))?;
            let certs: Vec<_> = ureq::tls::parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(VaultError::Config("CA_FILE holds no certificates"));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!config.allow_plain_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(config.timeout))
            .user_agent(user_agent)
            .tls_config(tls.build())
            .build()
            .into();
        Ok(Self {
            agent,
            base,
            namespace: config.namespace.clone(),
            retries: config.retries,
            token,
        })
    }

    /// The URL of an API path (`/v1/{path}`); the caller validates the path's segments.
    pub fn url(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.base)
    }

    /// Sends a request to `/v1/{path}`, retrying transport failures and 5xx responses.
    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Response, VaultError> {
        let url = self.url(path);
        let payload = body.map(|b| Zeroizing::new(b.to_string()));
        let mut attempt: u32 = 0;
        loop {
            let token = self.token.token()?;
            let sent = match (method, &payload) {
                (Method::Post, Some(p)) => {
                    let mut req = self
                        .agent
                        .post(&url)
                        .header("X-Vault-Token", token.as_str())
                        .header("Content-Type", "application/json");
                    if let Some(ns) = &self.namespace {
                        req = req.header("X-Vault-Namespace", ns.as_str());
                    }
                    req.send(p.as_bytes())
                }
                (Method::Post, None) => return Err(VaultError::Config("POST without a body")),
                (Method::Get | Method::Delete, _) => {
                    let mut req = if method == Method::Get {
                        self.agent.get(&url)
                    } else {
                        self.agent.delete(&url)
                    }
                    .header("X-Vault-Token", token.as_str());
                    if let Some(ns) = &self.namespace {
                        req = req.header("X-Vault-Namespace", ns.as_str());
                    }
                    req.call()
                }
            };
            let retryable = match sent {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if (200..300).contains(&status) {
                        let text = Zeroizing::new(
                            resp.body_mut()
                                .with_config()
                                .limit(MAX_RESPONSE_BYTES)
                                .read_to_string()
                                .map_err(|_| VaultError::Malformed)?,
                        );
                        if text.trim().is_empty() {
                            return Ok(Response::Ok(serde_json::Value::Null));
                        }
                        let json =
                            serde_json::from_str(&text).map_err(|_| VaultError::Malformed)?;
                        return Ok(Response::Ok(json));
                    }
                    if status == 404 {
                        return Ok(Response::NotFound);
                    }
                    if status < 500 {
                        return Ok(Response::Rejected(status));
                    }
                    true
                }
                Err(_) => true,
            };
            if !retryable || attempt >= self.retries {
                return Err(VaultError::Unavailable);
            }
            attempt = attempt.saturating_add(1);
            std::thread::sleep(Duration::from_millis(
                100_u64.saturating_mul(u64::from(attempt)),
            ));
        }
    }
}

/// TLS over the aws-lc-rs provider, whose default key-exchange groups put the hybrid
/// `X25519MLKEM768` first, so key material in transit is protected against recorded-traffic
/// ("harvest now, decrypt later") attacks wherever the server supports it (Blueprint Sections 5
/// and 7.7). Without it, ureq falls back to the ring provider, which offers only classical groups.
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn client(address: &str, plain: bool) -> Result<VaultClient, VaultError> {
        let mut c = VaultConfig::new(address);
        c.allow_plain_http = plain;
        VaultClient::new(&c, Arc::new(StaticToken::new("t")), "test")
    }

    #[test]
    fn https_is_required_unless_allowed() {
        assert!(matches!(
            client("http://127.0.0.1:8200", false),
            Err(VaultError::Config(_))
        ));
        assert!(matches!(
            client("ftp://x", true),
            Err(VaultError::Config(_))
        ));
        assert!(client("https://vault.internal:8200/", false).is_ok());
        assert!(client("http://127.0.0.1:8200", true).is_ok());
        assert_eq!(
            client("https://v:8200/", false)
                .unwrap()
                .url("secret/data/x"),
            "https://v:8200/v1/secret/data/x"
        );
    }

    #[test]
    fn paths_are_validated() {
        assert!(valid_path("team-a/transit"));
        for bad in ["", "a//b", "../x", "a/./b", "a b", "a?b"] {
            assert!(!valid_path(bad), "{bad}");
        }
    }

    #[test]
    fn hybrid_post_quantum_key_exchange_is_preferred() {
        let groups: Vec<_> = tls_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
    }
}
