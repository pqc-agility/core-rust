//! HTTP client for HashiCorp Vault and OpenBao, shared by the Transit key-wrapping adapter and
//! the KV secrets-store adapter. Vault and OpenBao expose the same API, so one client serves both.
//!
//! * **Transport:** HTTPS only unless [`VaultConfig::allow_plain_http`] is set (development
//!   servers); TLS over aws-lc-rs with the post-quantum hybrid `X25519MLKEM768` key exchange
//!   preferred; redirects are not followed, so the token is never forwarded; responses are size
//!   limited; a global timeout and bounded retries (transport failures and 5xx responses) apply.
//! * **Tokens:** a [`TokenSource`] supplies the token for each request: [`KubernetesAuth`] (the
//!   pod's service-account token exchanged for a short-lived Vault token, renewed before it
//!   expires), [`TokenFile`] (re-read on every request, so a Vault Agent or OpenBao Agent sink can
//!   renew it), or [`StaticToken`]. When the server rejects a token (HTTP 403), a source that can
//!   log in again is asked to, and the request is retried once.
//! * **Errors** never carry the token, request bodies, or response bodies.
//! * **Blocking I/O:** call from a thread that may block.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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

    /// Called when the server rejected the current token; a source that can obtain a new one
    /// (for example by logging in again) drops it and returns `true`, so the request is retried.
    fn invalidate(&self) -> bool {
        false
    }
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
    /// Lowest TLS version (`{prefix}_TLS_MIN_VERSION`, `1.2` or `1.3`). `None` (not set): TLS 1.2
    /// or 1.3; the production profile of `pqc-agility` then requires TLS 1.3, the only version
    /// with the post-quantum hybrid key exchange. `Some(true)`: TLS 1.3 only. `Some(false)`: TLS 1.2
    /// allowed explicitly, for a server without TLS 1.3.
    pub tls13_only: Option<bool>,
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
            tls13_only: None,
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
        c.tls13_only = match var("TLS_MIN_VERSION").as_deref() {
            None => None,
            Some("1.3") => Some(true),
            Some("1.2") => Some(false),
            Some(_) => return Err(VaultError::Config("TLS_MIN_VERSION must be 1.2 or 1.3")),
        };
        Ok(c)
    }
}

/// `{prefix}_{name}`, when set and not empty.
pub fn env(prefix: &str, name: &str) -> Option<String> {
    std::env::var(format!("{prefix}_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
}

/// The default location of the pod's service-account token.
pub const K8S_SERVICE_ACCOUNT_TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// Kubernetes authentication: the pod's service-account token (a JWT, re-read at each login so a
/// rotated projected token is picked up) is exchanged at `POST /v1/auth/{mount}/login` for a
/// short-lived Vault token, which is cached and renewed by a new login after two thirds of its
/// lease. Vault / OpenBao verifies the service account with the Kubernetes API (TokenReview) and
/// grants the policies of the configured role, so no Vault token is stored anywhere.
pub struct KubernetesAuth {
    client: VaultClient,
    path: String,
    role: String,
    jwt_file: PathBuf,
    cached: Mutex<Option<(Zeroizing<String>, Instant)>>,
}

impl std::fmt::Debug for KubernetesAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubernetesAuth")
            .field("path", &self.path)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// The login request carries no Vault token.
struct NoToken;

impl TokenSource for NoToken {
    fn token(&self) -> Result<Zeroizing<String>, VaultError> {
        Err(VaultError::Token)
    }
}

impl KubernetesAuth {
    /// Logs in at `auth/{mount}/login` (default mount `kubernetes`) as `role`, with the JWT in
    /// `jwt_file` (default [`K8S_SERVICE_ACCOUNT_TOKEN`]).
    pub fn new(
        config: &VaultConfig,
        mount: &str,
        role: &str,
        jwt_file: impl Into<PathBuf>,
    ) -> Result<Self, VaultError> {
        if !valid_path(mount) {
            return Err(VaultError::Config("K8S_MOUNT has invalid characters"));
        }
        if role.is_empty() || role.len() > 128 || !role.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(VaultError::Config("K8S_ROLE is invalid"));
        }
        Ok(Self {
            client: VaultClient::new(config, Arc::new(NoToken), "pqc-agility-k8s-auth")?,
            path: format!("auth/{mount}/login"),
            role: role.to_owned(),
            jwt_file: jwt_file.into(),
            cached: Mutex::new(None),
        })
    }

    fn login(&self) -> Result<(Zeroizing<String>, Instant), VaultError> {
        let raw =
            Zeroizing::new(std::fs::read_to_string(&self.jwt_file).map_err(|_| VaultError::Token)?);
        let jwt = raw.trim();
        if jwt.is_empty() {
            return Err(VaultError::Token);
        }
        let body = serde_json::json!({ "role": self.role, "jwt": jwt });
        let started = Instant::now();
        match self
            .client
            .send(Method::Post, &self.path, Some(&body), false)?
        {
            Response::Ok(json) => {
                let auth = json.get("auth").ok_or(VaultError::Malformed)?;
                let token = auth
                    .get("client_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|t| !t.is_empty())
                    .ok_or(VaultError::Malformed)?;
                // Renew after two thirds of the lease; a lease of 0 (no expiry) is renewed hourly.
                let lease = auth
                    .get("lease_duration")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let renew_after = if lease == 0 {
                    Duration::from_secs(3600)
                } else {
                    Duration::from_secs(lease.saturating_mul(2) / 3)
                };
                let renew_at = started.checked_add(renew_after).unwrap_or(started);
                Ok((Zeroizing::new(token.to_owned()), renew_at))
            }
            Response::NotFound => Err(VaultError::Refused(404)),
            Response::Rejected(s) => Err(VaultError::Refused(s)),
        }
    }
}

impl TokenSource for KubernetesAuth {
    fn token(&self) -> Result<Zeroizing<String>, VaultError> {
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((token, renew_at)) = cached.as_ref()
            && Instant::now() < *renew_at
        {
            return Ok(token.clone());
        }
        let (token, renew_at) = self.login()?;
        *cached = Some((token.clone(), renew_at));
        Ok(token)
    }

    fn invalidate(&self) -> bool {
        *self.cached.lock().unwrap_or_else(PoisonError::into_inner) = None;
        true
    }
}

/// The token source named by the environment, in this order:
/// * `{prefix}_K8S_ROLE`: Kubernetes authentication ([`KubernetesAuth`]) with
///   `{prefix}_K8S_MOUNT` (default `kubernetes`) and `{prefix}_K8S_JWT_FILE` (default
///   [`K8S_SERVICE_ACCOUNT_TOKEN`]), at the server named by `{prefix}_ADDR`;
/// * `{prefix}_TOKEN_FILE` (for example a Vault Agent sink);
/// * `{prefix}_TOKEN`.
pub fn token_from_env(prefix: &str) -> Result<Arc<dyn TokenSource>, VaultError> {
    if let Some(role) = env(prefix, "K8S_ROLE") {
        let config = VaultConfig::from_env(prefix)?;
        let mount = env(prefix, "K8S_MOUNT").unwrap_or_else(|| "kubernetes".into());
        let jwt = env(prefix, "K8S_JWT_FILE").unwrap_or_else(|| K8S_SERVICE_ACCOUNT_TOKEN.into());
        return Ok(Arc::new(KubernetesAuth::new(&config, &mount, &role, jwt)?));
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
        let mut tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(tls_provider(config.tls13_only == Some(true)));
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

    /// Sends a request to `/v1/{path}` with the token source's token, retrying transport failures
    /// and 5xx responses. When the server rejects the token (403) and the source can obtain a new
    /// one, the request is retried once with it.
    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Response, VaultError> {
        let first = self.send(method, path, body, true)?;
        if first == Response::Rejected(403) && self.token.invalidate() {
            return self.send(method, path, body, true);
        }
        Ok(first)
    }

    /// Sends one request (with retries for transport failures and 5xx responses), with or
    /// without the token.
    fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        with_token: bool,
    ) -> Result<Response, VaultError> {
        let url = self.url(path);
        let payload = body.map(|b| Zeroizing::new(b.to_string()));
        let mut attempt: u32 = 0;
        loop {
            let token = if with_token {
                Some(self.token.token()?)
            } else {
                None
            };
            let sent = match (method, &payload) {
                (Method::Post, Some(p)) => {
                    let mut req = self
                        .agent
                        .post(&url)
                        .header("Content-Type", "application/json");
                    if let Some(t) = &token {
                        req = req.header("X-Vault-Token", t.as_str());
                    }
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
                    };
                    if let Some(t) = &token {
                        req = req.header("X-Vault-Token", t.as_str());
                    }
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

/// TLS over the aws-lc-rs provider, whose default key-exchange groups put the post-quantum hybrid
/// `X25519MLKEM768` first, so key material in transit is protected against recorded-traffic
/// ("harvest now, decrypt later") attacks wherever the server supports it (Blueprint Sections 5
/// and 7.7). Without it, ureq falls back to the ring provider, which offers only classical groups.
/// The aws-lc-rs provider; with `tls13_only`, only its TLS 1.3 cipher suites (the client has no
/// version setting, and without TLS 1.2 suites a TLS 1.2 handshake cannot succeed).
fn tls_provider(tls13_only: bool) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if tls13_only {
        provider
            .cipher_suites
            .retain(|s| s.version() == &rustls::version::TLS13);
    }
    Arc::new(provider)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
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

    /// A minimal HTTP server: answers each request with the next canned response and records the
    /// request text.
    fn serve(
        responses: Vec<(u16, &'static str)>,
    ) -> (
        String,
        std::sync::mpsc::Receiver<String>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).to_string()).unwrap();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(reply.as_bytes()).unwrap();
            }
        });
        (addr, rx, handle)
    }

    fn jwt_file(name: &str, content: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pqca-jwt-{name}-{}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn kubernetes_login_is_cached_and_renewed_after_rejection() {
        let login = r#"{"auth":{"client_token":"s.k8s-1","lease_duration":3600}}"#;
        let login2 = r#"{"auth":{"client_token":"s.k8s-2","lease_duration":3600}}"#;
        let (addr, rx, handle) = serve(vec![
            (200, login),
            (200, r#"{"data":{"x":1}}"#),
            (200, r#"{"data":{"x":2}}"#),
            (403, r#"{"errors":["permission denied"]}"#),
            (200, login2),
            (200, r#"{"data":{"x":3}}"#),
        ]);
        let mut c = VaultConfig::new(&addr);
        c.allow_plain_http = true;
        let jwt = jwt_file("cache", "header.payload.signature\n");
        let auth = Arc::new(KubernetesAuth::new(&c, "kubernetes", "pqca-app", &jwt).unwrap());
        let client = VaultClient::new(&c, auth.clone(), "test").unwrap();
        // One login serves several requests.
        assert!(matches!(
            client.request(Method::Get, "secret/data/a", None).unwrap(),
            Response::Ok(_)
        ));
        assert!(matches!(
            client.request(Method::Get, "secret/data/b", None).unwrap(),
            Response::Ok(_)
        ));
        // A rejected token triggers one new login and one retry.
        assert!(matches!(
            client.request(Method::Get, "secret/data/c", None).unwrap(),
            Response::Ok(_)
        ));
        handle.join().unwrap();
        let seen: Vec<String> = rx.try_iter().collect();
        assert_eq!(seen.len(), 6);
        assert!(seen[0].starts_with("POST /v1/auth/kubernetes/login"));
        assert!(seen[0].contains(r#""jwt":"header.payload.signature""#));
        assert!(seen[0].contains(r#""role":"pqca-app""#));
        assert!(
            !seen[0].to_ascii_lowercase().contains("x-vault-token"),
            "login carries no token"
        );
        assert!(seen[1].contains("s.k8s-1") && seen[2].contains("s.k8s-1"));
        assert!(seen[4].starts_with("POST /v1/auth/kubernetes/login"));
        assert!(seen[5].contains("s.k8s-2"));
        std::fs::remove_file(jwt).ok();
    }

    #[test]
    fn kubernetes_login_failures() {
        let (addr, _rx, handle) = serve(vec![(403, r#"{"errors":["permission denied"]}"#)]);
        let mut c = VaultConfig::new(&addr);
        c.allow_plain_http = true;
        let jwt = jwt_file("refused", "token");
        let auth = KubernetesAuth::new(&c, "kubernetes", "wrong-role", &jwt).unwrap();
        assert_eq!(auth.token().unwrap_err(), VaultError::Refused(403));
        handle.join().unwrap();
        let missing = KubernetesAuth::new(&c, "kubernetes", "r", "/nonexistent/token").unwrap();
        assert_eq!(missing.token().unwrap_err(), VaultError::Token);
        assert!(KubernetesAuth::new(&c, "../x", "r", "f").is_err());
        assert!(KubernetesAuth::new(&c, "kubernetes", "", "f").is_err());
        // A static token cannot log in again, so a 403 is returned as is (no retry).
        assert!(!StaticToken::new("t").invalidate());
        std::fs::remove_file(jwt).ok();
    }

    #[test]
    fn hybrid_post_quantum_key_exchange_is_preferred() {
        let groups: Vec<_> = tls_provider(false)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn tls13_only_keeps_only_tls13_suites() {
        let all = tls_provider(false);
        let only = tls_provider(true);
        assert!(
            all.cipher_suites
                .iter()
                .any(|s| s.version() == &rustls::version::TLS12)
        );
        assert!(!only.cipher_suites.is_empty());
        assert!(
            only.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13)
        );
        assert_eq!(only.kx_groups.len(), all.kx_groups.len());
    }
}
