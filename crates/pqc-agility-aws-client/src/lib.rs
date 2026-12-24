//! Client for AWS services that use the JSON 1.1 protocol (`POST /` with `X-Amz-Target`), shared
//! by the AWS KMS key-wrapping adapter and the AWS Secrets Manager adapter.
//!
//! * **Signing:** AWS Signature Version 4 ([`pqc_agility_aws_sigv4`], verified against AWS's
//!   published examples); credentials from a [`CredentialSource`] on every request.
//! * **Transport:** HTTPS only unless [`AwsConfig::allow_plain_http`] is set (local emulators);
//!   TLS over aws-lc-rs with the post-quantum hybrid `X25519MLKEM768` key exchange preferred; FIPS
//!   endpoints on request; no redirects; size-limited responses; a global timeout and bounded
//!   retries (transport failures, 5xx responses, throttling, and internal errors).
//! * **Errors** carry the service's error type (for example `AccessDeniedException`), never
//!   credentials, request bodies, or response bodies.
//! * **Blocking I/O:** call from a thread that may block.

use std::sync::Arc;
use std::time::Duration;

pub use pqc_agility_aws_sigv4::{CredentialSource, Credentials, EnvCredentials};
use pqc_agility_aws_sigv4::{SigningError, SigningRequest, amz_date, now_secs, sign_v4};
use zeroize::Zeroizing;

const MAX_RESPONSE_BYTES: u64 = 256 * 1024;

/// Failures (no secrets in any variant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsError {
    /// Invalid configuration (names the setting, never a secret).
    Config(&'static str),
    /// Credentials unavailable.
    Credentials,
    /// Transport failure, timeout, throttling, or a server error after retries.
    Unavailable,
    /// The service refused the request (its error type, e.g., `AccessDeniedException`, or the
    /// HTTP status).
    Refused(String),
    /// Unexpected response.
    Malformed,
}

impl std::fmt::Display for AwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "invalid AWS configuration: {m}"),
            Self::Credentials => f.write_str("AWS credentials unavailable"),
            Self::Unavailable => f.write_str("AWS service unavailable"),
            Self::Refused(t) => write!(f, "AWS refused the request ({t})"),
            Self::Malformed => f.write_str("unexpected AWS response"),
        }
    }
}

impl std::error::Error for AwsError {}

impl From<SigningError> for AwsError {
    fn from(e: SigningError) -> Self {
        match e {
            SigningError::Credentials => Self::Credentials,
            SigningError::Key | SigningError::Date => Self::Config("request signing"),
        }
    }
}

/// Settings. [`AwsConfig::from_env`] reads them from the environment.
#[derive(Debug, Clone)]
pub struct AwsConfig {
    /// Region, e.g. `eu-west-2`.
    pub region: String,
    /// Endpoint override (e.g., a VPC endpoint or a local emulator); `None` uses the regional one.
    pub endpoint: Option<String>,
    /// Use the FIPS endpoint (`{service}-fips.{region}.amazonaws.com`).
    pub use_fips_endpoint: bool,
    /// Timeout for one request.
    pub timeout: Duration,
    /// Additional attempts after a transport failure, throttling, or a 5xx response.
    pub retries: u32,
    /// Permit `http://` endpoints (local emulators only).
    pub allow_plain_http: bool,
    /// Lowest TLS version (`{prefix}_TLS_MIN_VERSION`, `1.2` or `1.3`). `None` (not set): TLS 1.2
    /// or 1.3; the production profile of `pqc-agility` then requires TLS 1.3, the only version
    /// with the post-quantum hybrid key exchange (AWS KMS, Secrets Manager and S3 endpoints
    /// negotiate TLS 1.3 with `X25519MLKEM768`). `Some(true)`: TLS 1.3 only. `Some(false)`: TLS 1.2
    /// allowed explicitly, for an endpoint (a proxy, a VPC endpoint service) without TLS 1.3.
    pub tls13_only: Option<bool>,
}

impl AwsConfig {
    /// Defaults: regional HTTPS endpoint, 5-second timeout, 2 retries.
    pub fn new(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            endpoint: None,
            use_fips_endpoint: false,
            timeout: Duration::from_secs(5),
            retries: 2,
            allow_plain_http: false,
            tls13_only: None,
        }
    }

    /// Reads `{prefix}_REGION` (required), `{prefix}_ENDPOINT`, `{prefix}_USE_FIPS` (`true`),
    /// `{prefix}_TIMEOUT_MS`, `{prefix}_RETRIES`, and `{prefix}_ALLOW_PLAIN_HTTP` (`true`).
    pub fn from_env(prefix: &str) -> Result<Self, AwsError> {
        let var = |name: &str| {
            std::env::var(format!("{prefix}_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        };
        let mut c = Self::new(var("REGION").ok_or(AwsError::Config("REGION is required"))?);
        c.endpoint = var("ENDPOINT");
        c.use_fips_endpoint = var("USE_FIPS").is_some_and(|v| v == "true");
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout =
                Duration::from_millis(ms.parse().map_err(|_| AwsError::Config("TIMEOUT_MS"))?);
        }
        if let Some(r) = var("RETRIES") {
            c.retries = r.parse().map_err(|_| AwsError::Config("RETRIES"))?;
        }
        c.allow_plain_http = var("ALLOW_PLAIN_HTTP").is_some_and(|v| v == "true");
        c.tls13_only = tls_min_version(var("TLS_MIN_VERSION").as_deref())?;
        Ok(c)
    }
}

/// `TLS_MIN_VERSION`: not set, `1.3` (TLS 1.3 only), or `1.2` (TLS 1.2 allowed explicitly).
fn tls_min_version(value: Option<&str>) -> Result<Option<bool>, AwsError> {
    match value {
        None => Ok(None),
        Some("1.3") => Ok(Some(true)),
        Some("1.2") => Ok(Some(false)),
        Some(_) => Err(AwsError::Config("TLS_MIN_VERSION must be 1.2 or 1.3")),
    }
}

/// The service a client talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    /// Signing name and endpoint prefix (`kms`, `secretsmanager`).
    pub name: &'static str,
    /// `X-Amz-Target` prefix (`TrentService`, `secretsmanager`).
    pub target: &'static str,
}

/// AWS KMS.
pub const KMS: Service = Service {
    name: "kms",
    target: "TrentService",
};

/// AWS Secrets Manager.
pub const SECRETS_MANAGER: Service = Service {
    name: "secretsmanager",
    target: "secretsmanager",
};

/// A JSON 1.1 client for one service.
pub struct AwsJsonClient {
    agent: ureq::Agent,
    endpoint: String,
    host: String,
    region: String,
    retries: u32,
    service: Service,
    credentials: Arc<dyn CredentialSource>,
}

impl std::fmt::Debug for AwsJsonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsJsonClient")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl AwsJsonClient {
    /// Creates the client. `user_agent` names the adapter.
    pub fn new(
        config: &AwsConfig,
        credentials: Arc<dyn CredentialSource>,
        service: Service,
        user_agent: &str,
    ) -> Result<Self, AwsError> {
        let region_ok = !config.region.is_empty()
            && config
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !region_ok {
            return Err(AwsError::Config("region"));
        }
        let endpoint = match &config.endpoint {
            Some(e) => e.trim_end_matches('/').to_owned(),
            None if config.use_fips_endpoint => {
                format!(
                    "https://{}-fips.{}.amazonaws.com",
                    service.name, config.region
                )
            }
            None => format!("https://{}.{}.amazonaws.com", service.name, config.region),
        };
        let plain_ok = config.allow_plain_http && endpoint.starts_with("http://");
        if !(endpoint.starts_with("https://") || plain_ok) {
            return Err(AwsError::Config("endpoint must use https://"));
        }
        let host = endpoint
            .split_once("://")
            .map(|(_, rest)| rest.split('/').next().unwrap_or_default().to_owned())
            .filter(|h| !h.is_empty())
            .ok_or(AwsError::Config("endpoint host"))?;
        if config.timeout.is_zero() || config.retries > 10 {
            return Err(AwsError::Config(
                "timeout must be positive and retries at most 10",
            ));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!config.allow_plain_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(config.timeout))
            .user_agent(user_agent)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .unversioned_rustls_crypto_provider(tls_provider(
                        config.tls13_only == Some(true),
                    ))
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            agent,
            endpoint,
            host,
            region: config.region.clone(),
            retries: config.retries,
            service,
            credentials,
        })
    }

    /// The endpoint in use.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Calls `{target}.{action}` and returns the parsed response.
    pub fn call(
        &self,
        action: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, AwsError> {
        let payload = Zeroizing::new(body.to_string());
        let target = format!("{}.{action}", self.service.target);
        let mut attempt: u32 = 0;
        loop {
            let creds = self.credentials.credentials()?;
            let amz_date = amz_date(now_secs());
            let mut headers: Vec<(String, String)> = vec![
                ("content-type".into(), "application/x-amz-json-1.1".into()),
                ("host".into(), self.host.clone()),
                ("x-amz-date".into(), amz_date.clone()),
                ("x-amz-target".into(), target.clone()),
            ];
            if let Some(t) = &creds.session_token {
                headers.push(("x-amz-security-token".into(), t.as_str().to_owned()));
            }
            let authorization = sign_v4(&SigningRequest {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                payload: payload.as_bytes(),
                credentials: &creds,
                region: &self.region,
                service: self.service.name,
                amz_date: &amz_date,
            })?;
            let mut req = self
                .agent
                .post(format!("{}/", self.endpoint))
                .header("Authorization", authorization.as_str());
            for (name, value) in &headers {
                if name != "host" {
                    req = req.header(name.as_str(), value.as_str());
                }
            }
            let retryable = match req.send(payload.as_bytes()) {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    let text = Zeroizing::new(
                        resp.body_mut()
                            .with_config()
                            .limit(MAX_RESPONSE_BYTES)
                            .read_to_string()
                            .unwrap_or_default(),
                    );
                    let json: serde_json::Value =
                        serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
                    if (200..300).contains(&status) {
                        return Ok(json);
                    }
                    let kind = json
                        .get("__type")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    let kind = kind.rsplit('#').next().unwrap_or(kind).to_owned();
                    if status >= 500 || kind.contains("Throttling") || kind.contains("Internal") {
                        true
                    } else {
                        return Err(AwsError::Refused(if kind.is_empty() {
                            format!("HTTP {status}")
                        } else {
                            kind
                        }));
                    }
                }
                Err(_) => true,
            };
            if !retryable || attempt >= self.retries {
                return Err(AwsError::Unavailable);
            }
            attempt = attempt.saturating_add(1);
            std::thread::sleep(Duration::from_millis(
                100_u64.saturating_mul(u64::from(attempt)),
            ));
        }
    }
}

/// TLS over the aws-lc-rs provider, whose default key-exchange groups put the post-quantum hybrid
/// `X25519MLKEM768` first (Blueprint Sections 5 and 7.7). With `tls13_only`, only its TLS 1.3
/// cipher suites: the client has no version setting, and without TLS 1.2 suites a TLS 1.2
/// handshake cannot succeed.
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
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn creds() -> Arc<dyn CredentialSource> {
        Arc::new(Credentials {
            access_key_id: "AKID".into(),
            secret_access_key: Zeroizing::new("secret".into()),
            session_token: None,
        })
    }

    #[test]
    fn endpoints() {
        let c = AwsJsonClient::new(&AwsConfig::new("eu-west-2"), creds(), SECRETS_MANAGER, "t")
            .unwrap();
        assert_eq!(
            c.endpoint(),
            "https://secretsmanager.eu-west-2.amazonaws.com"
        );
        let mut f = AwsConfig::new("us-east-1");
        f.use_fips_endpoint = true;
        let c = AwsJsonClient::new(&f, creds(), KMS, "t").unwrap();
        assert_eq!(c.endpoint(), "https://kms-fips.us-east-1.amazonaws.com");
        let mut p = AwsConfig::new("eu-west-2");
        p.endpoint = Some("http://127.0.0.1:5000".into());
        assert!(AwsJsonClient::new(&p, creds(), KMS, "t").is_err());
        p.allow_plain_http = true;
        assert!(AwsJsonClient::new(&p, creds(), KMS, "t").is_ok());
        assert!(AwsJsonClient::new(&AwsConfig::new("EU WEST"), creds(), KMS, "t").is_err());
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

    #[test]
    fn tls_min_version_values() {
        assert_eq!(tls_min_version(None).unwrap(), None);
        assert_eq!(tls_min_version(Some("1.3")).unwrap(), Some(true));
        assert_eq!(tls_min_version(Some("1.2")).unwrap(), Some(false));
        assert!(tls_min_version(Some("1.1")).is_err());
        assert!(tls_min_version(Some("TLSv1.3")).is_err());
    }
}
