//! HashiCorp Vault / OpenBao **Transit** adapter for the key-wrapping port (`IKeyWrapper`,
//! blueprint Section 9.2, Mode C).
//!
//! The key-encryption key (KEK) stays inside Transit: subject keys are sent to
//! `POST /v1/{mount}/encrypt/{key}` and `POST /v1/{mount}/decrypt/{key}` and never wrapped locally.
//! Vault and OpenBao expose the same API, so one adapter serves both.
//!
//! * **Reference format** (`message_encryption_keys.subject_kek_ref`): `{mount}/{key}`, for example
//!   `transit/patient-pii-v1`; the mount may contain `/` (`team-a/transit/patient-pii-v1`). One
//!   Transit key per purpose key version keeps rotation and retirement in this library's
//!   lifecycle; Transit's own key versions (`vault:vN:`) are handled by Transit.
//! * **Binding:** every request carries `associated_data` = `SUBJECT_KEK:v1`, `org_id`,
//!   `key_label`, `key_version` (Section 9.1 encoding), so a wrapped key cannot be unwrapped as
//!   another purpose key version's. The Transit key must be an AEAD type (`aes256-gcm96`, the
//!   default, or `chacha20-poly1305` where permitted).
//! * **Least privilege:** the token needs only `update` on `{mount}/encrypt/{key}` and
//!   `{mount}/decrypt/{key}`. Key creation and rotation are provisioning tasks.
//! * **Transport:** HTTPS only unless [`TransitConfig::allow_plain_http`] is set (development
//!   servers); redirects are not followed, so the token is never forwarded; responses are size
//!   limited; a global timeout and bounded retries apply.
//! * **Blocking I/O:** call from a thread that may block (in an async runtime, from a blocking
//!   pool such as `tokio::task::spawn_blocking`). An asynchronous variant follows the asynchronous
//!   ports.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::crypto_core::{CoreResult, CryptoError, Reason};
use pqc_agility_core::encoding::{Field, canonical};
use pqc_agility_core::provider::KeyHandle;
use pqc_agility_core::subject::{KekBinding, KeyWrapper};
use zeroize::Zeroizing;

/// `wrap_algorithm_name` recorded for keys wrapped by this adapter.
pub const ALGORITHM: &str = "KMS-TRANSIT";

/// Largest response body accepted.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// Supplies the Transit token for each request (static, file-based, or an auth method such as
/// AppRole or Kubernetes implemented by the application).
pub trait TokenSource: Send + Sync {
    /// The current token.
    fn token(&self) -> Result<Zeroizing<String>, TransitError>;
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
    fn token(&self) -> Result<Zeroizing<String>, TransitError> {
        Ok(self.0.clone())
    }
}

/// A token read from a file on every request, so a Vault Agent or OpenBao Agent sink can renew
/// it without restarts.
pub struct TokenFile(PathBuf);

impl TokenFile {
    /// Reads the token from `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

impl TokenSource for TokenFile {
    fn token(&self) -> Result<Zeroizing<String>, TransitError> {
        let raw =
            Zeroizing::new(std::fs::read_to_string(&self.0).map_err(|_| TransitError::Token)?);
        let token = raw.trim();
        if token.is_empty() {
            return Err(TransitError::Token);
        }
        Ok(Zeroizing::new(token.to_owned()))
    }
}

/// Configuration errors and request failures (mapped to the uniform `CryptoError` at the port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitError {
    /// Invalid configuration (the message names the setting, never a secret).
    Config(&'static str),
    /// The token could not be obtained.
    Token,
    /// Transport failure, timeout, or a server error after retries.
    Unavailable,
    /// Transit refused the request (permission denied or unknown key).
    Refused(u16),
    /// Decryption failed (wrong key, wrong binding, or a modified wrapped key).
    Rejected,
    /// Unexpected response.
    Malformed,
}

impl std::fmt::Display for TransitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "invalid Transit configuration: {m}"),
            Self::Token => f.write_str("Transit token unavailable"),
            Self::Unavailable => f.write_str("Transit unavailable"),
            Self::Refused(s) => write!(f, "Transit refused the request (HTTP {s})"),
            Self::Rejected => f.write_str("Transit could not decrypt the wrapped key"),
            Self::Malformed => f.write_str("unexpected Transit response"),
        }
    }
}

impl std::error::Error for TransitError {}

impl From<TransitError> for CryptoError {
    fn from(e: TransitError) -> Self {
        CryptoError::new(match e {
            TransitError::Rejected => Reason::DecryptionFailed,
            TransitError::Config(_) => Reason::PolicyNotSupported,
            _ => Reason::StoreUnavailable,
        })
    }
}

/// Adapter settings. [`TransitConfig::from_env`] reads them from the environment.
#[derive(Debug, Clone)]
pub struct TransitConfig {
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

impl TransitConfig {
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
    /// `{prefix}_RETRIES`, `{prefix}_CA_FILE`, and `{prefix}_ALLOW_PLAIN_HTTP` (`true`), for
    /// example with the prefix `PQCA_TRANSIT`. The token is configured separately
    /// ([`TokenFile`] is recommended).
    pub fn from_env(prefix: &str) -> Result<Self, TransitError> {
        let var = |name: &str| {
            std::env::var(format!("{prefix}_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        };
        let mut c = Self::new(var("ADDR").ok_or(TransitError::Config("ADDR is required"))?);
        c.namespace = var("NAMESPACE");
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout =
                Duration::from_millis(ms.parse().map_err(|_| TransitError::Config("TIMEOUT_MS"))?);
        }
        if let Some(r) = var("RETRIES") {
            c.retries = r.parse().map_err(|_| TransitError::Config("RETRIES"))?;
        }
        c.ca_file = var("CA_FILE").map(PathBuf::from);
        c.allow_plain_http = var("ALLOW_PLAIN_HTTP").is_some_and(|v| v == "true");
        Ok(c)
    }
}

/// The Transit key-wrapping adapter.
pub struct TransitKeyWrapper {
    agent: ureq::Agent,
    base: String,
    namespace: Option<String>,
    retries: u32,
    token: Arc<dyn TokenSource>,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for TransitKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransitKeyWrapper")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl TransitKeyWrapper {
    /// Creates the adapter. `chain` exports subject keys for wrapping and imports unwrapped ones.
    pub fn new(
        config: &TransitConfig,
        token: Arc<dyn TokenSource>,
        chain: Arc<ProviderChain>,
    ) -> Result<Self, TransitError> {
        let base = config.address.trim_end_matches('/').to_owned();
        let plain_ok = config.allow_plain_http && base.starts_with("http://");
        if !(base.starts_with("https://") || plain_ok) {
            return Err(TransitError::Config("address must use https://"));
        }
        if config.timeout.is_zero() || config.retries > 10 {
            return Err(TransitError::Config(
                "timeout must be positive and retries at most 10",
            ));
        }
        let mut tls =
            ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(tls_provider());
        if let Some(path) = &config.ca_file {
            let pem =
                std::fs::read(path).map_err(|_| TransitError::Config("CA_FILE unreadable"))?;
            let certs: Vec<_> = ureq::tls::parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(TransitError::Config("CA_FILE holds no certificates"));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!config.allow_plain_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(config.timeout))
            .user_agent("pqc-agility-keywrap-transit")
            .tls_config(tls.build())
            .build()
            .into();
        Ok(Self {
            agent,
            base,
            namespace: config.namespace.clone(),
            retries: config.retries,
            token,
            chain,
        })
    }

    /// Splits `{mount}/{key}` and validates both parts.
    fn endpoint(&self, kek_ref: &str, op: &str) -> Result<String, TransitError> {
        let (mount, key) = kek_ref
            .rsplit_once('/')
            .ok_or(TransitError::Config("kek_ref must be {mount}/{key}"))?;
        let ok_segment = |s: &str| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        if !ok_segment(key) || !mount.split('/').all(ok_segment) {
            return Err(TransitError::Config("kek_ref has invalid characters"));
        }
        Ok(format!("{}/v1/{mount}/{op}/{key}", self.base))
    }

    /// POSTs a JSON body and returns `data.{field}`, retrying transport failures and 5xx responses.
    fn call(
        &self,
        url: &str,
        body: &serde_json::Value,
        field: &str,
    ) -> Result<Zeroizing<String>, TransitError> {
        let payload = Zeroizing::new(body.to_string());
        let mut attempt: u32 = 0;
        loop {
            let token = self.token.token()?;
            let mut req = self
                .agent
                .post(url)
                .header("X-Vault-Token", token.as_str())
                .header("Content-Type", "application/json");
            if let Some(ns) = &self.namespace {
                req = req.header("X-Vault-Namespace", ns.as_str());
            }
            let retryable = match req.send(payload.as_bytes()) {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if (200..300).contains(&status) {
                        let text = Zeroizing::new(
                            resp.body_mut()
                                .with_config()
                                .limit(MAX_RESPONSE_BYTES)
                                .read_to_string()
                                .map_err(|_| TransitError::Malformed)?,
                        );
                        let json: serde_json::Value =
                            serde_json::from_str(&text).map_err(|_| TransitError::Malformed)?;
                        let value = json
                            .get("data")
                            .and_then(|d| d.get(field))
                            .and_then(|v| v.as_str())
                            .ok_or(TransitError::Malformed)?;
                        return Ok(Zeroizing::new(value.to_owned()));
                    }
                    if status == 400 && field == "plaintext" {
                        return Err(TransitError::Rejected);
                    }
                    if status < 500 {
                        return Err(TransitError::Refused(status));
                    }
                    true
                }
                Err(_) => true,
            };
            if !retryable || attempt >= self.retries {
                return Err(TransitError::Unavailable);
            }
            attempt = attempt.saturating_add(1);
            std::thread::sleep(Duration::from_millis(
                100_u64.saturating_mul(u64::from(attempt)),
            ));
        }
    }
}

/// `associated_data`: `SUBJECT_KEK:v1`, `org_id`, `key_label`, `key_version` (Section 9.1).
fn associated_data(kek: &KekBinding<'_>) -> CoreResult<String> {
    let b = kek.binding;
    let input = canonical(&[
        Field::Utf8("SUBJECT_KEK:v1"),
        Field::opt_uuid(b.org_id.as_deref()),
        Field::Utf8(&b.key_label),
        Field::U32(b.key_version),
    ])?;
    Ok(B64.encode(input))
}

impl KeyWrapper for TransitKeyWrapper {
    fn algorithm(&self) -> &str {
        ALGORITHM
    }

    fn wrap(&self, kek: &KekBinding<'_>, subject_key: &KeyHandle) -> CoreResult<Vec<u8>> {
        let provider = self
            .chain
            .by_name(subject_key.provider())
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))?;
        let material = provider.export_key(subject_key)?;
        let encoded = Zeroizing::new(B64.encode(&*material));
        let body = serde_json::json!({
            "plaintext": encoded.as_str(),
            "associated_data": associated_data(kek)?,
        });
        let ciphertext = self.call(&self.endpoint(kek.kek_ref, "encrypt")?, &body, "ciphertext")?;
        if !ciphertext.starts_with("vault:v") {
            return Err(TransitError::Malformed.into());
        }
        Ok(ciphertext.as_bytes().to_vec())
    }

    fn unwrap(
        &self,
        kek: &KekBinding<'_>,
        wrapped_key: &[u8],
        key_algorithm: &str,
    ) -> CoreResult<KeyHandle> {
        let ciphertext = std::str::from_utf8(wrapped_key)
            .map_err(|_| CryptoError::new(Reason::DecryptionFailed))?;
        let body = serde_json::json!({ "ciphertext": ciphertext, "associated_data": associated_data(kek)? });
        let plaintext = self.call(&self.endpoint(kek.kek_ref, "decrypt")?, &body, "plaintext")?;
        let material = Zeroizing::new(
            B64.decode(plaintext.as_bytes())
                .map_err(|_| CryptoError::new(Reason::DecryptionFailed))?,
        );
        let provider = match self.chain.resolve(key_algorithm)? {
            Resolution::Direct(i) => self
                .chain
                .provider(i)
                .ok_or(CryptoError::new(Reason::ProviderUnavailable))?,
            Resolution::Composed { .. } => return Err(CryptoError::new(Reason::AlgorithmMismatch)),
        };
        Ok(provider.import_key(key_algorithm, &material)?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn wrapper(address: &str, plain: bool) -> Result<TransitKeyWrapper, TransitError> {
        let mut c = TransitConfig::new(address);
        c.allow_plain_http = plain;
        TransitKeyWrapper::new(
            &c,
            Arc::new(StaticToken::new("t")),
            Arc::new(ProviderChain::new(Vec::new(), false)),
        )
    }

    #[test]
    fn https_is_required_unless_allowed() {
        assert!(matches!(
            wrapper("http://127.0.0.1:8200", false),
            Err(TransitError::Config(_))
        ));
        assert!(matches!(
            wrapper("ftp://x", true),
            Err(TransitError::Config(_))
        ));
        assert!(wrapper("https://vault.internal:8200/", false).is_ok());
        assert!(wrapper("http://127.0.0.1:8200", true).is_ok());
    }

    #[test]
    fn kek_references_are_validated() {
        let w = wrapper("https://vault.internal:8200/", false).unwrap();
        assert_eq!(
            w.endpoint("team-a/transit/patient-pii-v1", "encrypt")
                .unwrap(),
            "https://vault.internal:8200/v1/team-a/transit/encrypt/patient-pii-v1"
        );
        for bad in [
            "nokey",
            "transit/",
            "/key",
            "transit/../sys",
            "transit/a b",
            "transit/k?x=1",
            "../transit/k",
        ] {
            assert!(w.endpoint(bad, "encrypt").is_err(), "{bad}");
        }
    }
}

/// TLS over the aws-lc-rs provider, whose default key-exchange groups put the hybrid
/// `X25519MLKEM768` first, so key material in transit is protected against recorded-traffic
/// ("harvest now, decrypt later") attacks wherever the server supports it (Blueprint Sections 5
/// and 7.7). Without it, ureq falls back to the ring provider, which offers only classical groups.
fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(test)]
mod tls_tests {
    #[test]
    fn hybrid_post_quantum_key_exchange_is_preferred() {
        let groups: Vec<_> = super::tls_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
    }
}
