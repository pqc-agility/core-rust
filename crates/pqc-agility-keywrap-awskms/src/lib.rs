//! AWS KMS adapter for the key-wrapping port (`IKeyWrapper`, blueprint Section 9.2, Mode C).
//!
//! The key-encryption key (KEK) is a symmetric KMS key and never leaves KMS: subject keys are sent
//! to `Encrypt` and `Decrypt` (KMS JSON API, `TrentService`), signed with AWS Signature Version 4.
//!
//! * **Reference format** (`message_encryption_keys.subject_kek_ref`): a key ID, key ARN, or alias
//!   ARN. One KMS key per purpose key version keeps rotation and retirement in this library's
//!   lifecycle.
//! * **Binding:** every request carries an encryption context naming `SUBJECT_KEK:v1`, `org_id`,
//!   `key_label`, and `key_version`, so a wrapped key cannot be unwrapped as another version's.
//!   KMS records encryption contexts in CloudTrail in plain text; they contain identifiers only.
//! * **Least privilege:** the principal needs only `kms:Encrypt` and `kms:Decrypt` on the version's
//!   key; a key policy condition on `kms:EncryptionContext:pqca-purpose` can restrict it further.
//! * **Transport:** HTTPS only unless [`AwsKmsConfig::allow_plain_http`] is set (local emulators);
//!   FIPS endpoints (`kms-fips.{region}.amazonaws.com`) on request; no redirects; size-limited
//!   responses; a global timeout and bounded retries (server errors and throttling).
//! * **Blocking I/O:** call from a thread that may block (an asynchronous host uses the engine's
//!   blocking form on its blocking pool).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::crypto_core::{CoreResult, CryptoError, Reason};
use pqc_agility_core::provider::KeyHandle;
use pqc_agility_core::subject::{KekBinding, KeyWrapper};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// `wrap_algorithm_name` recorded for keys wrapped by this adapter.
pub const ALGORITHM: &str = "KMS-AWS";

const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
const SERVICE: &str = "kms";

/// AWS credentials.
#[derive(Clone)]
pub struct Credentials {
    /// Access key ID.
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: Zeroizing<String>,
    /// Session token (temporary credentials).
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

/// Supplies credentials for each request (static, environment, or a role-based provider such as
/// IRSA or instance metadata implemented by the application).
pub trait CredentialSource: Send + Sync {
    /// Current credentials.
    fn credentials(&self) -> Result<Credentials, AwsKmsError>;
}

impl CredentialSource for Credentials {
    fn credentials(&self) -> Result<Credentials, AwsKmsError> {
        Ok(self.clone())
    }
}

/// Reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` on every request,
/// so rotated temporary credentials are picked up.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvCredentials;

impl CredentialSource for EnvCredentials {
    fn credentials(&self) -> Result<Credentials, AwsKmsError> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        Ok(Credentials {
            access_key_id: var("AWS_ACCESS_KEY_ID").ok_or(AwsKmsError::Credentials)?,
            secret_access_key: Zeroizing::new(
                var("AWS_SECRET_ACCESS_KEY").ok_or(AwsKmsError::Credentials)?,
            ),
            session_token: var("AWS_SESSION_TOKEN").map(Zeroizing::new),
        })
    }
}

/// Failures (mapped to the uniform `CryptoError` at the port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsKmsError {
    /// Invalid configuration (names the setting, never a secret).
    Config(&'static str),
    /// Credentials unavailable.
    Credentials,
    /// Transport failure, timeout, throttling, or a server error after retries.
    Unavailable,
    /// KMS refused the request (`__type` from the response, e.g., `AccessDeniedException`).
    Refused(String),
    /// Decryption failed (wrong key, wrong encryption context, or a modified wrapped key).
    Rejected,
    /// Unexpected response.
    Malformed,
}

impl std::fmt::Display for AwsKmsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "invalid AWS KMS configuration: {m}"),
            Self::Credentials => f.write_str("AWS credentials unavailable"),
            Self::Unavailable => f.write_str("AWS KMS unavailable"),
            Self::Refused(t) => write!(f, "AWS KMS refused the request ({t})"),
            Self::Rejected => f.write_str("AWS KMS could not decrypt the wrapped key"),
            Self::Malformed => f.write_str("unexpected AWS KMS response"),
        }
    }
}

impl std::error::Error for AwsKmsError {}

impl From<AwsKmsError> for CryptoError {
    fn from(e: AwsKmsError) -> Self {
        CryptoError::new(match e {
            AwsKmsError::Rejected => Reason::DecryptionFailed,
            AwsKmsError::Config(_) => Reason::PolicyNotSupported,
            _ => Reason::StoreUnavailable,
        })
    }
}

/// Settings. [`AwsKmsConfig::from_env`] reads them from the environment.
#[derive(Debug, Clone)]
pub struct AwsKmsConfig {
    /// Region, e.g. `eu-west-2`.
    pub region: String,
    /// Endpoint override (e.g., a VPC endpoint or a local emulator); `None` uses the regional one.
    pub endpoint: Option<String>,
    /// Use the FIPS endpoint (`kms-fips.{region}.amazonaws.com`).
    pub use_fips_endpoint: bool,
    /// Timeout for one request.
    pub timeout: Duration,
    /// Additional attempts after a transport failure, throttling, or a 5xx response.
    pub retries: u32,
    /// Permit `http://` endpoints (local emulators only).
    pub allow_plain_http: bool,
}

impl AwsKmsConfig {
    /// Defaults: regional HTTPS endpoint, 5-second timeout, 2 retries.
    pub fn new(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            endpoint: None,
            use_fips_endpoint: false,
            timeout: Duration::from_secs(5),
            retries: 2,
            allow_plain_http: false,
        }
    }

    /// Reads `{prefix}_REGION` (required), `{prefix}_ENDPOINT`, `{prefix}_USE_FIPS` (`true`),
    /// `{prefix}_TIMEOUT_MS`, `{prefix}_RETRIES`, `{prefix}_ALLOW_PLAIN_HTTP` (`true`), for example
    /// with the prefix `PQCA_AWS_KMS`.
    pub fn from_env(prefix: &str) -> Result<Self, AwsKmsError> {
        let var = |name: &str| {
            std::env::var(format!("{prefix}_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        };
        let mut c = Self::new(var("REGION").ok_or(AwsKmsError::Config("REGION is required"))?);
        c.endpoint = var("ENDPOINT");
        c.use_fips_endpoint = var("USE_FIPS").is_some_and(|v| v == "true");
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout =
                Duration::from_millis(ms.parse().map_err(|_| AwsKmsError::Config("TIMEOUT_MS"))?);
        }
        if let Some(r) = var("RETRIES") {
            c.retries = r.parse().map_err(|_| AwsKmsError::Config("RETRIES"))?;
        }
        c.allow_plain_http = var("ALLOW_PLAIN_HTTP").is_some_and(|v| v == "true");
        Ok(c)
    }
}

/// The AWS KMS key-wrapping adapter.
pub struct AwsKmsKeyWrapper {
    agent: ureq::Agent,
    endpoint: String,
    host: String,
    region: String,
    retries: u32,
    credentials: Arc<dyn CredentialSource>,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for AwsKmsKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKmsKeyWrapper")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl AwsKmsKeyWrapper {
    /// Creates the adapter. `chain` exports subject keys for wrapping and imports unwrapped ones.
    pub fn new(
        config: &AwsKmsConfig,
        credentials: Arc<dyn CredentialSource>,
        chain: Arc<ProviderChain>,
    ) -> Result<Self, AwsKmsError> {
        let region_ok = !config.region.is_empty()
            && config
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !region_ok {
            return Err(AwsKmsError::Config("region"));
        }
        let endpoint = match &config.endpoint {
            Some(e) => e.trim_end_matches('/').to_owned(),
            None if config.use_fips_endpoint => {
                format!("https://kms-fips.{}.amazonaws.com", config.region)
            }
            None => format!("https://kms.{}.amazonaws.com", config.region),
        };
        let plain_ok = config.allow_plain_http && endpoint.starts_with("http://");
        if !(endpoint.starts_with("https://") || plain_ok) {
            return Err(AwsKmsError::Config("endpoint must use https://"));
        }
        let host = endpoint
            .split_once("://")
            .map(|(_, rest)| rest.split('/').next().unwrap_or_default().to_owned())
            .filter(|h| !h.is_empty())
            .ok_or(AwsKmsError::Config("endpoint host"))?;
        if config.timeout.is_zero() || config.retries > 10 {
            return Err(AwsKmsError::Config(
                "timeout must be positive and retries at most 10",
            ));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!config.allow_plain_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(config.timeout))
            .user_agent("pqc-agility-keywrap-awskms")
            .build()
            .into();
        Ok(Self {
            agent,
            endpoint,
            host,
            region: config.region.clone(),
            retries: config.retries,
            credentials,
            chain,
        })
    }

    /// Calls a KMS action (`TrentService.{action}`) and returns the parsed response.
    fn call(
        &self,
        action: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, AwsKmsError> {
        let payload = Zeroizing::new(body.to_string());
        let target = format!("TrentService.{action}");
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
                service: SERVICE,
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
                    if kind == "InvalidCiphertextException" || kind == "IncorrectKeyException" {
                        return Err(AwsKmsError::Rejected);
                    }
                    if status >= 500
                        || kind.contains("Throttling")
                        || kind == "KMSInternalException"
                    {
                        true
                    } else {
                        return Err(AwsKmsError::Refused(if kind.is_empty() {
                            format!("HTTP {status}")
                        } else {
                            kind
                        }));
                    }
                }
                Err(_) => true,
            };
            if !retryable || attempt >= self.retries {
                return Err(AwsKmsError::Unavailable);
            }
            attempt = attempt.saturating_add(1);
            std::thread::sleep(Duration::from_millis(
                100_u64.saturating_mul(u64::from(attempt)),
            ));
        }
    }
}

fn check_key_ref(kek_ref: &str) -> Result<(), AwsKmsError> {
    let ok = !kek_ref.is_empty()
        && kek_ref.len() <= 2048
        && kek_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'_' | b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(AwsKmsError::Config(
            "kek_ref must be a KMS key ID, key ARN, or alias ARN",
        ))
    }
}

/// Encryption context binding a wrapped key to its purpose key version.
fn encryption_context(kek: &KekBinding<'_>) -> serde_json::Value {
    let b = kek.binding;
    serde_json::json!({
        "pqca-purpose": "SUBJECT_KEK:v1",
        "pqca-org-id": b.org_id.as_deref().unwrap_or(""),
        "pqca-key-label": b.key_label,
        "pqca-key-version": b.key_version.to_string(),
    })
}

impl KeyWrapper for AwsKmsKeyWrapper {
    fn algorithm(&self) -> &str {
        ALGORITHM
    }

    fn wrap(&self, kek: &KekBinding<'_>, subject_key: &KeyHandle) -> CoreResult<Vec<u8>> {
        check_key_ref(kek.kek_ref)?;
        let provider = self
            .chain
            .by_name(subject_key.provider())
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))?;
        let material = provider.export_key(subject_key)?;
        let encoded = Zeroizing::new(B64.encode(&*material));
        let body = serde_json::json!({
            "KeyId": kek.kek_ref,
            "Plaintext": encoded.as_str(),
            "EncryptionContext": encryption_context(kek),
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        });
        let resp = self.call("Encrypt", &body)?;
        let blob = resp
            .get("CiphertextBlob")
            .and_then(|v| v.as_str())
            .ok_or(AwsKmsError::Malformed)?;
        Ok(B64.decode(blob).map_err(|_| AwsKmsError::Malformed)?)
    }

    fn unwrap(
        &self,
        kek: &KekBinding<'_>,
        wrapped_key: &[u8],
        key_algorithm: &str,
    ) -> CoreResult<KeyHandle> {
        check_key_ref(kek.kek_ref)?;
        let body = serde_json::json!({
            "KeyId": kek.kek_ref,
            "CiphertextBlob": B64.encode(wrapped_key),
            "EncryptionContext": encryption_context(kek),
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        });
        let resp = self.call("Decrypt", &body)?;
        let plaintext = Zeroizing::new(
            resp.get("Plaintext")
                .and_then(|v| v.as_str())
                .ok_or(AwsKmsError::Malformed)?
                .to_owned(),
        );
        let material = Zeroizing::new(
            B64.decode(plaintext.as_bytes())
                .map_err(|_| AwsKmsError::Malformed)?,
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

// ----------------------------------------------------------------------------- SigV4

/// One request to sign. Header names must be lowercase; `query` must already be canonical.
pub struct SigningRequest<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Canonical URI path.
    pub path: &'a str,
    /// Canonical query string.
    pub query: &'a str,
    /// Headers to sign (lowercase names), including `host` and `x-amz-date`.
    pub headers: &'a [(String, String)],
    /// Request body.
    pub payload: &'a [u8],
    /// Credentials.
    pub credentials: &'a Credentials,
    /// Region.
    pub region: &'a str,
    /// Service name.
    pub service: &'a str,
    /// `YYYYMMDDTHHMMSSZ`.
    pub amz_date: &'a str,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, AwsKmsError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| AwsKmsError::Config("signing key"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// AWS Signature Version 4: returns the `Authorization` header value.
pub fn sign_v4(r: &SigningRequest<'_>) -> Result<String, AwsKmsError> {
    let date = r.amz_date.get(..8).ok_or(AwsKmsError::Config("amz_date"))?;
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        r.method,
        r.path,
        r.query,
        hex(&Sha256::digest(r.payload))
    );
    let scope = format!("{date}/{}/{}/aws4_request", r.region, r.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        r.amz_date,
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let secret = Zeroizing::new(format!("AWS4{}", r.credentials.secret_access_key.as_str()));
    let k_date = Zeroizing::new(hmac_sha256(secret.as_bytes(), date.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(&k_date, r.region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(&k_region, r.service.as_bytes())?);
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, b"aws4_request")?);
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes())?);
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        r.credentials.access_key_id
    ))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time.
fn amz_date(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
#[allow(clippy::arithmetic_side_effects)] // bounded: days come from a u64 of seconds / 86400
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn example_credentials(id: &str) -> Credentials {
        Credentials {
            access_key_id: id.into(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        }
    }

    /// AWS Signature Version 4 test suite, `get-vanilla`.
    #[test]
    fn sigv4_get_vanilla() {
        let headers = vec![
            ("host".into(), "example.amazonaws.com".into()),
            ("x-amz-date".into(), "20150830T123600Z".into()),
        ];
        let auth = sign_v4(&SigningRequest {
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            payload: b"",
            credentials: &example_credentials("AKIDEXAMPLE"),
            region: "us-east-1",
            service: "service",
            amz_date: "20150830T123600Z",
        })
        .unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    /// The IAM `ListUsers` example of the AWS Signature Version 4 documentation.
    #[test]
    fn sigv4_iam_list_users() {
        let headers = vec![
            (
                "content-type".into(),
                "application/x-www-form-urlencoded; charset=utf-8".into(),
            ),
            ("host".into(), "iam.amazonaws.com".into()),
            ("x-amz-date".into(), "20150830T123600Z".into()),
        ];
        let auth = sign_v4(&SigningRequest {
            method: "GET",
            path: "/",
            query: "Action=ListUsers&Version=2010-05-08",
            headers: &headers,
            payload: b"",
            credentials: &example_credentials("AKIDEXAMPLE"),
            region: "us-east-1",
            service: "iam",
            amz_date: "20150830T123600Z",
        })
        .unwrap();
        assert!(
            auth.ends_with(
                "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
            ),
            "{auth}"
        );
    }

    #[test]
    fn dates_and_configuration() {
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        let chain = Arc::new(ProviderChain::new(Vec::new(), false));
        let creds: Arc<dyn CredentialSource> = Arc::new(example_credentials("AKID"));
        let mut c = AwsKmsConfig::new("eu-west-2");
        assert_eq!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone())
                .unwrap()
                .endpoint,
            "https://kms.eu-west-2.amazonaws.com"
        );
        c.use_fips_endpoint = true;
        assert_eq!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone())
                .unwrap()
                .host,
            "kms-fips.eu-west-2.amazonaws.com"
        );
        c.endpoint = Some("http://127.0.0.1:8080".into());
        assert!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone()).is_err(),
            "plain HTTP needs opting in"
        );
        c.allow_plain_http = true;
        assert_eq!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone())
                .unwrap()
                .host,
            "127.0.0.1:8080"
        );
        assert!(AwsKmsKeyWrapper::new(&AwsKmsConfig::new("EU WEST"), creds, chain).is_err());
        assert!(check_key_ref("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab").is_ok());
        assert!(check_key_ref("alias/x?y").is_err());
    }
}
