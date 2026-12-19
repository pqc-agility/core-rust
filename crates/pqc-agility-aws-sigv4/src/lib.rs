//! AWS Signature Version 4 request signing and credentials, shared by the AWS adapters (KMS key
//! wrapping, S3 object reads). Verified against AWS's published signing examples.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Signing failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningError {
    /// Credentials unavailable.
    Credentials,
    /// The signing key could not be derived.
    Key,
    /// Malformed `x-amz-date`.
    Date,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Credentials => "AWS credentials unavailable",
            Self::Key => "signing key derivation failed",
            Self::Date => "malformed x-amz-date",
        })
    }
}

impl std::error::Error for SigningError {}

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
    fn credentials(&self) -> Result<Credentials, SigningError>;
}

impl CredentialSource for Credentials {
    fn credentials(&self) -> Result<Credentials, SigningError> {
        Ok(self.clone())
    }
}

/// Reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` on every request,
/// so rotated temporary credentials are picked up.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvCredentials;

impl CredentialSource for EnvCredentials {
    fn credentials(&self) -> Result<Credentials, SigningError> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        Ok(Credentials {
            access_key_id: var("AWS_ACCESS_KEY_ID").ok_or(SigningError::Credentials)?,
            secret_access_key: Zeroizing::new(
                var("AWS_SECRET_ACCESS_KEY").ok_or(SigningError::Credentials)?,
            ),
            session_token: var("AWS_SESSION_TOKEN").map(Zeroizing::new),
        })
    }
}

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

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SigningError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| SigningError::Key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// AWS Signature Version 4: returns the `Authorization` header value.
pub fn sign_v4(r: &SigningRequest<'_>) -> Result<String, SigningError> {
    let date = r.amz_date.get(..8).ok_or(SigningError::Date)?;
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

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYYMMDDTHHMMSSZ` (UTC) for a Unix time in seconds.
pub fn amz_date(secs: u64) -> String {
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

/// SHA-256 of a payload, lowercase hex (`x-amz-content-sha256`).
pub fn payload_hash(payload: &[u8]) -> String {
    hex(&Sha256::digest(payload))
}

/// URI-encodes a path for the canonical request (RFC 3986 unreserved characters and `/` kept),
/// as S3 requires (no double encoding).
pub fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
    fn dates_and_encoding() {
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(
            uri_encode_path("/bucket/a b/c~d+e%f.bin"),
            "/bucket/a%20b/c~d%2Be%25f.bin"
        );
    }
}
