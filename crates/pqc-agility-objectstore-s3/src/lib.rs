//! S3-compatible object storage for `FILE:v1` objects (Blueprint Section 9.4): a
//! [`RangeReader`] that fetches only the byte ranges the engine asks for (header, footer, and the
//! chunks a read covers), plus a single-request upload for small objects.
//!
//! * Works with Amazon S3 and S3-compatible stores (SeaweedFS, Ceph RGW, Cloudflare R2, and
//!   others); path-style or virtual-hosted addressing; requests signed with AWS Signature
//!   Version 4.
//! * **Consistent reads:** [`S3RangeReader::open`] records the object's size and `ETag`; every
//!   ranged `GET` sends `If-Match`, so a replaced object fails (`412`) instead of mixing bytes
//!   from two versions. `FILE:v1` objects are immutable (a new `file_id` per write).
//! * Every response must be `206 Partial Content` with exactly the requested length.
//! * **Transport:** HTTPS only unless [`S3Config::allow_plain_http`] is set (local servers); no
//!   redirects; global timeout; bounded retries on transport and server errors.
//! * **Blocking I/O**, like the engine's blocking form.

use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::time::Duration;

use pqc_agility_aws_sigv4::{
    CredentialSource, SigningRequest, amz_date, now_secs, payload_hash, sign_v4, uri_encode_path,
};
use pqc_agility_core::engine::RangeReader;

/// Connection settings.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// Endpoint, e.g. `https://s3.eu-west-2.amazonaws.com` or a compatible service.
    pub endpoint: String,
    /// Region used for signing.
    pub region: String,
    /// Path-style addressing (`{endpoint}/{bucket}/{key}`); otherwise virtual-hosted
    /// (`{bucket}.{endpoint host}`).
    pub path_style: bool,
    /// Timeout for one request.
    pub timeout: Duration,
    /// Additional attempts after a transport failure or a 5xx response.
    pub retries: u32,
    /// Permit `http://` (local servers only).
    pub allow_plain_http: bool,
    /// Permit TLS 1.2. Off by default: only TLS 1.3 has the post-quantum hybrid key exchange, and
    /// Amazon S3 negotiates TLS 1.3 with `X25519MLKEM768`. Set it only for an S3-compatible store
    /// (Ceph RGW, MinIO, SeaweedFS, a proxy in front of one) whose TLS endpoint lacks TLS 1.3.
    pub allow_tls12: bool,
}

impl S3Config {
    /// Defaults: path-style off, 10-second timeout, 2 retries, HTTPS only, TLS 1.3 only.
    pub fn new(endpoint: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.into(),
            path_style: false,
            timeout: Duration::from_secs(10),
            retries: 2,
            allow_plain_http: false,
            allow_tls12: false,
        }
    }
}

/// A client for one bucket.
pub struct S3Bucket {
    agent: ureq::Agent,
    scheme: String,
    host: String,
    prefix: String,
    region: String,
    retries: u32,
    credentials: Arc<dyn CredentialSource>,
}

impl std::fmt::Debug for S3Bucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Bucket")
            .field("host", &self.host)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

fn invalid(m: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, m)
}

fn bucket_ok(b: &str) -> bool {
    (3..=63).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
}

impl S3Bucket {
    /// A client for `bucket`.
    pub fn new(
        config: &S3Config,
        bucket: &str,
        credentials: Arc<dyn CredentialSource>,
    ) -> Result<Self, Error> {
        if !bucket_ok(bucket) {
            return Err(invalid("bucket name"));
        }
        let endpoint = config.endpoint.trim_end_matches('/');
        let (scheme, rest) = endpoint.split_once("://").ok_or(invalid("endpoint"))?;
        if !(scheme == "https" || (scheme == "http" && config.allow_plain_http)) {
            return Err(invalid("endpoint must use https://"));
        }
        if rest.is_empty() || rest.contains('/') || config.timeout.is_zero() || config.retries > 10
        {
            return Err(invalid("endpoint host, timeout, or retries"));
        }
        let (host, prefix) = if config.path_style {
            (rest.to_owned(), format!("/{bucket}"))
        } else {
            (format!("{bucket}.{rest}"), String::new())
        };
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!config.allow_plain_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(config.timeout))
            .user_agent("pqc-agility-objectstore-s3")
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .unversioned_rustls_crypto_provider(tls_provider(!config.allow_tls12))
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            agent,
            scheme: scheme.to_owned(),
            host,
            prefix,
            region: config.region.clone(),
            retries: config.retries,
            credentials,
        })
    }

    fn path(&self, key: &str) -> Result<String, Error> {
        if key.is_empty() || key.len() > 1024 || key.starts_with('/') {
            return Err(invalid("object key"));
        }
        Ok(uri_encode_path(&format!("{}/{key}", self.prefix)))
    }

    /// Creates the bucket (development and tests; production buckets are provisioned with their
    /// own policies, encryption, and versioning settings).
    pub fn create_bucket(&self) -> Result<(), Error> {
        let path = if self.prefix.is_empty() {
            "/".to_owned()
        } else {
            self.prefix.clone()
        };
        let resp = self.send_path("PUT", &path, &[], b"")?;
        if resp.status().is_success() || resp.status().as_u16() == 409 {
            Ok(())
        } else {
            Err(status_error(resp.status().as_u16()))
        }
    }

    /// Sends a signed request for an object; `extra` headers are sent but not signed (e.g.,
    /// `range`, `if-match`).
    fn send(
        &self,
        method: &str,
        key: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, Error> {
        let path = self.path(key)?;
        self.send_path(method, &path, extra, body)
    }

    fn send_path(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, Error> {
        let mut attempt: u32 = 0;
        loop {
            let creds = self
                .credentials
                .credentials()
                .map_err(|_| Error::new(ErrorKind::PermissionDenied, "credentials"))?;
            let date = amz_date(now_secs());
            let mut headers: Vec<(String, String)> = vec![
                ("host".into(), self.host.clone()),
                ("x-amz-content-sha256".into(), payload_hash(body)),
                ("x-amz-date".into(), date.clone()),
            ];
            if let Some(t) = &creds.session_token {
                headers.push(("x-amz-security-token".into(), t.as_str().to_owned()));
            }
            let authorization = sign_v4(&SigningRequest {
                method,
                path,
                query: "",
                headers: &headers,
                payload: body,
                credentials: &creds,
                region: &self.region,
                service: "s3",
                amz_date: &date,
            })
            .map_err(|_| invalid("request signing"))?;
            let url = format!("{}://{}{path}", self.scheme, self.host);
            let mut req = ureq::http::Request::builder()
                .method(method)
                .uri(&url)
                .header("authorization", authorization);
            for (name, value) in &headers {
                if name != "host" {
                    req = req.header(name.as_str(), value.as_str());
                }
            }
            for (name, value) in extra {
                req = req.header(*name, *value);
            }
            let request = req.body(body.to_vec()).map_err(|_| invalid("request"))?;
            match self.agent.run(request) {
                Ok(resp) if resp.status().as_u16() < 500 => return Ok(resp),
                _ if attempt < self.retries => {
                    attempt = attempt.saturating_add(1);
                    std::thread::sleep(Duration::from_millis(
                        100_u64.saturating_mul(u64::from(attempt)),
                    ));
                }
                _ => return Err(Error::new(ErrorKind::TimedOut, "object store unavailable")),
            }
        }
    }

    /// Uploads a small object in one request (for large objects use the store's multipart API).
    pub fn put_object(&self, key: &str, body: &[u8]) -> Result<(), Error> {
        let resp = self.send("PUT", key, &[], body)?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(status_error(resp.status().as_u16()))
        }
    }
}

fn status_error(status: u16) -> Error {
    match status {
        403 => Error::new(ErrorKind::PermissionDenied, "access denied"),
        404 => Error::new(ErrorKind::NotFound, "object not found"),
        412 => Error::new(ErrorKind::InvalidData, "object changed since it was opened"),
        _ => Error::other(format!("object store returned HTTP {status}")),
    }
}

/// A [`RangeReader`] over one S3 object, pinned to the version (`ETag`) seen when opened.
pub struct S3RangeReader {
    bucket: Arc<S3Bucket>,
    key: String,
    size: u64,
    etag: String,
}

impl std::fmt::Debug for S3RangeReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3RangeReader")
            .field("key", &self.key)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl S3RangeReader {
    /// Opens an object: one `HEAD` for its size and `ETag`.
    pub fn open(bucket: Arc<S3Bucket>, key: &str) -> Result<Self, Error> {
        let resp = bucket.send("HEAD", key, &[], b"")?;
        if !resp.status().is_success() {
            return Err(status_error(resp.status().as_u16()));
        }
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let size = header("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(Error::new(ErrorKind::InvalidData, "size"))?;
        let etag = header("etag").ok_or(Error::new(ErrorKind::InvalidData, "missing ETag"))?;
        Ok(Self {
            bucket,
            key: key.to_owned(),
            size,
            etag,
        })
    }
}

impl RangeReader for S3RangeReader {
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }

    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let last = offset
            .checked_add(length)
            .and_then(|end| end.checked_sub(1))
            .filter(|last| *last < self.size)
            .ok_or(Error::from(ErrorKind::UnexpectedEof))?;
        let range = format!("bytes={offset}-{last}");
        let mut resp = self.bucket.send(
            "GET",
            &self.key,
            &[("range", &range), ("if-match", &self.etag)],
            b"",
        )?;
        if resp.status().as_u16() != 206 {
            return Err(status_error(resp.status().as_u16()));
        }
        let body = resp
            .body_mut()
            .with_config()
            .limit(length)
            .read_to_vec()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "body"))?;
        if u64::try_from(body.len()).ok() != Some(length) {
            return Err(Error::new(ErrorKind::InvalidData, "short range response"));
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use pqc_agility_aws_sigv4::Credentials;

    #[test]
    fn addressing_and_validation() {
        let creds: Arc<dyn CredentialSource> = Arc::new(Credentials {
            access_key_id: "AKID".into(),
            secret_access_key: zeroize::Zeroizing::new("s".into()),
            session_token: None,
        });
        let mut c = S3Config::new("https://s3.eu-west-2.amazonaws.com", "eu-west-2");
        let vh = S3Bucket::new(&c, "pqca-files", creds.clone()).unwrap();
        assert_eq!(
            (vh.host.as_str(), vh.path("a b/c.pqcf").unwrap().as_str()),
            ("pqca-files.s3.eu-west-2.amazonaws.com", "/a%20b/c.pqcf")
        );
        c.path_style = true;
        let ps = S3Bucket::new(&c, "pqca-files", creds.clone()).unwrap();
        assert_eq!(ps.path("x/y").unwrap(), "/pqca-files/x/y");
        assert!(ps.path("/abs").is_err() && ps.path("").is_err());
        assert!(S3Bucket::new(&c, "Bad_Bucket", creds.clone()).is_err());
        assert!(
            S3Bucket::new(
                &S3Config::new("http://127.0.0.1:8333", "us-east-1"),
                "pqca-files",
                creds
            )
            .is_err()
        );
    }
}

/// TLS over the aws-lc-rs provider, whose default key-exchange groups put the post-quantum hybrid
/// `X25519MLKEM768` first, so key material in transit is protected against recorded-traffic
/// ("harvest now, decrypt later") attacks wherever the server supports it (Blueprint Sections 5
/// and 7.7). Without it, ureq falls back to the ring provider, which offers only classical groups.
/// With `tls13_only`, only its TLS 1.3 cipher suites: the client has no version setting, and
/// without TLS 1.2 suites a TLS 1.2 handshake cannot succeed.
fn tls_provider(tls13_only: bool) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if tls13_only {
        provider
            .cipher_suites
            .retain(|s| s.version() == &rustls::version::TLS13);
    }
    std::sync::Arc::new(provider)
}

#[cfg(test)]
mod tls_tests {
    #[test]
    fn hybrid_post_quantum_key_exchange_is_preferred() {
        let groups: Vec<_> = super::tls_provider(true)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn tls13_only_unless_tls12_is_allowed() {
        assert!(!crate::S3Config::new("https://s3.example", "eu-west-2").allow_tls12);
        let all = super::tls_provider(false);
        let only = super::tls_provider(true);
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
