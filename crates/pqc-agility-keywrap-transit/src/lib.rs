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
//! * **Transport and tokens:** the shared [`pqc_agility_vault_client`] (HTTPS only unless
//!   `allow_plain_http` is set for development servers; post-quantum hybrid TLS; redirects not
//!   followed, so the token is never forwarded; size-limited responses; a global timeout and
//!   bounded retries).
//! * **Blocking I/O:** call from a thread that may block (in an async runtime, from a blocking
//!   pool such as `tokio::task::spawn_blocking`). An asynchronous variant follows the asynchronous
//!   ports.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::crypto_core::{CoreResult, CryptoError, Reason};
use pqc_agility_core::encoding::{Field, canonical};
use pqc_agility_core::provider::KeyHandle;
use pqc_agility_core::subject::{KekBinding, KeyWrapper};
use pqc_agility_vault_client::{Method, Response, VaultClient, valid_segment};
pub use pqc_agility_vault_client::{StaticToken, TokenFile, TokenSource, VaultError};
use zeroize::Zeroizing;

/// `wrap_algorithm_name` recorded for keys wrapped by this adapter.
pub const ALGORITHM: &str = "KMS-TRANSIT";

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

impl From<VaultError> for TransitError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::Config(m) => Self::Config(m),
            VaultError::Token => Self::Token,
            VaultError::Unavailable => Self::Unavailable,
            VaultError::Refused(s) => Self::Refused(s),
            VaultError::Malformed => Self::Malformed,
        }
    }
}

impl From<TransitError> for CryptoError {
    fn from(e: TransitError) -> Self {
        CryptoError::new(match e {
            TransitError::Rejected => Reason::DecryptionFailed,
            TransitError::Config(_) => Reason::PolicyNotSupported,
            _ => Reason::StoreUnavailable,
        })
    }
}

/// Adapter settings (the shared Vault client settings). [`TransitConfig::from_env`] reads
/// `{prefix}_ADDR` (required), `{prefix}_NAMESPACE`, `{prefix}_TIMEOUT_MS`, `{prefix}_RETRIES`,
/// `{prefix}_CA_FILE`, and `{prefix}_ALLOW_PLAIN_HTTP`, for example with the prefix
/// `PQCA_TRANSIT`; the token is configured separately ([`TokenFile`] is recommended).
pub type TransitConfig = pqc_agility_vault_client::VaultConfig;

/// The Transit key-wrapping adapter.
pub struct TransitKeyWrapper {
    client: VaultClient,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for TransitKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransitKeyWrapper")
            .field("client", &self.client)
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
        Ok(Self {
            client: VaultClient::new(config, token, "pqc-agility-keywrap-transit")?,
            chain,
        })
    }

    /// Splits `{mount}/{key}`, validates both parts, and returns the API path
    /// `{mount}/{op}/{key}`.
    fn endpoint(&self, kek_ref: &str, op: &str) -> Result<String, TransitError> {
        let (mount, key) = kek_ref
            .rsplit_once('/')
            .ok_or(TransitError::Config("kek_ref must be {mount}/{key}"))?;
        if !valid_segment(key) || !mount.split('/').all(valid_segment) {
            return Err(TransitError::Config("kek_ref has invalid characters"));
        }
        Ok(format!("{mount}/{op}/{key}"))
    }

    /// POSTs a JSON body and returns `data.{field}`; transport failures and 5xx responses are
    /// retried by the client.
    fn call(
        &self,
        path: &str,
        body: &serde_json::Value,
        field: &str,
    ) -> Result<Zeroizing<String>, TransitError> {
        match self.client.request(Method::Post, path, Some(body))? {
            Response::Ok(json) => {
                let value = json
                    .get("data")
                    .and_then(|d| d.get(field))
                    .and_then(|v| v.as_str())
                    .ok_or(TransitError::Malformed)?;
                Ok(Zeroizing::new(value.to_owned()))
            }
            Response::Rejected(400) if field == "plaintext" => Err(TransitError::Rejected),
            Response::Rejected(status) => Err(TransitError::Refused(status)),
            Response::NotFound => Err(TransitError::Refused(404)),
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
            "team-a/transit/encrypt/patient-pii-v1"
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
