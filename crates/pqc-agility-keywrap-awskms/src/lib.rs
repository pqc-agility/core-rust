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
//! * **Transport:** the shared [`pqc_agility_aws_client`] (HTTPS only unless `allow_plain_http`
//!   is set for local emulators; post-quantum hybrid TLS; FIPS endpoints on request; no
//!   redirects; size-limited responses; a global timeout and bounded retries).
//! * **Blocking I/O:** call from a thread that may block (an asynchronous host uses the engine's
//!   blocking form on its blocking pool).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::checkpoint::{CHECKPOINT_ALGORITHM, CheckpointSigner};
use pqc_agility_core::crypto_core::{CoreResult, CryptoError, Reason};
use pqc_agility_core::engine::{StoreError, StoreErrorKind};
use pqc_agility_core::provider::KeyHandle;
use pqc_agility_core::subject::{KekBinding, KeyWrapper};
use zeroize::Zeroizing;

use pqc_agility_aws_client::{AwsError, AwsJsonClient, KMS};
pub use pqc_agility_aws_client::{CredentialSource, Credentials, EnvCredentials};

/// `wrap_algorithm_name` recorded for keys wrapped by this adapter.
pub const ALGORITHM: &str = "KMS-AWS";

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

impl From<AwsError> for AwsKmsError {
    fn from(e: AwsError) -> Self {
        match e {
            AwsError::Config(m) => Self::Config(m),
            AwsError::Credentials => Self::Credentials,
            AwsError::Unavailable => Self::Unavailable,
            AwsError::Refused(kind)
                if kind == "InvalidCiphertextException" || kind == "IncorrectKeyException" =>
            {
                Self::Rejected
            }
            AwsError::Refused(kind) => Self::Refused(kind),
            AwsError::Malformed => Self::Malformed,
        }
    }
}

impl From<AwsKmsError> for CryptoError {
    fn from(e: AwsKmsError) -> Self {
        CryptoError::new(match e {
            AwsKmsError::Rejected => Reason::DecryptionFailed,
            AwsKmsError::Config(_) => Reason::PolicyNotSupported,
            _ => Reason::StoreUnavailable,
        })
    }
}

/// Settings (the shared AWS client settings). [`AwsKmsConfig::from_env`] reads `{prefix}_REGION`
/// (required), `{prefix}_ENDPOINT`, `{prefix}_USE_FIPS`, `{prefix}_TIMEOUT_MS`, `{prefix}_RETRIES`,
/// and `{prefix}_ALLOW_PLAIN_HTTP`, for example with the prefix `PQCA_AWS_KMS`.
pub type AwsKmsConfig = pqc_agility_aws_client::AwsConfig;

/// The AWS KMS key-wrapping adapter.
pub struct AwsKmsKeyWrapper {
    client: AwsJsonClient,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for AwsKmsKeyWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKmsKeyWrapper")
            .field("client", &self.client)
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
        Ok(Self {
            client: AwsJsonClient::new(config, credentials, KMS, "pqc-agility-keywrap-awskms")?,
            chain,
        })
    }

    /// Calls a KMS action (`TrentService.{action}`) and returns the parsed response.
    fn call(
        &self,
        action: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, AwsKmsError> {
        Ok(self.client.call(action, body)?)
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

// ----------------------------------------------------------------------------- checkpoint signer

/// DER prefix of an ML-DSA-65 `SubjectPublicKeyInfo` (RFC 9881): SEQUENCE, AlgorithmIdentifier
/// with id-ml-dsa-65 (2.16.840.1.101.3.4.3.18) and no parameters, BIT STRING of 1952 bytes.
const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

const UNSUPPORTED_KEY: &str = "the KMS key must have key spec ML_DSA_65 and key usage SIGN_VERIFY \
     (AWS KMS supports ML-DSA since June 2025; the local-kms emulator does not)";

/// The raw FIPS 204 public key from an ML-DSA-65 `SubjectPublicKeyInfo`.
pub fn ml_dsa_65_public_key_from_spki(spki: &[u8]) -> Option<Vec<u8>> {
    let raw = spki.strip_prefix(&ML_DSA_65_SPKI_PREFIX[..])?;
    (raw.len() == 1952).then(|| raw.to_vec())
}

/// Signs audit checkpoints (`AUDIT_CHECKPOINT:v1`) with an AWS KMS ML-DSA-65 key (key spec
/// `ML_DSA_65`, usage `SIGN_VERIFY`), so the private key never leaves KMS. `Sign` is called with
/// `MessageType` `RAW` (checkpoint inputs are far below the 4 KB limit) and
/// `ML_DSA_SHAKE_256`. The credentials need `kms:Sign` and `kms:GetPublicKey` on the key only.
/// `signer_key_id` is the key ARN that `GetPublicKey` returns.
pub struct AwsKmsCheckpointSigner {
    client: AwsJsonClient,
    key_arn: String,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for AwsKmsCheckpointSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKmsCheckpointSigner")
            .field("key_arn", &self.key_arn)
            .finish_non_exhaustive()
    }
}

impl AwsKmsCheckpointSigner {
    /// Reads the key's public key and checks its spec and usage. `key_ref` is a key ID, key ARN,
    /// or alias ARN.
    pub fn new(
        config: &AwsKmsConfig,
        credentials: Arc<dyn CredentialSource>,
        key_ref: &str,
    ) -> Result<Self, AwsKmsError> {
        check_key_ref(key_ref)?;
        let client = AwsJsonClient::new(config, credentials, KMS, "pqc-agility-keywrap-awskms")?;
        let r = client
            .call("GetPublicKey", &serde_json::json!({ "KeyId": key_ref }))
            .map_err(AwsKmsError::from)?;
        let field = |k: &str| r.get(k).and_then(serde_json::Value::as_str);
        if field("KeySpec") != Some("ML_DSA_65") || field("KeyUsage") != Some("SIGN_VERIFY") {
            return Err(AwsKmsError::Config(UNSUPPORTED_KEY));
        }
        let key_arn = field("KeyId").ok_or(AwsKmsError::Malformed)?.to_owned();
        check_key_ref(&key_arn)?;
        let public_key = field("PublicKey")
            .and_then(|s| B64.decode(s).ok())
            .and_then(|der| ml_dsa_65_public_key_from_spki(&der))
            .ok_or(AwsKmsError::Malformed)?;
        Ok(Self {
            client,
            key_arn,
            public_key,
        })
    }
}

fn checkpoint_error(e: AwsKmsError) -> StoreError {
    match e {
        AwsKmsError::Config(m) => StoreError::invalid_input(m),
        AwsKmsError::Refused(kind) => StoreError::new(
            StoreErrorKind::from_aws_error_type(&kind),
            format!("AWS KMS refused the checkpoint signature ({kind})"),
        ),
        AwsKmsError::Credentials => StoreError::new(StoreErrorKind::Refused, e.to_string()),
        other => StoreError::unavailable(other.to_string()),
    }
}

impl CheckpointSigner for AwsKmsCheckpointSigner {
    fn algorithm(&self) -> &str {
        CHECKPOINT_ALGORITHM
    }

    fn key_id(&self) -> &str {
        &self.key_arn
    }

    fn public_key(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, StoreError> {
        let r = self
            .client
            .call(
                "Sign",
                &serde_json::json!({
                    "KeyId": self.key_arn,
                    "Message": B64.encode(input),
                    "MessageType": "RAW",
                    "SigningAlgorithm": "ML_DSA_SHAKE_256",
                }),
            )
            .map_err(|e| checkpoint_error(e.into()))?;
        r.get("Signature")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| checkpoint_error(AwsKmsError::Malformed))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn configuration() {
        let chain = Arc::new(ProviderChain::new(Vec::new(), false));
        let creds: Arc<dyn CredentialSource> = Arc::new(Credentials {
            access_key_id: "AKID".into(),
            secret_access_key: Zeroizing::new("secret".into()),
            session_token: None,
        });
        let mut c = AwsKmsConfig::new("eu-west-2");
        assert_eq!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone())
                .unwrap()
                .client
                .endpoint(),
            "https://kms.eu-west-2.amazonaws.com"
        );
        c.use_fips_endpoint = true;
        assert_eq!(
            AwsKmsKeyWrapper::new(&c, creds.clone(), chain.clone())
                .unwrap()
                .client
                .endpoint(),
            "https://kms-fips.eu-west-2.amazonaws.com"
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
                .client
                .endpoint(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            AwsKmsError::from(AwsError::Refused("InvalidCiphertextException".into())),
            AwsKmsError::Rejected
        );
        assert!(AwsKmsKeyWrapper::new(&AwsKmsConfig::new("EU WEST"), creds, chain).is_err());
        assert!(check_key_ref("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab").is_ok());
        assert!(check_key_ref("alias/x?y").is_err());
    }
}
