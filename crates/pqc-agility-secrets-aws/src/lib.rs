//! AWS Secrets Manager adapter for the secrets-store ports (`ISecretKeyStore` to read key
//! material, `ISecretKeyWriter` for the provisioning service).
//!
//! * **Layout:** each secret is one Secrets Manager secret named `{name_prefix}{uuid}` holding the
//!   material as `SecretBinary`, tagged with `pqca-kind` and `pqca-algorithm`. The reference
//!   recorded in the key metadata is the secret name.
//! * **Writes never overwrite:** secrets are created with `CreateSecret`, which fails if the name
//!   exists, so a reference always names the material it was created with.
//! * **Confinement:** only names under the configured prefix are read or destroyed, so a modified
//!   metadata row cannot make the library read other secrets.
//! * **Destruction** deletes the secret without a recovery window
//!   (`ForceDeleteWithoutRecovery`); a secret that is already gone counts as destroyed.
//! * **Least privilege:** the runtime principal needs `secretsmanager:GetSecretValue` on
//!   `{name_prefix}*`; the provisioning principal needs `secretsmanager:CreateSecret`,
//!   `secretsmanager:TagResource`, and `secretsmanager:DeleteSecret` there. A customer-managed KMS
//!   key for the secrets is configured in Secrets Manager itself.
//! * **Transport and credentials:** see [`pqc_agility_aws_client`] (SigV4, HTTPS with post-quantum
//!   hybrid post-quantum TLS, FIPS endpoints on request, bounded retries).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
pub use pqc_agility_aws_client::{
    AwsConfig, AwsError, CredentialSource, Credentials, EnvCredentials,
};
use pqc_agility_aws_client::{AwsJsonClient, SECRETS_MANAGER};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::engine::{
    SecretKeyStore, SecretKeyWriter, StoreError, StoreErrorKind, StoreResult,
};
use zeroize::Zeroizing;

/// `secret_store_provider` recorded for material stored by this adapter.
pub const PROVIDER_ID: &str = "aws_secrets_manager";

/// Largest secret accepted (well above any key in the registry; Secrets Manager allows 64 KiB).
const MAX_MATERIAL: usize = 48 * 1024;

/// The Secrets Manager store (both ports).
pub struct AwsSecretsStore {
    client: AwsJsonClient,
    prefix: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for AwsSecretsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsSecretsStore")
            .field("client", &self.client)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

fn store_err(e: &AwsError) -> StoreError {
    let kind = match e {
        AwsError::Config(_) => StoreErrorKind::InvalidInput,
        AwsError::Refused(t) => refused_kind(t),
        AwsError::Credentials | AwsError::Unavailable | AwsError::Malformed => {
            StoreErrorKind::Unavailable
        }
    };
    StoreError::new(kind, format!("secrets store: {e}"))
}

/// The kind for an AWS error type (or an HTTP status the client reported instead).
fn refused_kind(t: &str) -> StoreErrorKind {
    if let Ok(status) = t.parse::<u16>() {
        return StoreErrorKind::from_http_status(status);
    }
    if t.starts_with("AccessDenied")
        || matches!(
            t,
            "UnrecognizedClientException" | "InvalidSignatureException" | "ExpiredTokenException"
        )
    {
        StoreErrorKind::Refused
    } else if t.starts_with("Throttling")
        || t.contains("LimitExceeded")
        || t == "TooManyRequestsException"
    {
        StoreErrorKind::Busy
    } else if matches!(t, "ResourceExistsException" | "PreconditionNotMetException") {
        StoreErrorKind::Conflict
    } else if t.starts_with("InvalidParameter")
        || matches!(
            t,
            "ValidationException" | "InvalidRequestException" | "MalformedPolicyDocumentException"
        )
    {
        StoreErrorKind::InvalidInput
    } else {
        StoreErrorKind::Unavailable
    }
}

/// Secret-name characters Secrets Manager accepts.
fn name_chars_ok(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'=' | b'.' | b'@' | b'-')
    })
}

impl AwsSecretsStore {
    /// Creates the store with names under `name_prefix` (default `pqc-agility/`). `chain`
    /// generates the identifiers of new secrets (UUIDv7).
    pub fn new(
        config: &AwsConfig,
        credentials: Arc<dyn CredentialSource>,
        name_prefix: &str,
        chain: Arc<ProviderChain>,
    ) -> Result<Self, AwsError> {
        if name_prefix.is_empty() || name_prefix.len() > 128 || !name_chars_ok(name_prefix) {
            return Err(AwsError::Config("name prefix has invalid characters"));
        }
        Ok(Self {
            client: AwsJsonClient::new(
                config,
                credentials,
                SECRETS_MANAGER,
                "pqc-agility-secrets-aws",
            )?,
            prefix: name_prefix.to_owned(),
            chain,
        })
    }

    /// The reference must be `{name_prefix}{id}` with an id of letters, digits, and `-`.
    fn checked<'a>(&self, reference: &'a str) -> StoreResult<&'a str> {
        let rest =
            reference
                .strip_prefix(self.prefix.as_str())
                .ok_or(StoreError::invalid_input(
                    "secret reference outside the configured prefix",
                ))?;
        if rest.is_empty()
            || rest.len() > 64
            || !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(StoreError::invalid_input("invalid secret reference"));
        }
        Ok(reference)
    }
}

impl SecretKeyStore for AwsSecretsStore {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        let name = self.checked(reference)?;
        let resp = match self
            .client
            .call("GetSecretValue", &serde_json::json!({ "SecretId": name }))
        {
            Ok(r) => r,
            Err(AwsError::Refused(kind)) if kind == "ResourceNotFoundException" => {
                return Err(StoreError::data("secret not found"));
            }
            Err(e) => return Err(store_err(&e)),
        };
        let encoded = Zeroizing::new(
            resp.get("SecretBinary")
                .and_then(serde_json::Value::as_str)
                .ok_or(StoreError::data("secret without binary material"))?
                .to_owned(),
        );
        let material = Zeroizing::new(
            B64.decode(encoded.as_bytes())
                .map_err(|_| StoreError::data("secret material is not Base64"))?,
        );
        if material.is_empty() || material.len() > MAX_MATERIAL {
            return Err(StoreError::data("secret material has an invalid size"));
        }
        Ok(material)
    }
}

impl SecretKeyWriter for AwsSecretsStore {
    fn provider_id(&self) -> &str {
        PROVIDER_ID
    }

    fn store(&self, kind: &str, algorithm: &str, material: &[u8]) -> StoreResult<String> {
        if !matches!(kind, "symmetric_key" | "private_key" | "public_key") {
            return Err(StoreError::invalid_input("unknown secret kind"));
        }
        if material.is_empty()
            || material.len() > MAX_MATERIAL
            || algorithm.is_empty()
            || algorithm.len() > 64
            || !name_chars_ok(algorithm)
        {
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
        let name = format!("{}{id}", self.prefix);
        let encoded = Zeroizing::new(B64.encode(material));
        let body = serde_json::json!({
            "Name": name,
            "ClientRequestToken": id,
            "SecretBinary": encoded.as_str(),
            "Description": "PQC Agility key material",
            "Tags": [
                { "Key": "pqca-kind", "Value": kind },
                { "Key": "pqca-algorithm", "Value": algorithm },
            ],
        });
        self.client
            .call("CreateSecret", &body)
            .map_err(|e| store_err(&e))?;
        Ok(name)
    }

    fn destroy(&self, reference: &str) -> StoreResult<()> {
        let name = self.checked(reference)?;
        let body = serde_json::json!({ "SecretId": name, "ForceDeleteWithoutRecovery": true });
        match self.client.call("DeleteSecret", &body) {
            Ok(_) => Ok(()),
            Err(AwsError::Refused(kind)) if kind == "ResourceNotFoundException" => Ok(()),
            Err(e) => Err(store_err(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn aws_error_types_have_kinds() {
        let k = |t: &str| store_err(&AwsError::Refused(t.into())).kind();
        assert_eq!(k("AccessDeniedException"), StoreErrorKind::Refused);
        assert_eq!(k("ThrottlingException"), StoreErrorKind::Busy);
        assert_eq!(k("LimitExceededException"), StoreErrorKind::Busy);
        assert_eq!(k("ResourceExistsException"), StoreErrorKind::Conflict);
        assert_eq!(k("InvalidParameterException"), StoreErrorKind::InvalidInput);
        assert_eq!(k("403"), StoreErrorKind::Refused);
        assert_eq!(k("InternalServiceError"), StoreErrorKind::Unavailable);
        assert_eq!(
            store_err(&AwsError::Unavailable).kind(),
            StoreErrorKind::Unavailable
        );
        assert_eq!(
            store_err(&AwsError::Config("region")).kind(),
            StoreErrorKind::InvalidInput
        );
    }

    fn store(prefix: &str) -> Result<AwsSecretsStore, AwsError> {
        AwsSecretsStore::new(
            &AwsConfig::new("eu-west-2"),
            Arc::new(Credentials {
                access_key_id: "AKID".into(),
                secret_access_key: Zeroizing::new("secret".into()),
                session_token: None,
            }),
            prefix,
            Arc::new(ProviderChain::new(Vec::new(), false)),
        )
    }

    #[test]
    fn references_are_confined_to_the_prefix() {
        let s = store("team-a/pqc/").unwrap();
        assert!(
            s.checked("team-a/pqc/0190f1a2-0000-7000-8000-000000000001")
                .is_ok()
        );
        for bad in [
            "team-a/other/x",
            "team-a/pqc/",
            "team-a/pqc/a/b",
            "team-a/pqc/../x",
            "arn:aws:secretsmanager:eu-west-2:1:secret:x",
        ] {
            assert!(s.checked(bad).is_err(), "{bad}");
        }
        assert!(store("bad prefix").is_err());
        assert!(store("").is_err());
        assert!(s.store("password", "AES-256-CTR", &[1]).is_err());
    }
}
