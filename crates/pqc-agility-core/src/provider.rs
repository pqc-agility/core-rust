//! Cryptographic provider port (interface contracts, Section 4.2; Blueprint Sections 6.1–6.4).
//!
//! A provider is one backend—a native runtime library, the Rust core with a particular crypto
//! library, or a FIPS-validated module. Algorithms are named by their registry `algorithm_name`
//! (for example `AES-256-CTR`, `ML-KEM-768`, `ML-DSA-65`), never by provider-specific identifiers.
//!
//! Secret and private keys are held in opaque [`KeyHandle`]s. Only the provider that created a
//! handle can use it, and a handle is bound to one algorithm, so a key loaded for encryption cannot
//! be used as a MAC or signature key (three-way key isolation, Section 8.2). Key bytes leave a
//! provider only through [`CryptoProvider::export_key`], which exists for provisioning (storing a
//! new key in the secrets store), for composing post-quantum hybrid schemes across providers, and
//! for tests. Public keys are not secret and are passed as bytes.
//!
//! Errors are deliberately coarse; callers surface one uniform error (Section 9.6).

use std::any::Any;
use std::fmt;

use zeroize::Zeroizing;

/// Algorithm name of a generic secret: a KEM shared secret or HKDF input keying material.
pub const SECRET: &str = "SECRET";

/// Which deployment architecture a provider belongs to (Section 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The language runtime's own cryptography.
    Native,
    /// The shared Rust core.
    Core,
}

/// Description of a provider, recorded in the provider inventory (CBOM evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    /// Provider name, e.g., `aws-lc-rs`. Also identifies the owner of a [`KeyHandle`].
    pub name: &'static str,
    /// Provider or module version.
    pub version: String,
    /// Deployment architecture.
    pub backend: Backend,
    /// Whether the provider runs inside a FIPS 140-3 validated module.
    pub validated_module: bool,
    /// CMVP certificate number of the module, when known.
    pub cmvp_certificate: Option<&'static str>,
}

/// Opaque handle to a secret or private key held by one provider.
///
/// The key material is provider-specific and private to the provider's crate; it is wiped when
/// the handle is dropped or [destroyed](KeyHandle::destroy).
pub struct KeyHandle {
    algorithm: String,
    provider: &'static str,
    fingerprint: Option<String>,
    material: Box<dyn Any + Send + Sync>,
}

impl KeyHandle {
    /// Creates a handle. Called by providers (and by the core for post-quantum hybrid and composite
    /// keys).
    pub fn new<M: Any + Send + Sync>(algorithm: &str, provider: &'static str, material: M) -> Self {
        Self {
            algorithm: algorithm.to_owned(),
            provider,
            fingerprint: None,
            material: Box::new(material),
        }
    }

    /// Attaches the key's fingerprint (the SHA-256 of its public key, for asymmetric keys).
    pub fn with_fingerprint(mut self, fingerprint: String) -> Self {
        self.fingerprint = Some(fingerprint);
        self
    }

    /// Registry name of the algorithm the key may be used with.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Name of the provider that holds the key material.
    pub fn provider(&self) -> &'static str {
        self.provider
    }

    /// Fingerprint of the key, when known.
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Provider-specific material. Returns `None` if the material is not of type `M`.
    pub fn material<M: Any>(&self) -> Option<&M> {
        self.material.downcast_ref::<M>()
    }

    /// Checks that the handle belongs to `provider` and is bound to `algorithm`, and returns its material.
    pub fn material_for<M: Any>(&self, provider: &str, algorithm: &str) -> ProviderResult<&M> {
        if self.provider != provider {
            return Err(ProviderError::InvalidInput(
                "key handle belongs to another provider",
            ));
        }
        if self.algorithm != algorithm {
            return Err(ProviderError::InvalidInput(
                "key handle is bound to another algorithm",
            ));
        }
        self.material()
            .ok_or(ProviderError::InvalidInput("key handle material"))
    }

    /// Destroys the key material (it is wiped on drop).
    pub fn destroy(self) {}
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHandle")
            .field("algorithm", &self.algorithm)
            .field("provider", &self.provider)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// A newly generated key.
#[derive(Debug)]
pub struct GeneratedKey {
    /// The secret or private key.
    pub handle: KeyHandle,
    /// The public key; empty for symmetric keys.
    pub public: Vec<u8>,
}

/// Result of a key encapsulation.
#[derive(Debug)]
pub struct Encapsulation {
    /// KEM ciphertext (for X25519, the ephemeral public key).
    pub ciphertext: Vec<u8>,
    /// Shared secret, as a [`SECRET`] handle.
    pub shared_secret: KeyHandle,
}

/// Incremental hash, used for streamed content such as file chunks (Section 9.4).
pub trait IncrementalHash: Send {
    /// Absorbs more input.
    fn update(&mut self, data: &[u8]);
    /// Returns the digest.
    fn finish(self: Box<Self>) -> Vec<u8>;
}

/// Provider errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider does not implement the algorithm.
    Unsupported(String),
    /// The algorithm is implemented but not inside a validated module, and one is required.
    NotValidated(String),
    /// A key, IV, handle, or ciphertext had the wrong length, format, owner, or algorithm.
    InvalidInput(&'static str),
    /// The provider refuses to export key material.
    ExportRefused,
    /// The underlying library reported a failure.
    Crypto,
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderError::Unsupported(a) => write!(f, "algorithm not supported by provider: {a}"),
            ProviderError::NotValidated(a) => {
                write!(f, "algorithm not available in a validated module: {a}")
            }
            ProviderError::InvalidInput(what) => write!(f, "invalid input: {what}"),
            ProviderError::ExportRefused => write!(f, "key export refused by provider"),
            ProviderError::Crypto => write!(f, "cryptographic operation failed"),
        }
    }
}

impl std::error::Error for ProviderError {}

/// Result type for provider operations.
pub type ProviderResult<T> = Result<T, ProviderError>;

/// One cryptographic backend.
pub trait CryptoProvider: Send + Sync {
    /// Describes the provider.
    fn info(&self) -> ProviderInfo;

    /// Whether the provider implements `algorithm` (a registry `algorithm_name`).
    fn supports(&self, algorithm: &str) -> bool;

    /// Whether `algorithm` runs inside the provider's validated module.
    fn is_validated(&self, _algorithm: &str) -> bool {
        false
    }

    /// Whether `algorithm` accepts a non-empty signature context string (needed by RFC 10073 composites).
    fn supports_signature_context(&self, _algorithm: &str) -> bool {
        false
    }

    /// Returns `length` cryptographically secure random bytes.
    fn random_bytes(&self, length: usize) -> ProviderResult<Vec<u8>>;

    /// Generates a key for `algorithm`: a symmetric key (`AES-256-CTR`, `AES-256-KW`, `HMAC-*`),
    /// a KEM key pair, or a signature key pair.
    fn generate_key(&self, algorithm: &str) -> ProviderResult<GeneratedKey>;

    /// Imports key material loaded from the secrets store: a symmetric key, an ML-DSA or Ed25519
    /// seed, an ML-KEM decapsulation key, an X25519 private scalar, or a [`SECRET`].
    fn import_key(&self, algorithm: &str, material: &[u8]) -> ProviderResult<KeyHandle>;

    /// Exports key material from a handle this provider holds. Validated modules may refuse.
    fn export_key(&self, key: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>>;

    /// Encrypts with a stream cipher (e.g., `AES-256-CTR`).
    fn encrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        plaintext: &[u8],
    ) -> ProviderResult<Vec<u8>>;

    /// Decrypts with a stream cipher. Callers verify the signature or MAC first (Section 9.3).
    fn decrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>>;

    /// Computes a MAC (e.g., `HMAC-SHA512`).
    fn mac(&self, algorithm: &str, key: &KeyHandle, data: &[u8]) -> ProviderResult<Vec<u8>>;

    /// Verifies a MAC in constant time.
    fn mac_verify(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool>;

    /// Starts an incremental hash (e.g., `SHA-512`).
    fn hash(&self, algorithm: &str) -> ProviderResult<Box<dyn IncrementalHash>>;

    /// One-shot hash.
    fn digest(&self, algorithm: &str, data: &[u8]) -> ProviderResult<Vec<u8>> {
        let mut h = self.hash(algorithm)?;
        h.update(data);
        Ok(h.finish())
    }

    /// HKDF extract-and-expand (e.g., `HKDF-SHA-256`). The input keying material is the
    /// concatenation of the [`SECRET`] handles in `ikm` (a post-quantum hybrid `Z'` has two parts).
    /// An empty salt means a zero-filled salt. The output key is bound to `output_algorithm`.
    fn hkdf(
        &self,
        algorithm: &str,
        ikm: &[&KeyHandle],
        salt: &[u8],
        info: &[u8],
        output_algorithm: &str,
        length: usize,
    ) -> ProviderResult<KeyHandle>;

    /// Wraps a key (e.g., `AES-256-KW`).
    fn wrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        key: &KeyHandle,
    ) -> ProviderResult<Vec<u8>>;

    /// Unwraps a key and binds it to `key_algorithm`.
    fn unwrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        wrapped: &[u8],
        key_algorithm: &str,
    ) -> ProviderResult<KeyHandle>;

    /// Encapsulates to a public key (`ML-KEM-768`, `ML-KEM-1024`, or the `X25519` component of a
    /// post-quantum hybrid).
    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation>;

    /// Decapsulates a ciphertext; the shared secret is returned as a [`SECRET`] handle.
    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        ciphertext: &[u8],
    ) -> ProviderResult<KeyHandle>;

    /// Signs `message` with a context string (empty for every non-composite use).
    fn sign(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        message: &[u8],
        context: &[u8],
    ) -> ProviderResult<Vec<u8>>;

    /// Verifies a signature.
    fn verify(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> ProviderResult<bool>;
}

/// Moves a [`SECRET`] handle into `target`, exporting it from `from` if needed.
/// Used when the components of a post-quantum hybrid scheme come from different providers.
pub fn move_secret(
    from: &dyn CryptoProvider,
    target: &dyn CryptoProvider,
    secret: KeyHandle,
) -> ProviderResult<KeyHandle> {
    if secret.provider() == target.info().name {
        return Ok(secret);
    }
    let bytes = from.export_key(&secret)?;
    target.import_key(SECRET, &bytes)
}
