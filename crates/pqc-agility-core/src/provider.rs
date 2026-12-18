//! Cryptographic provider port (interface contracts, Section 4.2; Blueprint Sections 6.1–6.4).
//!
//! A provider is one backend—a native runtime library, the Rust core with a particular crypto
//! library, or a FIPS-validated module. Algorithms are named by their registry `algorithm_name`
//! (for example `AES-256-CTR`, `ML-KEM-768`, `ML-DSA-65`), never by provider-specific identifiers.
//!
//! Secret outputs are returned in [`Zeroizing`] buffers so that they are wiped when dropped.
//! Errors are deliberately coarse; callers surface one uniform error (Section 9.6).

use std::fmt;

use zeroize::Zeroizing;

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
    /// Provider name, e.g., `aws-lc-rs`.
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

/// A generated key pair. The private key is wiped when dropped.
pub struct KeyPair {
    /// Public key bytes.
    pub public: Vec<u8>,
    /// Private key bytes (an ML-DSA or Ed25519 seed, an ML-KEM decapsulation key, or an X25519 scalar).
    pub private: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

/// Result of a key encapsulation. The shared secret is wiped when dropped.
pub struct Encapsulation {
    /// KEM ciphertext (for X25519, the ephemeral public key).
    pub ciphertext: Vec<u8>,
    /// Shared secret.
    pub shared_secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Encapsulation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encapsulation")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Provider errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider does not implement the algorithm.
    Unsupported(String),
    /// The algorithm is implemented but not inside a validated module, and one is required.
    NotValidated(String),
    /// A key, IV, or ciphertext had the wrong length or format.
    InvalidInput(&'static str),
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

    /// Fills `out` with cryptographically secure random bytes.
    fn random(&self, out: &mut [u8]) -> ProviderResult<()>;

    /// Applies a stream cipher (e.g., `AES-256-CTR`) in place. Encryption and decryption are the same operation.
    fn apply_cipher(
        &self,
        algorithm: &str,
        key: &[u8],
        iv: &[u8],
        data: &mut [u8],
    ) -> ProviderResult<()>;

    /// Computes a MAC (e.g., `HMAC-SHA512`).
    fn mac(&self, algorithm: &str, key: &[u8], data: &[u8]) -> ProviderResult<Vec<u8>>;

    /// Verifies a MAC in constant time.
    fn mac_verify(
        &self,
        algorithm: &str,
        key: &[u8],
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool>;

    /// Computes a hash (e.g., `SHA-512`).
    fn hash(&self, algorithm: &str, data: &[u8]) -> ProviderResult<Vec<u8>>;

    /// HKDF extract-and-expand (e.g., `HKDF-SHA-256`); an empty salt means a zero-filled salt.
    fn hkdf(
        &self,
        algorithm: &str,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        length: usize,
    ) -> ProviderResult<Zeroizing<Vec<u8>>>;

    /// Wraps a key (e.g., `AES-256-KW`).
    fn wrap_key(&self, algorithm: &str, kek: &[u8], key: &[u8]) -> ProviderResult<Vec<u8>>;

    /// Unwraps a key (e.g., `AES-256-KW`).
    fn unwrap_key(
        &self,
        algorithm: &str,
        kek: &[u8],
        wrapped: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>>;

    /// Generates a KEM key pair (`ML-KEM-768`, `ML-KEM-1024`, or the `X25519` hybrid component).
    fn kem_generate(&self, algorithm: &str) -> ProviderResult<KeyPair>;

    /// Encapsulates to a public key.
    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation>;

    /// Decapsulates a ciphertext with a private key.
    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>>;

    /// Generates a signature key pair (`ML-DSA-65`, `ML-DSA-87`, `Ed25519`, ...).
    fn signature_generate(&self, algorithm: &str) -> ProviderResult<KeyPair>;

    /// Signs `message` with an optional context string (empty for every non-composite use).
    fn sign(
        &self,
        algorithm: &str,
        private_key: &[u8],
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
