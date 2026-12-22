//! `KEM_DEK:v1` data-key derivation (Blueprint Section 9.2).
//!
//! The KEM shared secret is never used directly as an encryption key. The 32-byte data key is
//! derived with HKDF-SHA-256 (RFC 5869; an approved two-step KDF under NIST SP 800-56C):
//!
//! * input keying material: the ML-KEM shared secret, or for post-quantum hybrid `X25519MLKEM768`,
//!   `Z_MLKEM || Z_X25519` in that fixed order;
//! * salt: empty;
//! * info: the canonical encoding of `KEM_DEK:v1`, `org_id`, `key_label`, `key_version`,
//!   `kem_algorithm` (registry `algorithm_name`), `SHA-256(recipient public key)`, `kem_ciphertext`.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{Field, canonical};
use crate::error::Error;
use crate::ids::validate_key_label;

/// Inputs bound into the derivation's `info`.
#[derive(Debug, Clone, Copy)]
pub struct KemDekContext<'a> {
    /// Tenant identifier of the recipient key; `None` for application-scope keys.
    pub org_id: Option<&'a str>,
    /// Recipient key label.
    pub key_label: &'a str,
    /// Recipient key version.
    pub key_version: u32,
    /// Registry `algorithm_name` of the KEM, e.g., `ML-KEM-768`.
    pub kem_algorithm: &'a str,
    /// The recipient's public (encapsulation) key.
    pub recipient_public_key: &'a [u8],
    /// The KEM ciphertext produced by encapsulation.
    pub kem_ciphertext: &'a [u8],
}

impl KemDekContext<'_> {
    /// Builds the canonical HKDF `info`.
    pub fn info(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key_label)?;
        let pk_hash = Sha256::digest(self.recipient_public_key);
        canonical(&[
            Field::Utf8("KEM_DEK:v1"),
            Field::opt_uuid(self.org_id),
            Field::Utf8(self.key_label),
            Field::U32(self.key_version),
            Field::Utf8(self.kem_algorithm),
            Field::Bytes(&pk_hash),
            Field::Bytes(self.kem_ciphertext),
        ])
    }
}

/// Derives the 32-byte data key from a KEM shared secret. The result is zeroized when dropped.
pub fn derive_dek(
    shared_secret: &[u8],
    ctx: &KemDekContext<'_>,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    derive_dek_with_info(shared_secret, &ctx.info()?)
}

/// Derives the data key from a shared secret and a prebuilt canonical `info`.
pub fn derive_dek_with_info(
    shared_secret: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| Error::OutOfRange("HKDF output length"))?;
    Ok(okm)
}

/// Derives the data key through a provider. The key never leaves the provider: it is returned as
/// a handle bound to `data_algorithm` (e.g., `AES-256-CTR`). `ikm` holds the shared-secret parts
/// in their fixed order (one for pure ML-KEM; `Z_MLKEM`, `Z_X25519` for the post-quantum hybrid).
pub fn derive_dek_handle(
    provider: &dyn crate::provider::CryptoProvider,
    ikm: &[&crate::provider::KeyHandle],
    ctx: &KemDekContext<'_>,
    data_algorithm: &str,
) -> crate::provider::ProviderResult<crate::provider::KeyHandle> {
    let info = ctx
        .info()
        .map_err(|_| crate::provider::ProviderError::InvalidInput("KEM_DEK context"))?;
    provider.hkdf("HKDF-SHA-256", ikm, &[], &info, data_algorithm, 32)
}
