//! Post-quantum hybrid key encapsulation `X25519MLKEM768` (Blueprint Section 9.2; NIST IR 8547
//! Section 3.2.1).
//!
//! Composed from any providers' `ML-KEM-768` and `X25519` components:
//!
//! * public key  = ML-KEM-768 encapsulation key (1,184 bytes) || X25519 public key (32 bytes)
//! * private key = ML-KEM-768 decapsulation key || X25519 private scalar (32 bytes) when stored
//!   in the secrets store; in memory, one [`KeyHandle`] holding both component handles
//! * ciphertext  = ML-KEM-768 ciphertext (1,088 bytes) || X25519 ephemeral public key (32 bytes)
//! * shared secret `Z'` = `Z_MLKEM || Z_X25519` (64 bytes), always passed through `KEM_DEK:v1`
//!   ([`crate::kem_dek::derive_dek_handle`]), which binds the ciphertext and the recipient public key.
//!
//! Both parts of `Z'` are placed in the post-quantum provider, so the key derivation runs there.
//! When the classical component comes from another provider, its shared secret is moved with
//! [`move_secret`]; SP 800-56C Rev. 2 allows such an auxiliary secret to come from outside the
//! validated boundary.

use zeroize::Zeroizing;

use crate::provider::{
    CryptoProvider, GeneratedKey, KeyHandle, ProviderError, ProviderResult, move_secret,
};

/// Registry name of the post-quantum hybrid KEM.
pub const X25519_MLKEM768: &str = "X25519MLKEM768";
/// Post-quantum component (first in the fixed order).
pub const PQ_COMPONENT: &str = "ML-KEM-768";
/// Classical component (second in the fixed order).
pub const CLASSICAL_COMPONENT: &str = "X25519";
/// Owner name of key handles composed in the core.
pub const CORE_PROVIDER: &str = "pqc-agility-core";

const MLKEM768_PUBLIC: usize = 1184;
const MLKEM768_CIPHERTEXT: usize = 1088;
const X25519_LEN: usize = 32;

/// Private key of the post-quantum hybrid: one handle per component.
struct HybridPrivateKey {
    pq: KeyHandle,
    classical: KeyHandle,
}

/// Names of the providers holding the post-quantum and classical private-key components.
/// Private-key operations must use these providers; public-key operations may use any.
pub fn component_providers(key: &KeyHandle) -> ProviderResult<(&'static str, &'static str)> {
    let k = parts(key)?;
    Ok((k.pq.provider(), k.classical.provider()))
}

fn parts(key: &KeyHandle) -> ProviderResult<&HybridPrivateKey> {
    key.material_for::<HybridPrivateKey>(CORE_PROVIDER, X25519_MLKEM768)
}

/// The post-quantum hybrid shared secret `Z'`, both parts held by the post-quantum provider.
#[derive(Debug)]
pub struct HybridSecret {
    z_mlkem: KeyHandle,
    z_x25519: KeyHandle,
}

impl HybridSecret {
    /// The input keying material in its fixed order, for [`crate::kem_dek::derive_dek_handle`].
    pub fn ikm(&self) -> [&KeyHandle; 2] {
        [&self.z_mlkem, &self.z_x25519]
    }
}

/// Result of a post-quantum hybrid encapsulation.
#[derive(Debug)]
pub struct HybridEncapsulation {
    /// ML-KEM-768 ciphertext || X25519 ephemeral public key (1,120 bytes).
    pub ciphertext: Vec<u8>,
    /// `Z'`.
    pub shared_secret: HybridSecret,
}

/// Generates a post-quantum hybrid key pair. `pq` and `classical` may be the same provider.
pub fn generate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
) -> ProviderResult<GeneratedKey> {
    let m = pq.generate_key(PQ_COMPONENT)?;
    let x = classical.generate_key(CLASSICAL_COMPONENT)?;
    let mut public = m.public;
    public.extend_from_slice(&x.public);
    let handle = KeyHandle::new(
        X25519_MLKEM768,
        CORE_PROVIDER,
        HybridPrivateKey {
            pq: m.handle,
            classical: x.handle,
        },
    );
    Ok(GeneratedKey { handle, public })
}

/// Imports a stored post-quantum hybrid private key (ML-KEM-768 decapsulation key || X25519
/// scalar).
pub fn import(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    material: &[u8],
) -> ProviderResult<KeyHandle> {
    if material.len() <= X25519_LEN {
        return Err(ProviderError::InvalidInput("hybrid private key length"));
    }
    let (m, x) = material
        .split_at_checked(material.len().saturating_sub(X25519_LEN))
        .ok_or(ProviderError::InvalidInput("hybrid private key length"))?;
    let key = HybridPrivateKey {
        pq: pq.import_key(PQ_COMPONENT, m)?,
        classical: classical.import_key(CLASSICAL_COMPONENT, x)?,
    };
    Ok(KeyHandle::new(X25519_MLKEM768, CORE_PROVIDER, key))
}

/// Exports a post-quantum hybrid private key for storage in the secrets store (provisioning only).
pub fn export(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    key: &KeyHandle,
) -> ProviderResult<Zeroizing<Vec<u8>>> {
    let k = parts(key)?;
    let mut out = pq.export_key(&k.pq)?;
    out.extend_from_slice(&classical.export_key(&k.classical)?);
    Ok(out)
}

/// Encapsulates to a post-quantum hybrid public key.
pub fn encapsulate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    public_key: &[u8],
) -> ProviderResult<HybridEncapsulation> {
    if public_key.len() != MLKEM768_PUBLIC + X25519_LEN {
        return Err(ProviderError::InvalidInput("hybrid public key length"));
    }
    let (m_pk, x_pk) = public_key
        .split_at_checked(MLKEM768_PUBLIC)
        .ok_or(ProviderError::InvalidInput("hybrid public key length"))?;
    let m = pq.kem_encapsulate(PQ_COMPONENT, m_pk)?;
    let x = classical.kem_encapsulate(CLASSICAL_COMPONENT, x_pk)?;
    let mut ciphertext = m.ciphertext;
    ciphertext.extend_from_slice(&x.ciphertext);
    let z_x25519 = move_secret(classical, pq, x.shared_secret)?;
    Ok(HybridEncapsulation {
        ciphertext,
        shared_secret: HybridSecret {
            z_mlkem: m.shared_secret,
            z_x25519,
        },
    })
}

/// Decapsulates a post-quantum hybrid ciphertext. Failure of either component fails the whole
/// operation.
pub fn decapsulate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    private_key: &KeyHandle,
    ciphertext: &[u8],
) -> ProviderResult<HybridSecret> {
    if ciphertext.len() != MLKEM768_CIPHERTEXT + X25519_LEN {
        return Err(ProviderError::InvalidInput("hybrid ciphertext length"));
    }
    let k = parts(private_key)?;
    let (m_ct, x_ct) = ciphertext
        .split_at_checked(MLKEM768_CIPHERTEXT)
        .ok_or(ProviderError::InvalidInput("hybrid ciphertext length"))?;
    let z_mlkem = pq.kem_decapsulate(PQ_COMPONENT, &k.pq, m_ct)?;
    let zx = classical.kem_decapsulate(CLASSICAL_COMPONENT, &k.classical, x_ct)?;
    let z_x25519 = move_secret(classical, pq, zx)?;
    Ok(HybridSecret { z_mlkem, z_x25519 })
}
