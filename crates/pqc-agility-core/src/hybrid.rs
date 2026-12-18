//! Hybrid key encapsulation `X25519MLKEM768` (Blueprint Section 9.2; NIST IR 8547 Section 3.2.1).
//!
//! Composed from any providers' `ML-KEM-768` and `X25519` components:
//!
//! * public key  = ML-KEM-768 encapsulation key (1,184 bytes) || X25519 public key (32 bytes)
//! * private key = ML-KEM-768 decapsulation key || X25519 private scalar (32 bytes)
//! * ciphertext  = ML-KEM-768 ciphertext (1,088 bytes) || X25519 ephemeral public key (32 bytes)
//! * shared secret `Z'` = `Z_MLKEM || Z_X25519` (64 bytes), always passed through `KEM_DEK:v1`
//!   ([`crate::kem_dek`]), which binds the ciphertext and the recipient public key.

use zeroize::Zeroizing;

use crate::provider::{CryptoProvider, Encapsulation, KeyPair, ProviderError, ProviderResult};

/// Registry name of the hybrid KEM.
pub const X25519_MLKEM768: &str = "X25519MLKEM768";
/// Post-quantum component (first in the fixed order).
pub const PQ_COMPONENT: &str = "ML-KEM-768";
/// Classical component (second in the fixed order).
pub const CLASSICAL_COMPONENT: &str = "X25519";

const MLKEM768_PUBLIC: usize = 1184;
const MLKEM768_CIPHERTEXT: usize = 1088;
const X25519_LEN: usize = 32;

/// Generates a hybrid key pair. `pq` and `classical` may be the same provider.
pub fn generate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
) -> ProviderResult<KeyPair> {
    let m = pq.kem_generate(PQ_COMPONENT)?;
    let x = classical.kem_generate(CLASSICAL_COMPONENT)?;
    let mut public = m.public;
    public.extend_from_slice(&x.public);
    let mut private = Zeroizing::new(Vec::with_capacity(m.private.len() + x.private.len()));
    private.extend_from_slice(&m.private);
    private.extend_from_slice(&x.private);
    Ok(KeyPair { public, private })
}

/// Encapsulates to a hybrid public key.
pub fn encapsulate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    public_key: &[u8],
) -> ProviderResult<Encapsulation> {
    if public_key.len() != MLKEM768_PUBLIC + X25519_LEN {
        return Err(ProviderError::InvalidInput("hybrid public key length"));
    }
    let (m_pk, x_pk) = public_key.split_at(MLKEM768_PUBLIC);
    let m = pq.kem_encapsulate(PQ_COMPONENT, m_pk)?;
    let x = classical.kem_encapsulate(CLASSICAL_COMPONENT, x_pk)?;
    let mut ciphertext = m.ciphertext;
    ciphertext.extend_from_slice(&x.ciphertext);
    let mut shared_secret = Zeroizing::new(Vec::with_capacity(64));
    shared_secret.extend_from_slice(&m.shared_secret);
    shared_secret.extend_from_slice(&x.shared_secret);
    Ok(Encapsulation {
        ciphertext,
        shared_secret,
    })
}

/// Decapsulates a hybrid ciphertext. Failure of either component fails the whole operation.
pub fn decapsulate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    private_key: &[u8],
    ciphertext: &[u8],
) -> ProviderResult<Zeroizing<Vec<u8>>> {
    if ciphertext.len() != MLKEM768_CIPHERTEXT + X25519_LEN || private_key.len() <= X25519_LEN {
        return Err(ProviderError::InvalidInput(
            "hybrid ciphertext or private key length",
        ));
    }
    let (m_sk, x_sk) = private_key.split_at(private_key.len() - X25519_LEN);
    let (m_ct, x_ct) = ciphertext.split_at(MLKEM768_CIPHERTEXT);
    let zm = pq.kem_decapsulate(PQ_COMPONENT, m_sk, m_ct)?;
    let zx = classical.kem_decapsulate(CLASSICAL_COMPONENT, x_sk, x_ct)?;
    let mut z = Zeroizing::new(Vec::with_capacity(64));
    z.extend_from_slice(&zm);
    z.extend_from_slice(&zx);
    Ok(z)
}
