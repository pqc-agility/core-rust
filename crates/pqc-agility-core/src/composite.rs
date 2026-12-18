//! Composite ML-DSA signatures per RFC 10073 (Blueprint Section 9.2), currently `MLDSA65-Ed25519-SHA512`.
//!
//! For a message `M` and an (empty) application context `ctx`:
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || PH(M)
//! Prefix = "CompositeAlgorithmSignatures2025"   Label = "COMPSIG-MLDSA65-Ed25519-SHA512"   PH = SHA-512
//! ```
//!
//! The ML-DSA component signs `M'` with `Label` as its own context string; Ed25519 signs `M'`.
//! The composite signature is the ML-DSA signature followed by the Ed25519 signature, and it is
//! valid only if both components verify. Keys are the components' keys concatenated in the same
//! order (ML-DSA seed || Ed25519 seed; ML-DSA public key || Ed25519 public key).
//!
//! This implementation is checked by round trips and component-stripping tests; checking it against
//! the RFC's published test vectors is a pending task.

use zeroize::Zeroizing;

use crate::provider::{CryptoProvider, KeyPair, ProviderError, ProviderResult};

/// Registry name of the composite algorithm.
pub const MLDSA65_ED25519_SHA512: &str = "MLDSA65-Ed25519-SHA512";
/// RFC 10073 prefix.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label of this combination.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Post-quantum component.
pub const PQ_COMPONENT: &str = "ML-DSA-65";
/// Classical component.
pub const CLASSICAL_COMPONENT: &str = "Ed25519";

const MLDSA65_SEED: usize = 32;
const MLDSA65_PUBLIC: usize = 1952;
const MLDSA65_SIGNATURE: usize = 3309;

/// Builds the message representative `M'` for an application context `ctx` (at most 255 bytes).
pub fn message_representative(
    pq: &dyn CryptoProvider,
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| ProviderError::InvalidInput("composite context longer than 255 bytes"))?;
    let ph = pq.hash("SHA-512", message)?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + ph.len());
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&ph);
    Ok(m)
}

/// Generates a composite key pair.
pub fn generate(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
) -> ProviderResult<KeyPair> {
    let m = pq.signature_generate(PQ_COMPONENT)?;
    let e = classical.signature_generate(CLASSICAL_COMPONENT)?;
    let mut public = m.public;
    public.extend_from_slice(&e.public);
    let mut private = Zeroizing::new(Vec::with_capacity(m.private.len() + e.private.len()));
    private.extend_from_slice(&m.private);
    private.extend_from_slice(&e.private);
    Ok(KeyPair { public, private })
}

/// Signs `message` (the canonical signed input) with the application context `ctx` (empty in this specification).
pub fn sign(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    private_key: &[u8],
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    if private_key.len() <= MLDSA65_SEED {
        return Err(ProviderError::InvalidInput("composite private key length"));
    }
    let (m_sk, e_sk) = private_key.split_at(MLDSA65_SEED);
    let m_prime = message_representative(pq, message, ctx)?;
    let mut sig = pq.sign(PQ_COMPONENT, m_sk, &m_prime, LABEL)?;
    sig.extend_from_slice(&classical.sign(CLASSICAL_COMPONENT, e_sk, &m_prime, &[])?);
    Ok(sig)
}

/// Verifies a composite signature; both components must verify.
pub fn verify(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> ProviderResult<bool> {
    if public_key.len() <= MLDSA65_PUBLIC || signature.len() <= MLDSA65_SIGNATURE {
        return Ok(false);
    }
    let (m_pk, e_pk) = public_key.split_at(MLDSA65_PUBLIC);
    let (m_sig, e_sig) = signature.split_at(MLDSA65_SIGNATURE);
    let m_prime = message_representative(pq, message, ctx)?;
    let pq_ok = pq.verify(PQ_COMPONENT, m_pk, &m_prime, m_sig, LABEL)?;
    let classical_ok = classical.verify(CLASSICAL_COMPONENT, e_pk, &m_prime, e_sig, &[])?;
    Ok(pq_ok && classical_ok)
}
