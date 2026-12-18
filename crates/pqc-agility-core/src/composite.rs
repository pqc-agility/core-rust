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
//! valid only if both components verify. Stored keys are the components' keys concatenated in the
//! same order (ML-DSA seed || Ed25519 seed; ML-DSA public key || Ed25519 public key); in memory
//! the private key is one [`KeyHandle`] holding both component handles.
//!
//! The composite is assembled in the core rather than inside a provider, so its components may come
//! from different providers (for example, ML-DSA from a validated module and Ed25519 from another).
//!
//! This implementation is checked by round trips and component-stripping tests; checking it against
//! the RFC's published test vectors is a pending task.

use zeroize::Zeroizing;

use crate::hybrid::CORE_PROVIDER;
use crate::provider::{CryptoProvider, GeneratedKey, KeyHandle, ProviderError, ProviderResult};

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

struct CompositePrivateKey {
    pq: KeyHandle,
    classical: KeyHandle,
}

fn parts(key: &KeyHandle) -> ProviderResult<&CompositePrivateKey> {
    key.material_for::<CompositePrivateKey>(CORE_PROVIDER, MLDSA65_ED25519_SHA512)
}

/// Builds the message representative `M'` for an application context `ctx` (at most 255 bytes).
pub fn message_representative(
    pq: &dyn CryptoProvider,
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| ProviderError::InvalidInput("composite context longer than 255 bytes"))?;
    let ph = pq.digest("SHA-512", message)?;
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
) -> ProviderResult<GeneratedKey> {
    let m = pq.generate_key(PQ_COMPONENT)?;
    let e = classical.generate_key(CLASSICAL_COMPONENT)?;
    let mut public = m.public;
    public.extend_from_slice(&e.public);
    let handle = KeyHandle::new(
        MLDSA65_ED25519_SHA512,
        CORE_PROVIDER,
        CompositePrivateKey {
            pq: m.handle,
            classical: e.handle,
        },
    );
    Ok(GeneratedKey { handle, public })
}

/// Imports a stored composite private key (ML-DSA-65 seed || Ed25519 seed).
pub fn import(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    material: &[u8],
) -> ProviderResult<KeyHandle> {
    if material.len() <= MLDSA65_SEED {
        return Err(ProviderError::InvalidInput("composite private key length"));
    }
    let (m, e) = material.split_at(MLDSA65_SEED);
    let key = CompositePrivateKey {
        pq: pq.import_key(PQ_COMPONENT, m)?,
        classical: classical.import_key(CLASSICAL_COMPONENT, e)?,
    };
    Ok(KeyHandle::new(MLDSA65_ED25519_SHA512, CORE_PROVIDER, key))
}

/// Exports a composite private key for storage in the secrets store (provisioning only).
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

/// Signs `message` (the canonical signed input) with the application context `ctx` (empty in this specification).
pub fn sign(
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    private_key: &KeyHandle,
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    let k = parts(private_key)?;
    let m_prime = message_representative(pq, message, ctx)?;
    let mut sig = pq.sign(PQ_COMPONENT, &k.pq, &m_prime, LABEL)?;
    sig.extend_from_slice(&classical.sign(CLASSICAL_COMPONENT, &k.classical, &m_prime, &[])?);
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
