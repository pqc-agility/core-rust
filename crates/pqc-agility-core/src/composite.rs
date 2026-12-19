//! Composite ML-DSA signatures per RFC 10073 (Blueprint Section 9.2).
//!
//! For a message `M` and an (empty) application context `ctx`:
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || PH(M)       Prefix = "CompositeAlgorithmSignatures2025"
//! ```
//!
//! The ML-DSA component signs `M'` with `Label` as its own context string; the classical component
//! signs `M'` (ECDSA P-384 with SHA-384; Ed25519 and Ed448 in their pure form). The composite
//! signature is the ML-DSA signature followed by the classical signature, and it is valid only if
//! both components verify.
//!
//! | Algorithm | ML-DSA | Classical | `PH` |
//! | :--- | :--- | :--- | :--- |
//! | `MLDSA65-Ed25519-SHA512` | ML-DSA-65 | Ed25519 | SHA-512 |
//! | `MLDSA87-ECDSA-P384-SHA512` | ML-DSA-87 | ECDSA P-384 (DER signature) | SHA-512 |
//! | `MLDSA87-Ed448-SHAKE256` | ML-DSA-87 | Ed448 | SHAKE256, 64-byte output |
//!
//! Stored private keys are the 32-byte ML-DSA seed followed by the classical private key (32-byte
//! Ed25519 seed, 64-byte DER `ECPrivateKey` for P-384, or 57-byte Ed448 seed); public keys are the ML-DSA public
//! key followed by the classical public key (32 bytes, 97-byte uncompressed SEC1 point, or
//! 57 bytes). In memory the private key is one [`KeyHandle`] holding both component handles.
//!
//! The composite is assembled in the core rather than inside a provider, so its components may come
//! from different providers (for example, ML-DSA from a validated module and ECDSA from another).
//! `PH` is computed by the first of the two providers that supports it.
//!
//! This implementation is checked by round trips, component-stripping tests, and cross-provider
//! tests, and against the RFC's published test vectors (`tests/rfc10073.rs` in the RustCrypto
//! provider crate).

use zeroize::Zeroizing;

use crate::hybrid::CORE_PROVIDER;
use crate::provider::{CryptoProvider, GeneratedKey, KeyHandle, ProviderError, ProviderResult};

/// RFC 10073 prefix.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// `MLDSA65-Ed25519-SHA512`.
pub const MLDSA65_ED25519_SHA512: &str = "MLDSA65-Ed25519-SHA512";
/// `MLDSA87-ECDSA-P384-SHA512`.
pub const MLDSA87_ECDSA_P384_SHA512: &str = "MLDSA87-ECDSA-P384-SHA512";
/// `MLDSA87-Ed448-SHAKE256`.
pub const MLDSA87_ED448_SHAKE256: &str = "MLDSA87-Ed448-SHAKE256";

/// Hash-algorithm name of SHAKE256 with a 64-byte output, used as `PH` for the Ed448 composite.
pub const SHAKE256_512: &str = "SHAKE256-512";

/// Parameters of one composite combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Combination {
    /// Registry name.
    pub name: &'static str,
    /// RFC 10073 label (the ML-DSA context string).
    pub label: &'static [u8],
    /// Post-quantum component.
    pub pq: &'static str,
    /// Classical component.
    pub classical: &'static str,
    /// Pre-hash.
    pub ph: &'static str,
    /// ML-DSA public key length.
    pub pq_public_len: usize,
    /// ML-DSA signature length.
    pub pq_signature_len: usize,
}

/// ML-DSA seed length (both parameter sets).
pub const MLDSA_SEED_LEN: usize = 32;

/// The supported combinations.
pub const COMBINATIONS: &[Combination] = &[
    Combination {
        name: MLDSA65_ED25519_SHA512,
        label: b"COMPSIG-MLDSA65-Ed25519-SHA512",
        pq: "ML-DSA-65",
        classical: "Ed25519",
        ph: "SHA-512",
        pq_public_len: 1952,
        pq_signature_len: 3309,
    },
    Combination {
        name: MLDSA87_ECDSA_P384_SHA512,
        label: b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        pq: "ML-DSA-87",
        classical: "ECDSA-P384",
        ph: "SHA-512",
        pq_public_len: 2592,
        pq_signature_len: 4627,
    },
    Combination {
        name: MLDSA87_ED448_SHAKE256,
        label: b"COMPSIG-MLDSA87-Ed448-SHAKE256",
        pq: "ML-DSA-87",
        classical: "Ed448",
        ph: SHAKE256_512,
        pq_public_len: 2592,
        pq_signature_len: 4627,
    },
];

/// Looks up a combination by registry name.
pub fn combination(algorithm: &str) -> Option<&'static Combination> {
    COMBINATIONS.iter().find(|c| c.name == algorithm)
}

fn lookup(algorithm: &str) -> ProviderResult<&'static Combination> {
    combination(algorithm).ok_or_else(|| ProviderError::Unsupported(algorithm.to_owned()))
}

struct CompositePrivateKey {
    pq: KeyHandle,
    classical: KeyHandle,
}

/// Names of the providers holding the ML-DSA and classical private-key components. Signing must
/// use these providers; verification may use any provider that supports the components.
pub fn component_providers(
    algorithm: &str,
    key: &KeyHandle,
) -> ProviderResult<(&'static str, &'static str)> {
    let c = lookup(algorithm)?;
    let k = parts(c, key)?;
    Ok((k.pq.provider(), k.classical.provider()))
}

fn parts<'a>(c: &Combination, key: &'a KeyHandle) -> ProviderResult<&'a CompositePrivateKey> {
    key.material_for::<CompositePrivateKey>(CORE_PROVIDER, c.name)
}

/// Builds the message representative `M'` for an application context `ctx` (at most 255 bytes).
pub fn message_representative(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    let c = lookup(algorithm)?;
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| ProviderError::InvalidInput("composite context longer than 255 bytes"))?;
    let hasher = if pq.supports(c.ph) { pq } else { classical };
    let ph = hasher.digest(c.ph, message)?;
    let mut m = Vec::new();
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(c.label);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&ph);
    Ok(m)
}

/// Generates a composite key pair.
pub fn generate(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
) -> ProviderResult<GeneratedKey> {
    let c = lookup(algorithm)?;
    let m = pq.generate_key(c.pq)?;
    let e = classical.generate_key(c.classical)?;
    let mut public = m.public;
    public.extend_from_slice(&e.public);
    let handle = KeyHandle::new(
        c.name,
        CORE_PROVIDER,
        CompositePrivateKey {
            pq: m.handle,
            classical: e.handle,
        },
    );
    Ok(GeneratedKey { handle, public })
}

/// Imports a stored composite private key (ML-DSA seed || classical private key).
pub fn import(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    material: &[u8],
) -> ProviderResult<KeyHandle> {
    let c = lookup(algorithm)?;
    if material.len() <= MLDSA_SEED_LEN {
        return Err(ProviderError::InvalidInput("composite private key length"));
    }
    let (m, e) = material
        .split_at_checked(MLDSA_SEED_LEN)
        .ok_or(ProviderError::InvalidInput("composite private key length"))?;
    let key = CompositePrivateKey {
        pq: pq.import_key(c.pq, m)?,
        classical: classical.import_key(c.classical, e)?,
    };
    Ok(KeyHandle::new(c.name, CORE_PROVIDER, key))
}

/// Exports a composite private key for storage in the secrets store (provisioning only).
pub fn export(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    key: &KeyHandle,
) -> ProviderResult<Zeroizing<Vec<u8>>> {
    let c = lookup(algorithm)?;
    let k = parts(c, key)?;
    let mut out = pq.export_key(&k.pq)?;
    out.extend_from_slice(&classical.export_key(&k.classical)?);
    Ok(out)
}

/// Signs `message` (the canonical signed input) with the application context `ctx` (empty in this specification).
pub fn sign(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    private_key: &KeyHandle,
    message: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    let c = lookup(algorithm)?;
    let k = parts(c, private_key)?;
    let m_prime = message_representative(algorithm, pq, classical, message, ctx)?;
    let mut sig = pq.sign(c.pq, &k.pq, &m_prime, c.label)?;
    sig.extend_from_slice(&classical.sign(c.classical, &k.classical, &m_prime, &[])?);
    Ok(sig)
}

/// Verifies a composite signature; both components must verify.
pub fn verify(
    algorithm: &str,
    pq: &dyn CryptoProvider,
    classical: &dyn CryptoProvider,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> ProviderResult<bool> {
    let c = lookup(algorithm)?;
    if public_key.len() <= c.pq_public_len || signature.len() <= c.pq_signature_len {
        return Ok(false);
    }
    let (Some((m_pk, e_pk)), Some((m_sig, e_sig))) = (
        public_key.split_at_checked(c.pq_public_len),
        signature.split_at_checked(c.pq_signature_len),
    ) else {
        return Ok(false);
    };
    let m_prime = message_representative(algorithm, pq, classical, message, ctx)?;
    let pq_ok = pq.verify(c.pq, m_pk, &m_prime, m_sig, c.label)?;
    let classical_ok = classical.verify(c.classical, e_pk, &m_prime, e_sig, &[])?;
    Ok(pq_ok && classical_ok)
}
