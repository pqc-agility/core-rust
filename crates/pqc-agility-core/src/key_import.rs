//! Importing stored key material into the providers the chain selects (Section 9.2 stored
//! formats), shared by the engine's resolver and by hosts that resolve keys themselves (the C
//! ABI's sans-I/O form).

use crate::chain::{ProviderChain, Resolution};
use crate::crypto_core::{CoreResult, CryptoError, Reason};
use crate::provider::KeyHandle;
use crate::{composite, hybrid};

/// Imports a secret or private key in its stored format. Post-quantum hybrid (`X25519MLKEM768`) and
/// composite keys are assembled from their components' providers. When `public_key` is given,
/// a single-algorithm private key must match it (SHA-256 fingerprint), so a substituted key in the
/// secrets store is refused before use.
pub fn import_key_material(
    chain: &ProviderChain,
    algorithm: &str,
    material: &[u8],
    public_key: Option<&[u8]>,
) -> CoreResult<KeyHandle> {
    let provider_at = |i: usize| {
        chain
            .provider(i)
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))
    };
    let handle = match chain.resolve(algorithm)? {
        Resolution::Direct(i) => provider_at(i)?.import_key(algorithm, material)?,
        Resolution::Composed { pq, classical } => {
            let (pq, classical) = (provider_at(pq)?, provider_at(classical)?);
            if algorithm == hybrid::X25519_MLKEM768 {
                hybrid::import(pq, classical, material)?
            } else {
                composite::import(algorithm, pq, classical, material)?
            }
        }
    };
    // Fingerprint check for single-algorithm private keys (hybrid and composite handles hold
    // their components' fingerprints internally).
    if let (Some(pk), Some(fp)) = (public_key, handle.fingerprint()) {
        let p = chain
            .by_name(handle.provider())
            .ok_or(CryptoError::new(Reason::ProviderUnavailable))?;
        let expected: String = p
            .digest("SHA-256", pk)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if expected != fp {
            return Err(CryptoError::new(Reason::FingerprintMismatch));
        }
    }
    Ok(handle)
}
