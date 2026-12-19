//! RustCrypto backend for the PQC Agility provider chain.
//!
//! Pure-Rust implementations, not FIPS-validated: used when the policy profile does not require a
//! validated module (Blueprint Section 6.2), and as the second backend in a chain for algorithms
//! other backends lack.
//!
//! Supported (registry `algorithm_name`): `AES-256-CTR`, `XCHACHA20`, `HMAC-SHA256/384/512`,
//! `KMAC256`, `SHA-256/384/512`, `SHAKE256-512`, `HKDF-SHA-256`, `AES-256-KW`, `ML-KEM-768`,
//! `ML-KEM-1024`, `X25519`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s/192s/256s`, `Ed25519`,
//! `Ed448`, and `ECDSA-P384`.
//!
//! Key formats match the other backends so that stored keys are portable: ML-KEM private keys are
//! FIPS 203 expanded decapsulation keys, ML-DSA private keys are 32-byte seeds, SLH-DSA private
//! keys are the FIPS 205 encoding, ECDSA P-384 private keys are DER `ECPrivateKey` structures as in
//! RFC 10073 (version 1, the 48-byte scalar, the `secp384r1` parameters, no public key) with 97-byte
//! uncompressed public keys, and Ed25519/Ed448 private keys are RFC 8032 seeds.
//!
//! `Ed448` comes from a pre-release crate (`ed448-goldilocks` 0.14 pre-release) and is experimental.
//! `KMAC256` produces 64 bytes with an empty customization string, because domain separation is
//! carried inside the canonical input (Blueprint Section 9.1).

mod kmac;

use aes::Aes256;
use aes_kw::KwAes256;
use chacha20::XChaCha20;
use ctr::Ctr128BE;
use ctr::cipher::{KeyInit, KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams};
use ml_kem::{MlKem768, MlKem1024};
use pqc_agility_core::provider::{
    Backend, CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle,
    ProviderError, ProviderInfo, ProviderResult, SECRET,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use kmac::{kmac256, shake256};

/// Provider name; also the owner name of the key handles this provider creates.
pub const NAME: &str = "rustcrypto";

const SUPPORTED: &[&str] = &[
    "AES-256-CTR",
    "XCHACHA20",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "KMAC256",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHAKE256-512",
    "HKDF-SHA-256",
    "AES-256-KW",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-256s",
    "Ed25519",
    "Ed448",
    "ECDSA-P384",
];

const MIN_HMAC_KEY: usize = 32;

/// DER `ECPrivateKey` for P-384 as used by RFC 10073 (RFC 5915; no `publicKey`):
/// `SEQUENCE { INTEGER 1, OCTET STRING (48 bytes), [0] OID 1.3.132.0.34 }`, always 64 bytes.
const P384_DER_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const P384_DER_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const P384_SCALAR_LEN: usize = 48;

fn p384_from_der(der: &[u8]) -> ProviderResult<p384::ecdsa::SigningKey> {
    let scalar = der
        .strip_prefix(&P384_DER_PREFIX)
        .and_then(|rest| rest.strip_suffix(&P384_DER_SUFFIX))
        .filter(|scalar| scalar.len() == P384_SCALAR_LEN)
        .ok_or(invalid(
            "ECDSA P-384 private key must be a DER ECPrivateKey (RFC 10073)",
        ))?;
    p384::ecdsa::SigningKey::from_slice(scalar).map_err(|_| invalid("ECDSA P-384 private key"))
}

fn p384_to_der(sk: &p384::ecdsa::SigningKey) -> Vec<u8> {
    let mut out = P384_DER_PREFIX.to_vec();
    out.extend_from_slice(&sk.to_bytes());
    out.extend_from_slice(&P384_DER_SUFFIX);
    out
}
const KMAC_OUTPUT: usize = 64;

fn unsupported(algorithm: &str) -> ProviderError {
    ProviderError::Unsupported(algorithm.to_owned())
}

fn invalid(what: &'static str) -> ProviderError {
    ProviderError::InvalidInput(what)
}

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

fn fingerprint(public_key: &[u8]) -> String {
    Sha256::digest(public_key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Key material held inside a [`KeyHandle`]. Private to this crate.
enum Material {
    Secret(Zeroizing<Vec<u8>>),
    MlKem768(Box<ml_kem::DecapsulationKey<MlKem768>>),
    MlKem1024(Box<ml_kem::DecapsulationKey<MlKem1024>>),
    X25519(x25519_dalek::StaticSecret),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
    Slh128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    Slh192s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_192s>>),
    Slh256s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
    Ed25519(ed25519_dalek::SigningKey),
    Ed448(Box<ed448_goldilocks::SigningKey>),
    EcdsaP384(p384::ecdsa::SigningKey),
}

/// ML-KEM helpers per parameter set (`ml-kem` keeps its parameter trait private).
macro_rules! mlkem_ops {
    ($module:ident, $params:ty) => {
        mod $module {
            use super::*;

            type Dk = ml_kem::DecapsulationKey<$params>;

            /// FIPS 203 expanded decapsulation key (the portable stored form).
            #[allow(deprecated)]
            pub(crate) fn expanded(dk: &Dk) -> Vec<u8> {
                use ml_kem::ExpandedKeyEncoding;
                dk.to_expanded_bytes().to_vec()
            }

            /// Imports an expanded key; runs the FIPS 203 Section 7.3 hash check.
            #[allow(deprecated)]
            pub(crate) fn from_expanded(bytes: &[u8]) -> ProviderResult<Dk> {
                use ml_kem::ExpandedKeyEncoding;
                let arr = bytes
                    .try_into()
                    .map_err(|_| invalid("ML-KEM decapsulation key length"))?;
                Dk::from_expanded_bytes(arr)
                    .map_err(|_| invalid("ML-KEM decapsulation key hash check"))
            }

            pub(crate) fn from_seed(seed: &[u8]) -> ProviderResult<Dk> {
                let seed: ml_kem::Seed = seed
                    .try_into()
                    .map_err(|_| invalid("ML-KEM seed must be 64 bytes"))?;
                Ok(Dk::from_seed(seed))
            }

            pub(crate) fn public(dk: &Dk) -> Vec<u8> {
                use ml_kem::kem::KeyExport;
                dk.encapsulation_key().to_bytes().to_vec()
            }

            pub(crate) fn encapsulate(
                public_key: &[u8],
            ) -> ProviderResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
                use ml_kem::kem::{Encapsulate, TryKeyInit};
                let ek = ml_kem::EncapsulationKey::<$params>::new_from_slice(public_key)
                    .map_err(|_| invalid("KEM public key"))?;
                let (ct, ss) = ek.encapsulate_with_rng(&mut rng());
                Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
            }

            pub(crate) fn decapsulate(dk: &Dk, ct: &[u8]) -> ProviderResult<Zeroizing<Vec<u8>>> {
                use ml_kem::kem::Decapsulate;
                let ss = dk
                    .decapsulate_slice(ct)
                    .map_err(|_| invalid("KEM ciphertext length"))?;
                Ok(Zeroizing::new(ss.to_vec()))
            }
        }
    };
}

mlkem_ops!(mlkem768, MlKem768);
mlkem_ops!(mlkem1024, MlKem1024);

fn mldsa_sign<P: MlDsaParams>(
    sk: &ml_dsa::SigningKey<P>,
    msg: &[u8],
    ctx: &[u8],
) -> ProviderResult<Vec<u8>> {
    // Hedged signing (FIPS 204 default).
    let sig = sk
        .expanded_key()
        .sign_randomized(msg, ctx, &mut rng())
        .map_err(|_| invalid("ML-DSA context longer than 255 bytes"))?;
    Ok(sig.encode().to_vec())
}

fn mldsa_verify<P: MlDsaParams>(public_key: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(pk) = public_key.try_into() else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk);
    let Ok(enc) = sig.try_into() else {
        return false;
    };
    match ml_dsa::Signature::<P>::decode(enc) {
        Some(s) => vk.verify_with_context(msg, ctx, &s),
        None => false,
    }
}

fn mldsa_from_seed<P: MlDsaParams>(seed: &[u8]) -> ProviderResult<Box<ml_dsa::SigningKey<P>>> {
    let seed: ml_dsa::Seed = seed
        .try_into()
        .map_err(|_| invalid("ML-DSA seed must be 32 bytes"))?;
    Ok(Box::new(ml_dsa::SigningKey::<P>::from_seed(&seed)))
}

fn slh_sign<P: slh_dsa::ParameterSet>(
    sk: &slh_dsa::SigningKey<P>,
    msg: &[u8],
    ctx: &[u8],
    n: usize,
) -> ProviderResult<Vec<u8>> {
    // Hedged signing: fresh randomness of n bytes (FIPS 205, Algorithm 22).
    let mut opt_rand = vec![0u8; n];
    getrandom::fill(&mut opt_rand).map_err(|_| ProviderError::Crypto)?;
    let sig = sk
        .try_sign_with_context(msg, ctx, Some(&opt_rand))
        .map_err(|_| invalid("SLH-DSA context longer than 255 bytes"))?;
    Ok(sig.to_vec())
}

fn slh_verify<P: slh_dsa::ParameterSet>(
    public_key: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(s) = slh_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &s).is_ok()
}

fn public_of(material: &Material) -> Option<Vec<u8>> {
    use ml_dsa::signature::Keypair;
    Some(match material {
        Material::Secret(_) => return None,
        Material::MlKem768(dk) => mlkem768::public(dk),
        Material::MlKem1024(dk) => mlkem1024::public(dk),
        Material::X25519(sk) => x25519_dalek::PublicKey::from(sk).to_bytes().to_vec(),
        Material::MlDsa65(sk) => sk.verifying_key().encode().to_vec(),
        Material::MlDsa87(sk) => sk.verifying_key().encode().to_vec(),
        Material::Slh128s(sk) => sk.verifying_key().to_vec(),
        Material::Slh192s(sk) => sk.verifying_key().to_vec(),
        Material::Slh256s(sk) => sk.verifying_key().to_vec(),
        Material::Ed25519(sk) => sk.verifying_key().to_bytes().to_vec(),
        Material::Ed448(sk) => sk.verifying_key().to_bytes().to_vec(),
        Material::EcdsaP384(sk) => sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
    })
}

fn symmetric_key_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "AES-256-CTR" | "XCHACHA20" | "AES-256-KW" | "HMAC-SHA256" | "KMAC256" => Some(32),
        "HMAC-SHA384" => Some(48),
        "HMAC-SHA512" => Some(64),
        _ => None,
    }
}

fn hmac_run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> ProviderResult<Vec<u8>> {
    let mut m = <M as KeyInit>::new_from_slice(key).map_err(|_| invalid("HMAC key"))?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

fn mac_tag(algorithm: &str, key: &[u8], data: &[u8]) -> ProviderResult<Vec<u8>> {
    Ok(match algorithm {
        "HMAC-SHA256" => hmac_run::<Hmac<Sha256>>(key, data)?,
        "HMAC-SHA384" => hmac_run::<Hmac<Sha384>>(key, data)?,
        "HMAC-SHA512" => hmac_run::<Hmac<Sha512>>(key, data)?,
        "KMAC256" => kmac256(key, data, KMAC_OUTPUT, b"").ok_or(invalid("KMAC256 input length"))?,
        _ => return Err(unsupported(algorithm)),
    })
}

struct Sha2Hash<D: Digest + Send>(D);

impl<D: Digest + Send> IncrementalHash for Sha2Hash<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

struct Shake256Hash(cshake::CShake256);

impl IncrementalHash for Shake256Hash {
    fn update(&mut self, data: &[u8]) {
        cshake::digest::Update::update(&mut self.0, data);
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        use cshake::digest::{ExtendableOutput, XofReader};
        let mut out = vec![0u8; 64];
        self.0.finalize_xof().read(&mut out);
        out
    }
}

/// The RustCrypto provider.
#[derive(Debug, Default)]
pub struct RustCryptoProvider;

impl RustCryptoProvider {
    /// Creates the provider.
    pub fn new() -> Self {
        Self
    }

    fn secret<'a>(&self, key: &'a KeyHandle, algorithm: &str) -> ProviderResult<&'a [u8]> {
        match key.material_for::<Material>(NAME, algorithm)? {
            Material::Secret(s) => Ok(s),
            _ => Err(invalid("key handle is not a symmetric key")),
        }
    }

    fn handle(&self, algorithm: &str, material: Material) -> KeyHandle {
        let public = public_of(&material);
        let handle = KeyHandle::new(algorithm, NAME, material);
        match public {
            Some(pk) => handle.with_fingerprint(fingerprint(&pk)),
            None => handle,
        }
    }

    fn generated(&self, algorithm: &str, material: Material) -> GeneratedKey {
        let public = public_of(&material).unwrap_or_default();
        GeneratedKey {
            handle: self.handle(algorithm, material),
            public,
        }
    }

    fn stream(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        data: &mut [u8],
    ) -> ProviderResult<()> {
        let k = self.secret(key, algorithm)?;
        match algorithm {
            "AES-256-CTR" => {
                let mut c = Ctr128BE::<Aes256>::new_from_slices(k, iv)
                    .map_err(|_| invalid("AES-256-CTR key must be 32 bytes and IV 16 bytes"))?;
                c.apply_keystream(data);
            }
            "XCHACHA20" => {
                let mut c = XChaCha20::new_from_slices(k, iv)
                    .map_err(|_| invalid("XCHACHA20 key must be 32 bytes and nonce 24 bytes"))?;
                c.try_apply_keystream(data)
                    .map_err(|_| invalid("XCHACHA20 message too long"))?;
            }
            _ => return Err(unsupported(algorithm)),
        }
        Ok(())
    }
}

impl CryptoProvider for RustCryptoProvider {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            name: NAME,
            version: "RustCrypto (ml-kem 0.3, ml-dsa 0.1, slh-dsa 0.2)".to_owned(),
            backend: Backend::Core,
            validated_module: false,
            cmvp_certificate: None,
        }
    }

    fn supports(&self, algorithm: &str) -> bool {
        SUPPORTED.contains(&algorithm)
    }

    fn supports_signature_context(&self, algorithm: &str) -> bool {
        matches!(
            algorithm,
            "ML-DSA-65"
                | "ML-DSA-87"
                | "SLH-DSA-SHA2-128s"
                | "SLH-DSA-SHA2-192s"
                | "SLH-DSA-SHA2-256s"
        )
    }

    fn random_bytes(&self, length: usize) -> ProviderResult<Vec<u8>> {
        let mut out = vec![0u8; length];
        getrandom::fill(&mut out).map_err(|_| ProviderError::Crypto)?;
        Ok(out)
    }

    fn generate_key(&self, algorithm: &str) -> ProviderResult<GeneratedKey> {
        if let Some(len) = symmetric_key_len(algorithm) {
            let k = Zeroizing::new(self.random_bytes(len)?);
            return Ok(self.generated(algorithm, Material::Secret(k)));
        }
        let material = match algorithm {
            "ML-KEM-768" => {
                let seed = Zeroizing::new(self.random_bytes(64)?);
                Material::MlKem768(Box::new(mlkem768::from_seed(&seed)?))
            }
            "ML-KEM-1024" => {
                let seed = Zeroizing::new(self.random_bytes(64)?);
                Material::MlKem1024(Box::new(mlkem1024::from_seed(&seed)?))
            }
            "SLH-DSA-SHA2-128s" => {
                Material::Slh128s(Box::new(slh_dsa::SigningKey::new(&mut rng())))
            }
            "SLH-DSA-SHA2-192s" => {
                Material::Slh192s(Box::new(slh_dsa::SigningKey::new(&mut rng())))
            }
            "SLH-DSA-SHA2-256s" => {
                Material::Slh256s(Box::new(slh_dsa::SigningKey::new(&mut rng())))
            }
            "ECDSA-P384" => {
                // A random 48-byte string is a valid scalar except with negligible probability.
                let mut key = None;
                for _ in 0..16 {
                    let candidate = Zeroizing::new(self.random_bytes(48)?);
                    if let Ok(k) = p384::ecdsa::SigningKey::from_slice(&candidate) {
                        key = Some(k);
                        break;
                    }
                }
                Material::EcdsaP384(key.ok_or(ProviderError::Crypto)?)
            }
            "X25519" | "ML-DSA-65" | "ML-DSA-87" | "Ed25519" | "Ed448" => {
                // Seed-based keys: draw the seed and import it.
                let seed = Zeroizing::new(self.random_bytes(if algorithm == "Ed448" {
                    57
                } else {
                    32
                })?);
                let handle = self.import_key(algorithm, &seed)?;
                let public = public_of(handle.material::<Material>().ok_or(ProviderError::Crypto)?)
                    .unwrap_or_default();
                return Ok(GeneratedKey { handle, public });
            }
            _ => return Err(unsupported(algorithm)),
        };
        Ok(self.generated(algorithm, material))
    }

    fn import_key(&self, algorithm: &str, bytes: &[u8]) -> ProviderResult<KeyHandle> {
        let secret = || Material::Secret(Zeroizing::new(bytes.to_vec()));
        let material = match algorithm {
            SECRET if !bytes.is_empty() => secret(),
            "AES-256-CTR" | "XCHACHA20" | "AES-256-KW" | "KMAC256" if bytes.len() == 32 => secret(),
            "HMAC-SHA256" | "HMAC-SHA384" | "HMAC-SHA512" if bytes.len() >= MIN_HMAC_KEY => {
                secret()
            }
            SECRET | "AES-256-CTR" | "XCHACHA20" | "AES-256-KW" | "KMAC256" | "HMAC-SHA256"
            | "HMAC-SHA384" | "HMAC-SHA512" => return Err(invalid("symmetric key length")),
            "ML-KEM-768" => Material::MlKem768(Box::new(mlkem768::from_expanded(bytes)?)),
            "ML-KEM-1024" => Material::MlKem1024(Box::new(mlkem1024::from_expanded(bytes)?)),
            "X25519" => {
                let k: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| invalid("X25519 private key"))?;
                Material::X25519(x25519_dalek::StaticSecret::from(k))
            }
            "ML-DSA-65" => Material::MlDsa65(mldsa_from_seed::<MlDsa65>(bytes)?),
            "ML-DSA-87" => Material::MlDsa87(mldsa_from_seed::<MlDsa87>(bytes)?),
            "SLH-DSA-SHA2-128s" => Material::Slh128s(Box::new(
                slh_dsa::SigningKey::try_from(bytes).map_err(|_| invalid("SLH-DSA private key"))?,
            )),
            "SLH-DSA-SHA2-192s" => Material::Slh192s(Box::new(
                slh_dsa::SigningKey::try_from(bytes).map_err(|_| invalid("SLH-DSA private key"))?,
            )),
            "SLH-DSA-SHA2-256s" => Material::Slh256s(Box::new(
                slh_dsa::SigningKey::try_from(bytes).map_err(|_| invalid("SLH-DSA private key"))?,
            )),
            "Ed25519" => {
                let k: [u8; 32] = bytes.try_into().map_err(|_| invalid("Ed25519 seed"))?;
                Material::Ed25519(ed25519_dalek::SigningKey::from_bytes(&k))
            }
            "Ed448" => Material::Ed448(Box::new(
                ed448_goldilocks::SigningKey::try_from(bytes).map_err(|_| invalid("Ed448 seed"))?,
            )),
            "ECDSA-P384" => Material::EcdsaP384(p384_from_der(bytes)?),
            _ => return Err(unsupported(algorithm)),
        };
        Ok(self.handle(algorithm, material))
    }

    fn export_key(&self, key: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>> {
        let material = key.material_for::<Material>(NAME, key.algorithm())?;
        Ok(Zeroizing::new(match material {
            Material::Secret(s) => s.to_vec(),
            Material::MlKem768(dk) => mlkem768::expanded(dk),
            Material::MlKem1024(dk) => mlkem1024::expanded(dk),
            Material::X25519(sk) => sk.to_bytes().to_vec(),
            Material::MlDsa65(sk) => sk.to_seed().to_vec(),
            Material::MlDsa87(sk) => sk.to_seed().to_vec(),
            Material::Slh128s(sk) => sk.to_vec(),
            Material::Slh192s(sk) => sk.to_vec(),
            Material::Slh256s(sk) => sk.to_vec(),
            Material::Ed25519(sk) => sk.to_bytes().to_vec(),
            Material::Ed448(sk) => sk.to_bytes().to_vec(),
            Material::EcdsaP384(sk) => p384_to_der(sk),
        }))
    }

    fn encrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        plaintext: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        let mut data = plaintext.to_vec();
        self.stream(algorithm, key, iv, &mut data)?;
        Ok(data)
    }

    fn decrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        let mut data = Zeroizing::new(ciphertext.to_vec());
        self.stream(algorithm, key, iv, &mut data)?;
        Ok(data)
    }

    fn mac(&self, algorithm: &str, key: &KeyHandle, data: &[u8]) -> ProviderResult<Vec<u8>> {
        mac_tag(algorithm, self.secret(key, algorithm)?, data)
    }

    fn mac_verify(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool> {
        let expected = self.mac(algorithm, key, data)?;
        Ok(expected.len() == tag.len() && bool::from(expected.ct_eq(tag)))
    }

    fn hash(&self, algorithm: &str) -> ProviderResult<Box<dyn IncrementalHash>> {
        Ok(match algorithm {
            "SHA-256" => Box::new(Sha2Hash(Sha256::new())),
            "SHA-384" => Box::new(Sha2Hash(Sha384::new())),
            "SHA-512" => Box::new(Sha2Hash(Sha512::new())),
            "SHAKE256-512" => Box::new(Shake256Hash(cshake::CShake256::new_with_function_name(
                b"", b"",
            ))),
            _ => return Err(unsupported(algorithm)),
        })
    }

    fn hkdf(
        &self,
        algorithm: &str,
        ikm: &[&KeyHandle],
        salt: &[u8],
        info: &[u8],
        output_algorithm: &str,
        length: usize,
    ) -> ProviderResult<KeyHandle> {
        if algorithm != "HKDF-SHA-256" {
            return Err(unsupported(algorithm));
        }
        if ikm.is_empty() {
            return Err(invalid("HKDF needs input keying material"));
        }
        let mut z = Zeroizing::new(Vec::new());
        for part in ikm {
            z.extend_from_slice(self.secret(part, SECRET)?);
        }
        let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, &z);
        let mut okm = Zeroizing::new(vec![0u8; length]);
        hk.expand(info, &mut okm)
            .map_err(|_| invalid("HKDF output length"))?;
        self.import_key(output_algorithm, &okm)
    }

    fn wrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        key: &KeyHandle,
    ) -> ProviderResult<Vec<u8>> {
        if algorithm != "AES-256-KW" {
            return Err(unsupported(algorithm));
        }
        let kw = KwAes256::new_from_slice(self.secret(kek, algorithm)?)
            .map_err(|_| invalid("AES-256 KEK must be 32 bytes"))?;
        let plain = self.export_key(key)?;
        let out_len = plain.len().checked_add(8).ok_or(invalid("key to wrap"))?;
        let mut out = vec![0u8; out_len];
        let n = kw
            .wrap_key(&plain, &mut out)
            .map_err(|_| invalid("key to wrap"))?
            .len();
        out.truncate(n);
        Ok(out)
    }

    fn unwrap_key(
        &self,
        algorithm: &str,
        kek: &KeyHandle,
        wrapped: &[u8],
        key_algorithm: &str,
    ) -> ProviderResult<KeyHandle> {
        if algorithm != "AES-256-KW" {
            return Err(unsupported(algorithm));
        }
        let kw = KwAes256::new_from_slice(self.secret(kek, algorithm)?)
            .map_err(|_| invalid("AES-256 KEK must be 32 bytes"))?;
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let n = kw
            .unwrap_key(wrapped, &mut out)
            .map_err(|_| ProviderError::Crypto)?
            .len();
        out.truncate(n);
        self.import_key(key_algorithm, &out)
    }

    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation> {
        let (ciphertext, secret) = match algorithm {
            "ML-KEM-768" => mlkem768::encapsulate(public_key)?,
            "ML-KEM-1024" => mlkem1024::encapsulate(public_key)?,
            "X25519" => {
                let pk: [u8; 32] = public_key
                    .try_into()
                    .map_err(|_| invalid("X25519 public key"))?;
                let eph = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng());
                let ct = x25519_dalek::PublicKey::from(&eph).to_bytes().to_vec();
                let z = eph.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
                if !z.was_contributory() {
                    return Err(invalid("X25519 low-order public key"));
                }
                (ct, Zeroizing::new(z.as_bytes().to_vec()))
            }
            _ => return Err(unsupported(algorithm)),
        };
        Ok(Encapsulation {
            ciphertext,
            shared_secret: self.handle(SECRET, Material::Secret(secret)),
        })
    }

    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        ciphertext: &[u8],
    ) -> ProviderResult<KeyHandle> {
        let secret = match private_key.material_for::<Material>(NAME, algorithm)? {
            Material::MlKem768(dk) => mlkem768::decapsulate(dk, ciphertext)?,
            Material::MlKem1024(dk) => mlkem1024::decapsulate(dk, ciphertext)?,
            Material::X25519(sk) => {
                let pk: [u8; 32] = ciphertext
                    .try_into()
                    .map_err(|_| invalid("X25519 ciphertext"))?;
                let z = sk.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
                if !z.was_contributory() {
                    return Err(invalid("X25519 low-order public key"));
                }
                Zeroizing::new(z.as_bytes().to_vec())
            }
            _ => return Err(invalid("key handle is not a KEM private key")),
        };
        Ok(self.handle(SECRET, Material::Secret(secret)))
    }

    fn sign(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        message: &[u8],
        context: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        use ml_dsa::signature::Signer;
        let material = private_key.material_for::<Material>(NAME, algorithm)?;
        let classical = matches!(
            material,
            Material::Ed25519(_) | Material::Ed448(_) | Material::EcdsaP384(_)
        );
        if classical && !context.is_empty() {
            return Err(invalid("classical signature takes no context"));
        }
        match material {
            Material::MlDsa65(sk) => mldsa_sign(sk.as_ref(), message, context),
            Material::MlDsa87(sk) => mldsa_sign(sk.as_ref(), message, context),
            Material::Slh128s(sk) => slh_sign(sk.as_ref(), message, context, 16),
            Material::Slh192s(sk) => slh_sign(sk.as_ref(), message, context, 24),
            Material::Slh256s(sk) => slh_sign(sk.as_ref(), message, context, 32),
            Material::Ed25519(sk) => Ok(sk.sign(message).to_bytes().to_vec()),
            Material::Ed448(sk) => Ok(sk.sign_raw(message).to_bytes().to_vec()),
            Material::EcdsaP384(sk) => {
                let sig: p384::ecdsa::Signature = sk.sign(message);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            _ => Err(invalid("key handle is not a signing key")),
        }
    }

    fn verify(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        sig: &[u8],
        context: &[u8],
    ) -> ProviderResult<bool> {
        use ml_dsa::signature::Verifier;
        if matches!(algorithm, "Ed25519" | "Ed448" | "ECDSA-P384") && !context.is_empty() {
            return Ok(false);
        }
        Ok(match algorithm {
            "ML-DSA-65" => mldsa_verify::<MlDsa65>(public_key, message, sig, context),
            "ML-DSA-87" => mldsa_verify::<MlDsa87>(public_key, message, sig, context),
            "SLH-DSA-SHA2-128s" => {
                slh_verify::<slh_dsa::Sha2_128s>(public_key, message, sig, context)
            }
            "SLH-DSA-SHA2-192s" => {
                slh_verify::<slh_dsa::Sha2_192s>(public_key, message, sig, context)
            }
            "SLH-DSA-SHA2-256s" => {
                slh_verify::<slh_dsa::Sha2_256s>(public_key, message, sig, context)
            }
            "Ed25519" => {
                let (Ok(pk), Ok(s)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(sig))
                else {
                    return Ok(false);
                };
                ed25519_dalek::VerifyingKey::from_bytes(&pk).is_ok_and(|vk| {
                    vk.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&s))
                        .is_ok()
                })
            }
            "Ed448" => {
                let Ok(pk) = public_key.try_into() else {
                    return Ok(false);
                };
                let (Ok(vk), Ok(s)) = (
                    ed448_goldilocks::VerifyingKey::from_bytes(pk),
                    ed448_goldilocks::Signature::try_from(sig),
                ) else {
                    return Ok(false);
                };
                vk.verify_raw(&s, message).is_ok()
            }
            "ECDSA-P384" => {
                let (Ok(vk), Ok(s)) = (
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                    p384::ecdsa::Signature::from_der(sig),
                ) else {
                    return Ok(false);
                };
                vk.verify(message, &s).is_ok()
            }
            _ => return Err(unsupported(algorithm)),
        })
    }
}
