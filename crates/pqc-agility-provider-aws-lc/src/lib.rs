//! `aws-lc-rs` backend for the PQC Agility provider chain.
//!
//! Supported (registry `algorithm_name`): `AES-256-CTR`, `HMAC-SHA256/384/512`, `SHA-256/384/512`,
//! `HKDF-SHA-256`, `AES-256-KW`, `ML-KEM-768`, `ML-KEM-1024`, `X25519` (component of a post-quantum
//! hybrid), `ML-DSA-65`, `ML-DSA-87`, and `Ed25519`. Everything else—SLH-DSA, KMAC256, XChaCha20,
//! Ed448, ECDSA-P384, HQC—is reported as unsupported, so the provider chain routes it to another
//! backend.
//!
//! Keys live in [`KeyHandle`]s whose material is private to this crate: parsed aws-lc-rs key
//! objects for asymmetric keys and zeroized buffers for symmetric keys and secrets.
//!
//! With the `fips` feature the provider links the AWS-LC FIPS module and reports as validated only
//! the algorithms inside AWS-LC FIPS 3.0's validated scope as currently confirmed (AES, HMAC, SHA-2,
//! HKDF, AES Key Wrap, ML-KEM). ML-DSA is not reported as validated, and the FIPS module rejects
//! non-empty ML-DSA context strings, so RFC 10073 composites are unavailable in FIPS mode.
//!
//! # Example
//!
//! ML-DSA-65 signatures and ML-KEM-768 key encapsulation, without a database. Private keys and
//! shared secrets stay inside the provider as handles.
//!
//! ```
//! use pqc_agility_core::provider::CryptoProvider;
//! use pqc_agility_provider_aws_lc::AwsLcProvider;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let provider = AwsLcProvider::new()?;
//!
//! let signing_key = provider.generate_key("ML-DSA-65")?;
//! let message = b"Pay 10.00 EUR to account 12345";
//! let signature = provider.sign("ML-DSA-65", &signing_key.handle, message, b"")?;
//! assert!(provider.verify("ML-DSA-65", &signing_key.public, message, &signature, b"")?);
//!
//! let receiver = provider.generate_key("ML-KEM-768")?;
//! let sent = provider.kem_encapsulate("ML-KEM-768", &receiver.public)?;
//! let received = provider.kem_decapsulate("ML-KEM-768", &receiver.handle, &sent.ciphertext)?;
//! // `sent.shared_secret` and `received` hold the same 32-byte secret.
//! # assert_eq!(*provider.export_key(&sent.shared_secret)?, *provider.export_key(&received)?);
//! # Ok(())
//! # }
//! ```
//!
//! The complete program: [Algorithms without a database](https://pqcagility.dev/docs/guides/core/).

use aws_lc_rs::agreement::{self, UnparsedPublicKey as AgreementPublicKey, X25519};
use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::digest;
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hkdf;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::key_wrap::{self, AesKek, KeyWrap};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, PqdsaVerifier, UnparsedPublicKey,
};
use pqc_agility_core::provider::{
    Backend, CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle,
    ProviderError, ProviderInfo, ProviderResult, SECRET,
};
use zeroize::Zeroizing;

/// Provider name; also the owner name of the key handles this provider creates.
pub const NAME: &str = "aws-lc-rs";

const SUPPORTED: &[&str] = &[
    "AES-256-CTR",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "HKDF-SHA-256",
    "AES-256-KW",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519",
    "ML-DSA-65",
    "ML-DSA-87",
    "Ed25519",
];

/// Algorithms reported as validated when built with the `fips` feature and FIPS mode is active.
#[cfg_attr(not(feature = "fips"), allow(dead_code))]
const VALIDATED_IN_FIPS_MODE: &[&str] = &[
    "AES-256-CTR",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "HKDF-SHA-256",
    "AES-256-KW",
    "ML-KEM-768",
    "ML-KEM-1024",
];

/// Minimum HMAC key length accepted on import (the security strength of the weakest supported HMAC).
const MIN_HMAC_KEY: usize = 32;

fn crypto(_: Unspecified) -> ProviderError {
    ProviderError::Crypto
}

fn unsupported(algorithm: &str) -> ProviderError {
    ProviderError::Unsupported(algorithm.to_owned())
}

/// Key material held inside a [`KeyHandle`]. Private to this crate.
enum Material {
    /// Symmetric key or secret.
    Secret(Zeroizing<Vec<u8>>),
    /// Decapsulation key and its encapsulation (public) key.
    MlKem(DecapsulationKey, Vec<u8>),
    X25519(agreement::PrivateKey),
    MlDsa(PqdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

struct Sha2(digest::Context);

impl IncrementalHash for Sha2 {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        self.0.finish().as_ref().to_vec()
    }
}

/// The `aws-lc-rs` provider.
#[derive(Debug)]
pub struct AwsLcProvider {
    rng: SystemRandom,
}

impl AwsLcProvider {
    /// Creates the provider. With the `fips` feature, returns an error if FIPS mode is not active.
    pub fn new() -> Result<Self, ProviderError> {
        #[cfg(feature = "fips")]
        aws_lc_rs::try_fips_mode().map_err(|_| ProviderError::Crypto)?;
        Ok(Self {
            rng: SystemRandom::new(),
        })
    }

    fn fips_active() -> bool {
        #[cfg(feature = "fips")]
        {
            aws_lc_rs::try_fips_mode().is_ok()
        }
        #[cfg(not(feature = "fips"))]
        {
            false
        }
    }

    fn secret<'a>(&self, key: &'a KeyHandle, algorithm: &str) -> ProviderResult<&'a [u8]> {
        match key.material_for::<Material>(NAME, algorithm)? {
            Material::Secret(s) => Ok(s),
            _ => Err(ProviderError::InvalidInput(
                "key handle is not a symmetric key",
            )),
        }
    }

    fn handle(&self, algorithm: &str, material: Material) -> ProviderResult<KeyHandle> {
        let public = public_of(&material)?;
        let handle = KeyHandle::new(algorithm, NAME, material);
        Ok(match public {
            Some(pk) => handle.with_fingerprint(fingerprint(&pk)),
            None => handle,
        })
    }
}

fn fingerprint(public_key: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, public_key);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn public_of(material: &Material) -> ProviderResult<Option<Vec<u8>>> {
    Ok(match material {
        Material::Secret(_) => None,
        Material::MlKem(_, ek) => Some(ek.clone()),
        Material::X25519(sk) => Some(sk.compute_public_key().map_err(crypto)?.as_ref().to_vec()),
        Material::MlDsa(kp) => Some(kp.public_key().as_ref().to_vec()),
        Material::Ed25519(kp) => Some(kp.public_key().as_ref().to_vec()),
    })
}

fn hmac_algorithm(algorithm: &str) -> ProviderResult<hmac::Algorithm> {
    match algorithm {
        "HMAC-SHA256" => Ok(hmac::HMAC_SHA256),
        "HMAC-SHA384" => Ok(hmac::HMAC_SHA384),
        "HMAC-SHA512" => Ok(hmac::HMAC_SHA512),
        _ => Err(unsupported(algorithm)),
    }
}

fn kem_algorithm(algorithm: &str) -> ProviderResult<&'static kem::Algorithm> {
    match algorithm {
        "ML-KEM-768" => Ok(&kem::ML_KEM_768),
        "ML-KEM-1024" => Ok(&kem::ML_KEM_1024),
        _ => Err(unsupported(algorithm)),
    }
}

type MlDsa = (
    &'static signature::PqdsaSigningAlgorithm,
    &'static signature::PqdsaVerificationAlgorithm,
    usize,
);

fn mldsa(algorithm: &str) -> ProviderResult<MlDsa> {
    match algorithm {
        "ML-DSA-65" => Ok((&signature::ML_DSA_65_SIGNING, &signature::ML_DSA_65, 3309)),
        "ML-DSA-87" => Ok((&signature::ML_DSA_87_SIGNING, &signature::ML_DSA_87, 4627)),
        _ => Err(unsupported(algorithm)),
    }
}

/// Length of a generated symmetric key.
fn symmetric_key_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "AES-256-CTR" | "AES-256-KW" | "HMAC-SHA256" => Some(32),
        "HMAC-SHA384" => Some(48),
        "HMAC-SHA512" => Some(64),
        _ => None,
    }
}

/// Extracts the encapsulation key embedded in an ML-KEM decapsulation key and runs the FIPS 203
/// Section 7.3 hash check. Layout: `dk_PKE (384k) || ek (384k + 32) || H(ek) (32) || z (32)`.
/// aws-lc-rs cannot derive the public key from an imported decapsulation key, so it is taken
/// from here.
fn mlkem_embedded_public_key(algorithm: &str, dk: &[u8]) -> ProviderResult<Vec<u8>> {
    let k = match algorithm {
        "ML-KEM-768" => 3,
        "ML-KEM-1024" => 4,
        _ => return Err(unsupported(algorithm)),
    };
    // Offsets for k = 3 (ML-KEM-768) and k = 4 (ML-KEM-1024): ek, then H(ek), then z.
    let (ek_start, h_start, z_start, total) = match k {
        3 => (1152, 2336, 2368, 2400),
        _ => (1536, 3104, 3136, 3168),
    };
    let length_error = ProviderError::InvalidInput("ML-KEM decapsulation key length");
    if dk.len() != total {
        return Err(length_error);
    }
    let ek = dk.get(ek_start..h_start).ok_or(length_error.clone())?;
    let h = dk.get(h_start..z_start).ok_or(length_error)?;
    if digest::digest(&digest::SHA3_256, ek).as_ref() != h {
        return Err(ProviderError::InvalidInput(
            "ML-KEM decapsulation key hash check",
        ));
    }
    Ok(ek.to_vec())
}

fn aes_ctr_iv(iv: &[u8]) -> ProviderResult<FixedLength<16>> {
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| ProviderError::InvalidInput("AES-256-CTR IV must be 16 bytes"))?;
    Ok(FixedLength::from(iv))
}

impl CryptoProvider for AwsLcProvider {
    fn info(&self) -> ProviderInfo {
        let fips = Self::fips_active();
        ProviderInfo {
            name: NAME,
            version: match aws_lc_rs::fips_version() {
                Some(v) if fips => format!("aws-lc-rs 1 (AWS-LC FIPS module version {v})"),
                _ => "aws-lc-rs 1".to_owned(),
            },
            backend: Backend::Core,
            validated_module: fips,
            cmvp_certificate: None,
        }
    }

    fn supports(&self, algorithm: &str) -> bool {
        SUPPORTED.contains(&algorithm)
    }

    fn is_validated(&self, algorithm: &str) -> bool {
        Self::fips_active() && VALIDATED_IN_FIPS_MODE.contains(&algorithm)
    }

    fn supports_signature_context(&self, algorithm: &str) -> bool {
        // The bundled FIPS module rejects non-empty ML-DSA contexts.
        !Self::fips_active() && matches!(algorithm, "ML-DSA-65" | "ML-DSA-87")
    }

    fn random_bytes(&self, length: usize) -> ProviderResult<Vec<u8>> {
        let mut out = vec![0u8; length];
        self.rng.fill(&mut out).map_err(crypto)?;
        Ok(out)
    }

    fn generate_key(&self, algorithm: &str) -> ProviderResult<GeneratedKey> {
        let material = if let Some(len) = symmetric_key_len(algorithm) {
            let mut k = Zeroizing::new(vec![0u8; len]);
            self.rng.fill(&mut k).map_err(crypto)?;
            Material::Secret(k)
        } else {
            match algorithm {
                "ML-KEM-768" | "ML-KEM-1024" => {
                    let dk =
                        DecapsulationKey::generate(kem_algorithm(algorithm)?).map_err(crypto)?;
                    let ek = dk
                        .encapsulation_key()
                        .map_err(crypto)?
                        .key_bytes()
                        .map_err(crypto)?
                        .as_ref()
                        .to_vec();
                    Material::MlKem(dk, ek)
                }
                "X25519" => {
                    Material::X25519(agreement::PrivateKey::generate(&X25519).map_err(crypto)?)
                }
                "ML-DSA-65" | "ML-DSA-87" => {
                    Material::MlDsa(PqdsaKeyPair::generate(mldsa(algorithm)?.0).map_err(crypto)?)
                }
                "Ed25519" => {
                    let seed = Zeroizing::new(self.random_bytes(32)?);
                    Material::Ed25519(
                        Ed25519KeyPair::from_seed_unchecked(&seed)
                            .map_err(|_| ProviderError::Crypto)?,
                    )
                }
                _ => return Err(unsupported(algorithm)),
            }
        };
        let public = public_of(&material)?.unwrap_or_default();
        Ok(GeneratedKey {
            handle: self.handle(algorithm, material)?,
            public,
        })
    }

    fn import_key(&self, algorithm: &str, bytes: &[u8]) -> ProviderResult<KeyHandle> {
        let material = match algorithm {
            SECRET if !bytes.is_empty() => Material::Secret(Zeroizing::new(bytes.to_vec())),
            "AES-256-CTR" | "AES-256-KW" if bytes.len() == 32 => {
                Material::Secret(Zeroizing::new(bytes.to_vec()))
            }
            "HMAC-SHA256" | "HMAC-SHA384" | "HMAC-SHA512" if bytes.len() >= MIN_HMAC_KEY => {
                Material::Secret(Zeroizing::new(bytes.to_vec()))
            }
            SECRET | "AES-256-CTR" | "AES-256-KW" | "HMAC-SHA256" | "HMAC-SHA384"
            | "HMAC-SHA512" => return Err(ProviderError::InvalidInput("symmetric key length")),
            "ML-KEM-768" | "ML-KEM-1024" => {
                let ek = mlkem_embedded_public_key(algorithm, bytes)?;
                let dk = DecapsulationKey::new(kem_algorithm(algorithm)?, bytes)
                    .map_err(|_| ProviderError::InvalidInput("ML-KEM decapsulation key"))?;
                Material::MlKem(dk, ek)
            }
            "X25519" => Material::X25519(
                agreement::PrivateKey::from_private_key(&X25519, bytes)
                    .map_err(|_| ProviderError::InvalidInput("X25519 private key"))?,
            ),
            "ML-DSA-65" | "ML-DSA-87" => Material::MlDsa(
                PqdsaKeyPair::from_seed(mldsa(algorithm)?.0, bytes)
                    .map_err(|_| ProviderError::InvalidInput("ML-DSA seed"))?,
            ),
            "Ed25519" => Material::Ed25519(
                Ed25519KeyPair::from_seed_unchecked(bytes)
                    .map_err(|_| ProviderError::InvalidInput("Ed25519 seed"))?,
            ),
            _ => return Err(unsupported(algorithm)),
        };
        self.handle(algorithm, material)
    }

    fn export_key(&self, key: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>> {
        let material = key.material_for::<Material>(NAME, key.algorithm())?;
        Ok(Zeroizing::new(match material {
            Material::Secret(s) => s.to_vec(),
            Material::MlKem(dk, _) => dk.key_bytes().map_err(crypto)?.as_ref().to_vec(),
            Material::X25519(sk) => {
                let seed: Curve25519SeedBin<'static> = sk.as_be_bytes().map_err(crypto)?;
                seed.as_ref().to_vec()
            }
            Material::MlDsa(kp) => kp.seed().map_err(crypto)?.as_ref().to_vec(),
            Material::Ed25519(kp) => {
                let seed: Curve25519SeedBin<'static> =
                    kp.seed().map_err(crypto)?.as_be_bytes().map_err(crypto)?;
                seed.as_ref().to_vec()
            }
        }))
    }

    fn encrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        plaintext: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        if algorithm != "AES-256-CTR" {
            return Err(unsupported(algorithm));
        }
        let iv = aes_ctr_iv(iv)?;
        let k = UnboundCipherKey::new(&AES_256, self.secret(key, algorithm)?)
            .map_err(|_| ProviderError::InvalidInput("AES-256 key must be 32 bytes"))?;
        let enc = EncryptingKey::ctr(k).map_err(crypto)?;
        let mut data = plaintext.to_vec();
        enc.less_safe_encrypt(&mut data, EncryptionContext::Iv128(iv))
            .map_err(crypto)?;
        Ok(data)
    }

    fn decrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        if algorithm != "AES-256-CTR" {
            return Err(unsupported(algorithm));
        }
        let iv = aes_ctr_iv(iv)?;
        let k = UnboundCipherKey::new(&AES_256, self.secret(key, algorithm)?)
            .map_err(|_| ProviderError::InvalidInput("AES-256 key must be 32 bytes"))?;
        let dec = DecryptingKey::ctr(k).map_err(crypto)?;
        let mut data = Zeroizing::new(ciphertext.to_vec());
        let n = dec
            .decrypt(&mut data, DecryptionContext::Iv128(iv))
            .map_err(crypto)?
            .len();
        data.truncate(n);
        Ok(data)
    }

    fn mac(&self, algorithm: &str, key: &KeyHandle, data: &[u8]) -> ProviderResult<Vec<u8>> {
        let k = hmac::Key::new(hmac_algorithm(algorithm)?, self.secret(key, algorithm)?);
        Ok(hmac::sign(&k, data).as_ref().to_vec())
    }

    fn mac_verify(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool> {
        let k = hmac::Key::new(hmac_algorithm(algorithm)?, self.secret(key, algorithm)?);
        Ok(hmac::verify(&k, data, tag).is_ok())
    }

    fn hash(&self, algorithm: &str) -> ProviderResult<Box<dyn IncrementalHash>> {
        let alg = match algorithm {
            "SHA-256" => &digest::SHA256,
            "SHA-384" => &digest::SHA384,
            "SHA-512" => &digest::SHA512,
            _ => return Err(unsupported(algorithm)),
        };
        Ok(Box::new(Sha2(digest::Context::new(alg))))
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
            return Err(ProviderError::InvalidInput(
                "HKDF needs input keying material",
            ));
        }
        struct Len(usize);
        impl hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let mut z = Zeroizing::new(Vec::new());
        for part in ikm {
            z.extend_from_slice(self.secret(part, SECRET)?);
        }
        let zero_salt = [0u8; 32];
        let salt = hkdf::Salt::new(
            hkdf::HKDF_SHA256,
            if salt.is_empty() { &zero_salt } else { salt },
        );
        let prk = salt.extract(&z);
        let info_parts = [info];
        let okm = prk.expand(&info_parts, Len(length)).map_err(crypto)?;
        let mut out = Zeroizing::new(vec![0u8; length]);
        okm.fill(&mut out).map_err(crypto)?;
        self.import_key(output_algorithm, &out)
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
        let kek = AesKek::new(&key_wrap::AES_256, self.secret(kek, algorithm)?)
            .map_err(|_| ProviderError::InvalidInput("AES-256 KEK must be 32 bytes"))?;
        let plain = self.export_key(key)?;
        let out_len = plain
            .len()
            .checked_add(8)
            .ok_or(ProviderError::InvalidInput("key to wrap"))?;
        let mut out = vec![0u8; out_len];
        let n = kek.wrap(&plain, &mut out).map_err(crypto)?.len();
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
        let kek = AesKek::new(&key_wrap::AES_256, self.secret(kek, algorithm)?)
            .map_err(|_| ProviderError::InvalidInput("AES-256 KEK must be 32 bytes"))?;
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let n = kek.unwrap(wrapped, &mut out).map_err(crypto)?.len();
        out.truncate(n);
        self.import_key(key_algorithm, &out)
    }

    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation> {
        let (ciphertext, secret) = if algorithm == "X25519" {
            let eph = agreement::PrivateKey::generate(&X25519).map_err(crypto)?;
            let ct = eph.compute_public_key().map_err(crypto)?.as_ref().to_vec();
            let z = agreement::agree(
                &eph,
                AgreementPublicKey::new(&X25519, public_key),
                ProviderError::Crypto,
                |z| Ok(Zeroizing::new(z.to_vec())),
            )?;
            (ct, z)
        } else {
            let ek = EncapsulationKey::new(kem_algorithm(algorithm)?, public_key)
                .map_err(|_| ProviderError::InvalidInput("KEM public key"))?;
            let (ct, ss) = ek.encapsulate().map_err(crypto)?;
            (ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec()))
        };
        Ok(Encapsulation {
            ciphertext,
            shared_secret: self.handle(SECRET, Material::Secret(secret))?,
        })
    }

    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        ciphertext: &[u8],
    ) -> ProviderResult<KeyHandle> {
        let secret = match private_key.material_for::<Material>(NAME, algorithm)? {
            Material::X25519(sk) => agreement::agree(
                sk,
                AgreementPublicKey::new(&X25519, ciphertext),
                ProviderError::Crypto,
                |z| Ok(Zeroizing::new(z.to_vec())),
            )?,
            Material::MlKem(dk, _) => {
                let ss = dk
                    .decapsulate(Ciphertext::from(ciphertext))
                    .map_err(crypto)?;
                Zeroizing::new(ss.as_ref().to_vec())
            }
            _ => {
                return Err(ProviderError::InvalidInput(
                    "key handle is not a KEM private key",
                ));
            }
        };
        self.handle(SECRET, Material::Secret(secret))
    }

    fn sign(
        &self,
        algorithm: &str,
        private_key: &KeyHandle,
        message: &[u8],
        context: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        match private_key.material_for::<Material>(NAME, algorithm)? {
            Material::Ed25519(kp) => {
                if !context.is_empty() {
                    return Err(ProviderError::InvalidInput("Ed25519 takes no context"));
                }
                Ok(kp.sign(message).as_ref().to_vec())
            }
            Material::MlDsa(kp) => {
                let (_, _, sig_len) = mldsa(algorithm)?;
                let mut sig = vec![0u8; sig_len];
                let n = if context.is_empty() {
                    kp.sign(message, &mut sig).map_err(crypto)?
                } else {
                    kp.sign_with_context(message, context, &mut sig)
                        .map_err(crypto)?
                };
                sig.truncate(n);
                Ok(sig)
            }
            _ => Err(ProviderError::InvalidInput(
                "key handle is not a signing key",
            )),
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
        if algorithm == "Ed25519" {
            return Ok(context.is_empty()
                && UnparsedPublicKey::new(&signature::ED25519, public_key)
                    .verify(message, sig)
                    .is_ok());
        }
        let (_, verification, _) = mldsa(algorithm)?;
        let Ok(parsed) = UnparsedPublicKey::new(verification, public_key).parse() else {
            return Ok(false);
        };
        let Ok(verifier) = PqdsaVerifier::new(&parsed) else {
            return Ok(false);
        };
        Ok(if context.is_empty() {
            verifier.verify(message, sig).is_ok()
        } else {
            verifier.verify_with_context(message, context, sig).is_ok()
        })
    }
}
