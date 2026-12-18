//! `aws-lc-rs` backend for the PQC Agility provider chain.
//!
//! Supported (registry `algorithm_name`): `AES-256-CTR`, `HMAC-SHA256/384/512`, `SHA-256/384/512`,
//! `HKDF-SHA-256`, `AES-256-KW`, `ML-KEM-768`, `ML-KEM-1024`, `X25519` (hybrid component),
//! `ML-DSA-65`, `ML-DSA-87`, and `Ed25519`. Everything else—SLH-DSA, KMAC256, XChaCha20, Ed448,
//! ECDSA-P384, HQC—is reported as unsupported, so the provider chain routes it to another backend.
//!
//! With the `fips` feature the provider links the AWS-LC FIPS module and reports as validated only
//! the algorithms inside AWS-LC FIPS 3.0's validated scope as currently confirmed (AES, HMAC, SHA-2,
//! HKDF, AES Key Wrap, ML-KEM). ML-DSA is not reported as validated, and the FIPS module rejects
//! non-empty ML-DSA context strings, so RFC 10073 composites are unavailable in FIPS mode.

use aws_lc_rs::agreement::{self, UnparsedPublicKey as AgreementPublicKey, X25519};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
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
    Backend, CryptoProvider, Encapsulation, KeyPair, ProviderError, ProviderInfo, ProviderResult,
};
use zeroize::Zeroizing;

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

fn crypto(_: Unspecified) -> ProviderError {
    ProviderError::Crypto
}

fn unsupported(algorithm: &str) -> ProviderError {
    ProviderError::Unsupported(algorithm.to_owned())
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

impl CryptoProvider for AwsLcProvider {
    fn info(&self) -> ProviderInfo {
        let fips = Self::fips_active();
        ProviderInfo {
            name: "aws-lc-rs",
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

    fn random(&self, out: &mut [u8]) -> ProviderResult<()> {
        self.rng.fill(out).map_err(crypto)
    }

    fn apply_cipher(
        &self,
        algorithm: &str,
        key: &[u8],
        iv: &[u8],
        data: &mut [u8],
    ) -> ProviderResult<()> {
        if algorithm != "AES-256-CTR" {
            return Err(unsupported(algorithm));
        }
        let iv: [u8; 16] = iv
            .try_into()
            .map_err(|_| ProviderError::InvalidInput("AES-256-CTR IV must be 16 bytes"))?;
        let key = UnboundCipherKey::new(&AES_256, key)
            .map_err(|_| ProviderError::InvalidInput("AES-256 key must be 32 bytes"))?;
        let enc = EncryptingKey::ctr(key).map_err(crypto)?;
        enc.less_safe_encrypt(data, EncryptionContext::Iv128(FixedLength::from(iv)))
            .map_err(crypto)?;
        Ok(())
    }

    fn mac(&self, algorithm: &str, key: &[u8], data: &[u8]) -> ProviderResult<Vec<u8>> {
        let k = hmac::Key::new(hmac_algorithm(algorithm)?, key);
        Ok(hmac::sign(&k, data).as_ref().to_vec())
    }

    fn mac_verify(
        &self,
        algorithm: &str,
        key: &[u8],
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool> {
        let k = hmac::Key::new(hmac_algorithm(algorithm)?, key);
        Ok(hmac::verify(&k, data, tag).is_ok())
    }

    fn hash(&self, algorithm: &str, data: &[u8]) -> ProviderResult<Vec<u8>> {
        let alg = match algorithm {
            "SHA-256" => &digest::SHA256,
            "SHA-384" => &digest::SHA384,
            "SHA-512" => &digest::SHA512,
            _ => return Err(unsupported(algorithm)),
        };
        Ok(digest::digest(alg, data).as_ref().to_vec())
    }

    fn hkdf(
        &self,
        algorithm: &str,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        length: usize,
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        if algorithm != "HKDF-SHA-256" {
            return Err(unsupported(algorithm));
        }
        struct Len(usize);
        impl hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let zero_salt = [0u8; 32];
        let salt = hkdf::Salt::new(
            hkdf::HKDF_SHA256,
            if salt.is_empty() { &zero_salt } else { salt },
        );
        let prk = salt.extract(ikm);
        let info_parts = [info];
        let okm = prk.expand(&info_parts, Len(length)).map_err(crypto)?;
        let mut out = Zeroizing::new(vec![0u8; length]);
        okm.fill(&mut out).map_err(crypto)?;
        Ok(out)
    }

    fn wrap_key(&self, algorithm: &str, kek: &[u8], key: &[u8]) -> ProviderResult<Vec<u8>> {
        if algorithm != "AES-256-KW" {
            return Err(unsupported(algorithm));
        }
        let kek = AesKek::new(&key_wrap::AES_256, kek)
            .map_err(|_| ProviderError::InvalidInput("AES-256 KEK must be 32 bytes"))?;
        let mut out = vec![0u8; key.len() + 8];
        let n = kek.wrap(key, &mut out).map_err(crypto)?.len();
        out.truncate(n);
        Ok(out)
    }

    fn unwrap_key(
        &self,
        algorithm: &str,
        kek: &[u8],
        wrapped: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        if algorithm != "AES-256-KW" {
            return Err(unsupported(algorithm));
        }
        let kek = AesKek::new(&key_wrap::AES_256, kek)
            .map_err(|_| ProviderError::InvalidInput("AES-256 KEK must be 32 bytes"))?;
        let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
        let n = kek.unwrap(wrapped, &mut out).map_err(crypto)?.len();
        out.truncate(n);
        Ok(out)
    }

    fn kem_generate(&self, algorithm: &str) -> ProviderResult<KeyPair> {
        if algorithm == "X25519" {
            let sk = agreement::PrivateKey::generate(&X25519).map_err(crypto)?;
            let public = sk.compute_public_key().map_err(crypto)?.as_ref().to_vec();
            let seed: Curve25519SeedBin<'static> = sk.as_be_bytes().map_err(crypto)?;
            return Ok(KeyPair {
                public,
                private: Zeroizing::new(seed.as_ref().to_vec()),
            });
        }
        let dk = DecapsulationKey::generate(kem_algorithm(algorithm)?).map_err(crypto)?;
        let public = dk
            .encapsulation_key()
            .map_err(crypto)?
            .key_bytes()
            .map_err(crypto)?
            .as_ref()
            .to_vec();
        let private = Zeroizing::new(dk.key_bytes().map_err(crypto)?.as_ref().to_vec());
        Ok(KeyPair { public, private })
    }

    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation> {
        if algorithm == "X25519" {
            let eph = agreement::PrivateKey::generate(&X25519).map_err(crypto)?;
            let ciphertext = eph.compute_public_key().map_err(crypto)?.as_ref().to_vec();
            let shared = agreement::agree(
                &eph,
                AgreementPublicKey::new(&X25519, public_key),
                ProviderError::Crypto,
                |z| Ok(Zeroizing::new(z.to_vec())),
            )?;
            return Ok(Encapsulation {
                ciphertext,
                shared_secret: shared,
            });
        }
        let ek = EncapsulationKey::new(kem_algorithm(algorithm)?, public_key)
            .map_err(|_| ProviderError::InvalidInput("KEM public key"))?;
        let (ct, ss) = ek.encapsulate().map_err(crypto)?;
        Ok(Encapsulation {
            ciphertext: ct.as_ref().to_vec(),
            shared_secret: Zeroizing::new(ss.as_ref().to_vec()),
        })
    }

    fn kem_decapsulate(
        &self,
        algorithm: &str,
        private_key: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        if algorithm == "X25519" {
            let sk = agreement::PrivateKey::from_private_key(&X25519, private_key)
                .map_err(|_| ProviderError::InvalidInput("X25519 private key"))?;
            return agreement::agree(
                &sk,
                AgreementPublicKey::new(&X25519, ciphertext),
                ProviderError::Crypto,
                |z| Ok(Zeroizing::new(z.to_vec())),
            );
        }
        let dk = DecapsulationKey::new(kem_algorithm(algorithm)?, private_key)
            .map_err(|_| ProviderError::InvalidInput("KEM private key"))?;
        let ss = dk
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(crypto)?;
        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }

    fn signature_generate(&self, algorithm: &str) -> ProviderResult<KeyPair> {
        if algorithm == "Ed25519" {
            let mut seed = Zeroizing::new(vec![0u8; 32]);
            self.random(&mut seed)?;
            let kp =
                Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| ProviderError::Crypto)?;
            return Ok(KeyPair {
                public: kp.public_key().as_ref().to_vec(),
                private: seed,
            });
        }
        let (signing, _, _) = mldsa(algorithm)?;
        let kp = PqdsaKeyPair::generate(signing).map_err(crypto)?;
        let seed = kp.seed().map_err(crypto)?;
        Ok(KeyPair {
            public: kp.public_key().as_ref().to_vec(),
            private: Zeroizing::new(seed.as_ref().to_vec()),
        })
    }

    fn sign(
        &self,
        algorithm: &str,
        private_key: &[u8],
        message: &[u8],
        context: &[u8],
    ) -> ProviderResult<Vec<u8>> {
        if algorithm == "Ed25519" {
            if !context.is_empty() {
                return Err(ProviderError::InvalidInput("Ed25519 takes no context"));
            }
            let kp = Ed25519KeyPair::from_seed_unchecked(private_key)
                .map_err(|_| ProviderError::InvalidInput("Ed25519 seed"))?;
            return Ok(kp.sign(message).as_ref().to_vec());
        }
        let (signing, _, sig_len) = mldsa(algorithm)?;
        let kp = PqdsaKeyPair::from_seed(signing, private_key)
            .map_err(|_| ProviderError::InvalidInput("ML-DSA seed"))?;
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
