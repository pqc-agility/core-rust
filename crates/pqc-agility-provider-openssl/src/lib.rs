//! OpenSSL 3.5+ backend for the PQC Agility provider chain.
//!
//! Links the system OpenSSL (or the one named by `OPENSSL_DIR`) through the `openssl` crate. With an
//! OpenSSL configuration that activates the FIPS provider and sets `default_properties = fips=yes`,
//! every operation runs inside the FIPS provider, and the provider reports itself as a validated
//! module. The OpenSSL FIPS Provider 3.5.9 is validated under CMVP certificate #5586; a deployment
//! is compliant only when it uses a FIPS provider built and installed as its security policy requires.
//!
//! Algorithms are discovered at startup by probing OpenSSL under its current configuration, so
//! anything unavailable (for example, an algorithm outside the FIPS provider) is reported as
//! unsupported and the provider chain routes it to another backend. Candidates: `AES-256-CTR`,
//! `AES-256-KW`, `HMAC-SHA256/384/512`, `KMAC256`, `SHA-256/384/512`, `SHAKE256-512`, `HKDF-SHA-256`,
//! `ML-KEM-768/1024`, `X25519`, `ML-DSA-65/87`, `SLH-DSA-SHA2-128s/192s/256s`, `Ed25519`, `Ed448`,
//! and `ECDSA-P384`. `XCHACHA20` is not provided by OpenSSL.
//!
//! Unlike the AWS-LC FIPS module, the OpenSSL FIPS provider accepts ML-DSA context strings, so
//! RFC 10073 composites can use OpenSSL's validated ML-DSA.
//!
//! The few OpenSSL functions without a safe binding are called from the [`ffi`] module, the only
//! place in the workspace that contains `unsafe` code.

mod ffi;

use std::ffi::CStr;

use openssl::bn::{BigNum, BigNumContext};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::{Hasher, MessageDigest};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{Id, KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::sign::{Signer, Verifier};
use openssl::symm;
use pqc_agility_core::provider::{
    Backend, CryptoProvider, Encapsulation, GeneratedKey, IncrementalHash, KeyHandle,
    ProviderError, ProviderInfo, ProviderResult, SECRET,
};
use zeroize::Zeroizing;

/// Provider name; also the owner name of the key handles this provider creates.
pub const NAME: &str = "openssl";

/// Minimum OpenSSL version: 3.5.0 (ML-KEM, ML-DSA, SLH-DSA).
const MIN_VERSION: i64 = 0x3050_0000;

const CANDIDATES: &[&str] = &[
    "AES-256-CTR",
    "AES-256-KW",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "KMAC256",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHAKE256-512",
    "HKDF-SHA-256",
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

/// Algorithms reported as validated when the FIPS provider is active (CMVP #5586 security policy:
/// ML-KEM, ML-DSA, SLH-DSA, AES, HMAC, KMAC, HKDF, SHA-2 and SHA-3). Classical components of
/// post-quantum hybrids are not claimed; the provider chain allows them outside the validated
/// boundary.
const VALIDATED_IN_FIPS_MODE: &[&str] = &[
    "AES-256-CTR",
    "AES-256-KW",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "KMAC256",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHAKE256-512",
    "HKDF-SHA-256",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-256s",
];

const MIN_HMAC_KEY: usize = 32;
const P384_DER_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const P384_DER_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const P384_SCALAR_LEN: usize = 48;

fn ossl(_: openssl::error::ErrorStack) -> ProviderError {
    ProviderError::Crypto
}

fn unsupported(algorithm: &str) -> ProviderError {
    ProviderError::Unsupported(algorithm.to_owned())
}

fn invalid(what: &'static str) -> ProviderError {
    ProviderError::InvalidInput(what)
}

/// What a private key is, beyond its algorithm name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    MlKem,
    MlDsa,
    SlhDsa,
    X25519,
    Ed25519,
    Ed448,
    EcdsaP384,
}

/// Key material held inside a [`KeyHandle`]. Private to this crate.
enum Material {
    Secret(Zeroizing<Vec<u8>>),
    Key(PKey<Private>, Kind),
}

fn kind_of(algorithm: &str) -> Option<Kind> {
    Some(match algorithm {
        "ML-KEM-768" | "ML-KEM-1024" => Kind::MlKem,
        "ML-DSA-65" | "ML-DSA-87" => Kind::MlDsa,
        "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-192s" | "SLH-DSA-SHA2-256s" => Kind::SlhDsa,
        "X25519" => Kind::X25519,
        "Ed25519" => Kind::Ed25519,
        "Ed448" => Kind::Ed448,
        "ECDSA-P384" => Kind::EcdsaP384,
        _ => return None,
    })
}

/// OpenSSL's name for a registry algorithm (key management and signature names).
fn openssl_name(algorithm: &str) -> Option<&'static CStr> {
    Some(match algorithm {
        "ML-KEM-768" => c"ML-KEM-768",
        "ML-KEM-1024" => c"ML-KEM-1024",
        "ML-DSA-65" => c"ML-DSA-65",
        "ML-DSA-87" => c"ML-DSA-87",
        "SLH-DSA-SHA2-128s" => c"SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-192s" => c"SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-256s" => c"SLH-DSA-SHA2-256s",
        "X25519" => c"X25519",
        "Ed25519" => c"ED25519",
        "Ed448" => c"ED448",
        "ECDSA-P384" => c"EC",
        _ => return None,
    })
}

fn mlkem_type(algorithm: &str) -> ProviderResult<KeyType> {
    match algorithm {
        "ML-KEM-768" => Ok(KeyType::ML_KEM_768),
        "ML-KEM-1024" => Ok(KeyType::ML_KEM_1024),
        _ => Err(unsupported(algorithm)),
    }
}

fn mldsa_type(algorithm: &str) -> ProviderResult<KeyType> {
    match algorithm {
        "ML-DSA-65" => Ok(KeyType::ML_DSA_65),
        "ML-DSA-87" => Ok(KeyType::ML_DSA_87),
        _ => Err(unsupported(algorithm)),
    }
}

fn digest(algorithm: &str) -> Option<MessageDigest> {
    match algorithm {
        "SHA-256" | "HMAC-SHA256" => Some(MessageDigest::sha256()),
        "SHA-384" | "HMAC-SHA384" => Some(MessageDigest::sha384()),
        "SHA-512" | "HMAC-SHA512" => Some(MessageDigest::sha512()),
        _ => None,
    }
}

fn symmetric_key_len(algorithm: &str) -> Option<usize> {
    match algorithm {
        "AES-256-CTR" | "AES-256-KW" | "HMAC-SHA256" | "KMAC256" => Some(32),
        "HMAC-SHA384" => Some(48),
        "HMAC-SHA512" => Some(64),
        _ => None,
    }
}

fn p384_group() -> ProviderResult<EcGroup> {
    EcGroup::from_curve_name(Nid::SECP384R1).map_err(ossl)
}

fn p384_from_der(der: &[u8]) -> ProviderResult<PKey<Private>> {
    let scalar = der
        .strip_prefix(&P384_DER_PREFIX)
        .and_then(|rest| rest.strip_suffix(&P384_DER_SUFFIX))
        .filter(|scalar| scalar.len() == P384_SCALAR_LEN)
        .ok_or(invalid(
            "ECDSA P-384 private key must be a DER ECPrivateKey (RFC 10073)",
        ))?;
    let group = p384_group()?;
    let d = BigNum::from_slice(scalar).map_err(ossl)?;
    let mut ctx = BigNumContext::new().map_err(ossl)?;
    let mut q = EcPoint::new(&group).map_err(ossl)?;
    q.mul_generator2(&group, &d, &mut ctx).map_err(ossl)?;
    let key = EcKey::from_private_components(&group, &d, &q)
        .map_err(|_| invalid("ECDSA P-384 private key"))?;
    key.check_key()
        .map_err(|_| invalid("ECDSA P-384 private key"))?;
    PKey::from_ec_key(key).map_err(ossl)
}

fn p384_to_der(pkey: &PKey<Private>) -> ProviderResult<Vec<u8>> {
    let scalar = pkey
        .ec_key()
        .map_err(ossl)?
        .private_key()
        .to_vec_padded(48)
        .map_err(ossl)?;
    let mut out = P384_DER_PREFIX.to_vec();
    out.extend_from_slice(&scalar);
    out.extend_from_slice(&P384_DER_SUFFIX);
    Ok(out)
}

fn public_of(pkey: &PKey<Private>, kind: Kind) -> ProviderResult<Vec<u8>> {
    if kind == Kind::EcdsaP384 {
        let group = p384_group()?;
        let mut ctx = BigNumContext::new().map_err(ossl)?;
        return pkey
            .ec_key()
            .map_err(ossl)?
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(ossl);
    }
    pkey.raw_public_key().map_err(ossl)
}

fn fingerprint(public_key: &[u8]) -> ProviderResult<String> {
    let d = openssl::hash::hash(MessageDigest::sha256(), public_key).map_err(ossl)?;
    Ok(d.iter().map(|b| format!("{b:02x}")).collect())
}

struct OsslHash {
    hasher: Hasher,
    xof_len: Option<usize>,
}

impl IncrementalHash for OsslHash {
    fn update(&mut self, data: &[u8]) {
        // A failure here leaves the hasher in an error state that `finish` reports as an empty digest.
        if self.hasher.update(data).is_err() {
            self.xof_len = Some(0);
        }
    }

    fn finish(mut self: Box<Self>) -> Vec<u8> {
        match self.xof_len {
            Some(0) => Vec::new(),
            Some(n) => {
                let mut out = vec![0u8; n];
                match self.hasher.finish_xof(&mut out) {
                    Ok(()) => out,
                    Err(_) => Vec::new(),
                }
            }
            None => self.hasher.finish().map(|d| d.to_vec()).unwrap_or_default(),
        }
    }
}

/// The OpenSSL provider.
#[derive(Debug)]
pub struct OpenSslProvider {
    supported: Vec<&'static str>,
    fips: bool,
}

impl OpenSslProvider {
    /// Creates the provider for the OpenSSL configuration in effect. Fails if OpenSSL is older than 3.5.
    pub fn new() -> Result<Self, ProviderError> {
        openssl_sys::init();
        if openssl::version::number() < MIN_VERSION {
            return Err(ProviderError::Unsupported(
                "OpenSSL 3.5 or later".to_owned(),
            ));
        }
        let fips = ffi::fips_active();
        let mut provider = Self {
            supported: Vec::new(),
            fips,
        };
        provider.supported = CANDIDATES
            .iter()
            .copied()
            .filter(|a| provider.probe(a))
            .collect();
        Ok(provider)
    }

    /// Creates the provider and requires that the OpenSSL FIPS provider enforces every operation.
    pub fn new_fips() -> Result<Self, ProviderError> {
        let p = Self::new()?;
        if !p.fips {
            return Err(ProviderError::NotValidated(
                "OpenSSL FIPS provider not active (load it and set default_properties = fips=yes)"
                    .to_owned(),
            ));
        }
        Ok(p)
    }

    /// Whether the OpenSSL FIPS provider enforces every operation.
    pub fn fips_active(&self) -> bool {
        self.fips
    }

    /// Checks that `algorithm` works under the current OpenSSL configuration.
    fn probe(&self, algorithm: &str) -> bool {
        let key = [0x42u8; 32];
        match algorithm {
            "AES-256-CTR" => symm::encrypt(
                symm::Cipher::aes_256_ctr(),
                &key,
                Some(&[0u8; 16]),
                b"probe",
            )
            .is_ok(),
            "AES-256-KW" => Cipher::fetch(None, "AES-256-WRAP", None).is_ok(),
            "HMAC-SHA256" | "HMAC-SHA384" | "HMAC-SHA512" => {
                mac_hmac(algorithm, &key, b"probe").is_ok()
            }
            "KMAC256" => ffi::kmac256(&key, b"probe").is_ok(),
            "SHA-256" | "SHA-384" | "SHA-512" | "SHAKE256-512" => self.hash(algorithm).is_ok(),
            "HKDF-SHA-256" => hkdf_sha256(&key, &[], b"probe", 32).is_ok(),
            _ => openssl_name(algorithm).is_some_and(ffi::keymgmt_available),
        }
    }

    fn secret<'a>(&self, key: &'a KeyHandle, algorithm: &str) -> ProviderResult<&'a [u8]> {
        match key.material_for::<Material>(NAME, algorithm)? {
            Material::Secret(s) => Ok(s),
            Material::Key(..) => Err(invalid("key handle is not a symmetric key")),
        }
    }

    fn private<'a>(
        &self,
        key: &'a KeyHandle,
        algorithm: &str,
    ) -> ProviderResult<(&'a PKey<Private>, Kind)> {
        match key.material_for::<Material>(NAME, algorithm)? {
            Material::Key(pkey, kind) => Ok((pkey, *kind)),
            Material::Secret(_) => Err(invalid("key handle is not a private key")),
        }
    }

    fn handle(&self, algorithm: &str, material: Material) -> ProviderResult<KeyHandle> {
        let fp = match &material {
            Material::Key(pkey, kind) => Some(fingerprint(&public_of(pkey, *kind)?)?),
            Material::Secret(_) => None,
        };
        let handle = KeyHandle::new(algorithm, NAME, material);
        Ok(match fp {
            Some(fp) => handle.with_fingerprint(fp),
            None => handle,
        })
    }

    fn require(&self, algorithm: &str) -> ProviderResult<()> {
        if self.supports(algorithm) {
            Ok(())
        } else {
            Err(unsupported(algorithm))
        }
    }
}

fn mac_hmac(algorithm: &str, key: &[u8], data: &[u8]) -> ProviderResult<Vec<u8>> {
    let md = digest(algorithm).ok_or_else(|| unsupported(algorithm))?;
    let pkey = PKey::hmac(key).map_err(ossl)?;
    let mut signer = Signer::new(md, &pkey).map_err(ossl)?;
    signer.sign_oneshot_to_vec(data).map_err(ossl)
}

fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> ProviderResult<Zeroizing<Vec<u8>>> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF).map_err(ossl)?;
    ctx.derive_init().map_err(ossl)?;
    ctx.set_hkdf_md(Md::sha256()).map_err(ossl)?;
    ctx.set_hkdf_key(ikm).map_err(ossl)?;
    if !salt.is_empty() {
        ctx.set_hkdf_salt(salt).map_err(ossl)?;
    }
    ctx.add_hkdf_info(info).map_err(ossl)?;
    let mut out = Zeroizing::new(vec![0u8; length]);
    let n = ctx.derive(Some(&mut out)).map_err(ossl)?;
    out.truncate(n);
    if out.len() != length {
        return Err(ProviderError::Crypto);
    }
    Ok(out)
}

fn wrap_cipher() -> ProviderResult<Cipher> {
    Cipher::fetch(None, "AES-256-WRAP", None).map_err(ossl)
}

impl CryptoProvider for OpenSslProvider {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            name: NAME,
            version: format!(
                "{}{}",
                openssl::version::version(),
                if self.fips {
                    " (FIPS provider enforced)"
                } else {
                    ""
                }
            ),
            backend: Backend::Core,
            validated_module: self.fips,
            cmvp_certificate: None,
        }
    }

    fn supports(&self, algorithm: &str) -> bool {
        self.supported.contains(&algorithm)
    }

    fn is_validated(&self, algorithm: &str) -> bool {
        self.fips && self.supports(algorithm) && VALIDATED_IN_FIPS_MODE.contains(&algorithm)
    }

    fn supports_signature_context(&self, algorithm: &str) -> bool {
        self.supports(algorithm) && matches!(kind_of(algorithm), Some(Kind::MlDsa | Kind::SlhDsa))
    }

    fn random_bytes(&self, length: usize) -> ProviderResult<Vec<u8>> {
        let mut out = vec![0u8; length];
        openssl::rand::rand_bytes(&mut out).map_err(ossl)?;
        Ok(out)
    }

    fn generate_key(&self, algorithm: &str) -> ProviderResult<GeneratedKey> {
        self.require(algorithm)?;
        if let Some(len) = symmetric_key_len(algorithm) {
            let k = Zeroizing::new(self.random_bytes(len)?);
            return Ok(GeneratedKey {
                handle: self.handle(algorithm, Material::Secret(k))?,
                public: Vec::new(),
            });
        }
        let kind = kind_of(algorithm).ok_or_else(|| unsupported(algorithm))?;
        let pkey = match kind {
            // Seed-based keys go through the seed so that the stored form (the seed) is available.
            Kind::MlDsa => {
                let seed = Zeroizing::new(self.random_bytes(32)?);
                PKey::private_key_from_seed(None, mldsa_type(algorithm)?, None, &seed)
                    .map_err(ossl)?
            }
            Kind::MlKem => {
                let seed = Zeroizing::new(self.random_bytes(64)?);
                PKey::private_key_from_seed(None, mlkem_type(algorithm)?, None, &seed)
                    .map_err(ossl)?
            }
            Kind::SlhDsa => {
                ffi::keygen_by_name(openssl_name(algorithm).ok_or_else(|| unsupported(algorithm))?)
                    .map_err(ossl)?
            }
            Kind::X25519 => PKey::generate_x25519().map_err(ossl)?,
            Kind::Ed25519 => PKey::generate_ed25519().map_err(ossl)?,
            Kind::Ed448 => PKey::generate_ed448().map_err(ossl)?,
            Kind::EcdsaP384 => {
                let group = p384_group()?;
                PKey::from_ec_key(EcKey::generate(&group).map_err(ossl)?).map_err(ossl)?
            }
        };
        let public = public_of(&pkey, kind)?;
        Ok(GeneratedKey {
            handle: self.handle(algorithm, Material::Key(pkey, kind))?,
            public,
        })
    }

    fn import_key(&self, algorithm: &str, bytes: &[u8]) -> ProviderResult<KeyHandle> {
        if algorithm != SECRET {
            self.require(algorithm)?;
        }
        let secret = || Material::Secret(Zeroizing::new(bytes.to_vec()));
        let material = match algorithm {
            SECRET if !bytes.is_empty() => secret(),
            "AES-256-CTR" | "AES-256-KW" | "KMAC256" if bytes.len() == 32 => secret(),
            "HMAC-SHA256" | "HMAC-SHA384" | "HMAC-SHA512" if bytes.len() >= MIN_HMAC_KEY => {
                secret()
            }
            SECRET | "AES-256-CTR" | "AES-256-KW" | "KMAC256" | "HMAC-SHA256" | "HMAC-SHA384"
            | "HMAC-SHA512" => {
                return Err(invalid("symmetric key length"));
            }
            _ => {
                let kind = kind_of(algorithm).ok_or_else(|| unsupported(algorithm))?;
                let pkey = match kind {
                    Kind::MlDsa => {
                        if bytes.len() != 32 {
                            return Err(invalid("ML-DSA seed must be 32 bytes"));
                        }
                        PKey::private_key_from_seed(None, mldsa_type(algorithm)?, None, bytes)
                            .map_err(|_| invalid("ML-DSA seed"))?
                    }
                    Kind::MlKem => PKey::private_key_from_raw_bytes_ex(
                        None,
                        mlkem_type(algorithm)?,
                        None,
                        bytes,
                    )
                    .map_err(|_| invalid("ML-KEM decapsulation key"))?,
                    Kind::SlhDsa => ffi::private_key_from_raw(
                        openssl_name(algorithm).ok_or_else(|| unsupported(algorithm))?,
                        bytes,
                    )
                    .map_err(|_| invalid("SLH-DSA private key"))?,
                    Kind::X25519 => PKey::private_key_from_raw_bytes(bytes, Id::X25519)
                        .map_err(|_| invalid("X25519 private key"))?,
                    Kind::Ed25519 => PKey::private_key_from_raw_bytes(bytes, Id::ED25519)
                        .map_err(|_| invalid("Ed25519 seed"))?,
                    Kind::Ed448 => PKey::private_key_from_raw_bytes(bytes, Id::ED448)
                        .map_err(|_| invalid("Ed448 seed"))?,
                    Kind::EcdsaP384 => p384_from_der(bytes)?,
                };
                Material::Key(pkey, kind)
            }
        };
        self.handle(algorithm, material)
    }

    fn export_key(&self, key: &KeyHandle) -> ProviderResult<Zeroizing<Vec<u8>>> {
        let material = key.material_for::<Material>(NAME, key.algorithm())?;
        Ok(Zeroizing::new(match material {
            Material::Secret(s) => s.to_vec(),
            Material::Key(pkey, Kind::MlDsa) => {
                let mut seed = vec![0u8; 32];
                let n = pkey.seed_into(&mut seed).map_err(ossl)?;
                seed.truncate(n);
                seed
            }
            Material::Key(pkey, Kind::EcdsaP384) => p384_to_der(pkey)?,
            Material::Key(pkey, _) => pkey.raw_private_key().map_err(ossl)?,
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
        if iv.len() != 16 {
            return Err(invalid("AES-256-CTR IV must be 16 bytes"));
        }
        symm::encrypt(
            symm::Cipher::aes_256_ctr(),
            self.secret(key, algorithm)?,
            Some(iv),
            plaintext,
        )
        .map_err(ossl)
    }

    fn decrypt(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> ProviderResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            self.encrypt(algorithm, key, iv, ciphertext)?,
        ))
    }

    fn mac(&self, algorithm: &str, key: &KeyHandle, data: &[u8]) -> ProviderResult<Vec<u8>> {
        let k = self.secret(key, algorithm)?;
        if algorithm == "KMAC256" {
            return ffi::kmac256(k, data).map_err(ossl);
        }
        mac_hmac(algorithm, k, data)
    }

    fn mac_verify(
        &self,
        algorithm: &str,
        key: &KeyHandle,
        data: &[u8],
        tag: &[u8],
    ) -> ProviderResult<bool> {
        let expected = self.mac(algorithm, key, data)?;
        Ok(expected.len() == tag.len() && openssl::memcmp::eq(&expected, tag))
    }

    fn hash(&self, algorithm: &str) -> ProviderResult<Box<dyn IncrementalHash>> {
        let (md, xof_len) = match algorithm {
            "SHAKE256-512" => (MessageDigest::shake_256(), Some(64)),
            _ => (
                digest(algorithm)
                    .filter(|_| algorithm.starts_with("SHA-"))
                    .ok_or_else(|| unsupported(algorithm))?,
                None,
            ),
        };
        Ok(Box::new(OsslHash {
            hasher: Hasher::new(md).map_err(ossl)?,
            xof_len,
        }))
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
        let okm = hkdf_sha256(&z, salt, info, length)?;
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
        let plain = self.export_key(key)?;
        let cipher = wrap_cipher()?;
        let mut ctx = CipherCtx::new().map_err(ossl)?;
        ctx.encrypt_init(Some(&cipher), Some(self.secret(kek, algorithm)?), None)
            .map_err(ossl)?;
        let mut out = Vec::new();
        ctx.cipher_update_vec(&plain, &mut out)
            .map_err(|_| invalid("key to wrap"))?;
        ctx.cipher_final_vec(&mut out).map_err(ossl)?;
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
        let cipher = wrap_cipher()?;
        let mut ctx = CipherCtx::new().map_err(ossl)?;
        ctx.decrypt_init(Some(&cipher), Some(self.secret(kek, algorithm)?), None)
            .map_err(ossl)?;
        let mut out = Zeroizing::new(Vec::new());
        ctx.cipher_update_vec(wrapped, &mut out).map_err(ossl)?;
        ctx.cipher_final_vec(&mut out).map_err(ossl)?;
        self.import_key(key_algorithm, &out)
    }

    fn kem_encapsulate(&self, algorithm: &str, public_key: &[u8]) -> ProviderResult<Encapsulation> {
        self.require(algorithm)?;
        let (ciphertext, secret) = match algorithm {
            "X25519" => {
                let peer = PKey::public_key_from_raw_bytes(public_key, Id::X25519)
                    .map_err(|_| invalid("X25519 public key"))?;
                let eph = PKey::generate_x25519().map_err(ossl)?;
                let mut d = Deriver::new(&eph).map_err(ossl)?;
                d.set_peer(&peer)
                    .map_err(|_| invalid("X25519 public key"))?;
                let z = Zeroizing::new(
                    d.derive_to_vec()
                        .map_err(|_| invalid("X25519 low-order public key"))?,
                );
                (eph.raw_public_key().map_err(ossl)?, z)
            }
            _ => {
                let pk = PKey::public_key_from_raw_bytes_ex(
                    None,
                    mlkem_type(algorithm)?,
                    None,
                    public_key,
                )
                .map_err(|_| invalid("KEM public key"))?;
                ffi::kem_encapsulate(&pk).map_err(|_| invalid("KEM public key"))?
            }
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
        let (pkey, kind) = self.private(private_key, algorithm)?;
        let secret = match kind {
            Kind::X25519 => {
                let peer = PKey::public_key_from_raw_bytes(ciphertext, Id::X25519)
                    .map_err(|_| invalid("X25519 ciphertext"))?;
                let mut d = Deriver::new(pkey).map_err(ossl)?;
                d.set_peer(&peer)
                    .map_err(|_| invalid("X25519 ciphertext"))?;
                Zeroizing::new(
                    d.derive_to_vec()
                        .map_err(|_| invalid("X25519 low-order public key"))?,
                )
            }
            Kind::MlKem => {
                ffi::kem_decapsulate(pkey, ciphertext).map_err(|_| invalid("KEM ciphertext"))?
            }
            _ => return Err(invalid("key handle is not a KEM private key")),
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
        let (pkey, kind) = self.private(private_key, algorithm)?;
        if matches!(kind, Kind::Ed25519 | Kind::Ed448 | Kind::EcdsaP384) && !context.is_empty() {
            return Err(invalid("classical signature takes no context"));
        }
        match kind {
            Kind::MlDsa | Kind::SlhDsa => {
                let name = openssl_name(algorithm).ok_or_else(|| unsupported(algorithm))?;
                ffi::sign_message(pkey, name, message, context)
                    .map_err(|_| invalid("signature context"))
            }
            Kind::Ed25519 | Kind::Ed448 => {
                let mut s = Signer::new_without_digest(pkey).map_err(ossl)?;
                s.sign_oneshot_to_vec(message).map_err(ossl)
            }
            Kind::EcdsaP384 => {
                let mut s = Signer::new(MessageDigest::sha384(), pkey).map_err(ossl)?;
                s.sign_oneshot_to_vec(message).map_err(ossl)
            }
            Kind::MlKem | Kind::X25519 => Err(invalid("key handle is not a signing key")),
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
        self.require(algorithm)?;
        let kind = kind_of(algorithm).ok_or_else(|| unsupported(algorithm))?;
        if matches!(kind, Kind::Ed25519 | Kind::Ed448 | Kind::EcdsaP384) && !context.is_empty() {
            return Ok(false);
        }
        Ok(match kind {
            Kind::MlDsa => match PKey::public_key_from_raw_bytes_ex(
                None,
                mldsa_type(algorithm)?,
                None,
                public_key,
            ) {
                Ok(pk) => ffi::verify_message(
                    &pk,
                    openssl_name(algorithm).ok_or_else(|| unsupported(algorithm))?,
                    message,
                    sig,
                    context,
                )
                .unwrap_or(false),
                Err(_) => false,
            },
            Kind::SlhDsa => {
                let name = openssl_name(algorithm).ok_or_else(|| unsupported(algorithm))?;
                match ffi::public_key_from_raw(name, public_key) {
                    Ok(pk) => {
                        ffi::verify_message(&pk, name, message, sig, context).unwrap_or(false)
                    }
                    Err(_) => false,
                }
            }
            Kind::Ed25519 | Kind::Ed448 => {
                let id = if kind == Kind::Ed25519 {
                    Id::ED25519
                } else {
                    Id::ED448
                };
                match PKey::public_key_from_raw_bytes(public_key, id) {
                    Ok(pk) => Verifier::new_without_digest(&pk)
                        .and_then(|mut v| v.verify_oneshot(sig, message))
                        .unwrap_or(false),
                    Err(_) => false,
                }
            }
            Kind::EcdsaP384 => {
                let group = p384_group()?;
                let mut ctx = BigNumContext::new().map_err(ossl)?;
                let pk = EcPoint::from_bytes(&group, public_key, &mut ctx)
                    .and_then(|q| EcKey::from_public_key(&group, &q))
                    .and_then(PKey::from_ec_key);
                match pk {
                    Ok(pk) => Verifier::new(MessageDigest::sha384(), &pk)
                        .and_then(|mut v| v.verify_oneshot(sig, message))
                        .unwrap_or(false),
                    Err(_) => false,
                }
            }
            Kind::MlKem | Kind::X25519 => return Err(unsupported(algorithm)),
        })
    }
}
