//! Post-quantum algorithms without a database: ML-DSA-65 signatures and ML-KEM-768 key
//! encapsulation, straight from a cryptographic provider.
//!
//! For applications that keep their own keys, or want one operation without the engine. Keys stay
//! inside the provider as handles; only public keys and results leave it. The engine adds what
//! this leaves to you: key versions, policy, the formats that record which algorithm protected
//! each value, and rotation.
//!
//! Run: `cargo run -p pqc-agility-examples --example core` (no database needed).

use std::error::Error;

use pqc_agility::pqc_agility_core::provider::CryptoProvider;
use pqc_agility_provider_aws_lc::AwsLcProvider;

fn main() -> Result<(), Box<dyn Error>> {
    // aws-lc-rs. The provider's `fips` feature selects the AWS-LC FIPS module instead.
    let provider = AwsLcProvider::new()?;

    // ---- ML-DSA-65 (FIPS 204): sign and verify
    let signing_key = provider.generate_key("ML-DSA-65")?;
    let message = b"Pay 10.00 EUR to account 12345";
    let signature = provider.sign("ML-DSA-65", &signing_key.handle, message, b"")?;
    println!(
        "ML-DSA-65: public key {} bytes, signature {} bytes",
        signing_key.public.len(),
        signature.len()
    );
    let valid = provider.verify("ML-DSA-65", &signing_key.public, message, &signature, b"")?;
    println!("signature valid: {valid}");
    let changed = b"Pay 99.00 EUR to account 12345";
    let still_valid =
        provider.verify("ML-DSA-65", &signing_key.public, changed, &signature, b"")?;
    println!("signature valid for a changed message: {still_valid}");

    // ---- ML-KEM-768 (FIPS 203): agree on a shared secret
    // The receiver publishes a public key; the sender encapsulates a fresh secret to it.
    let receiver = provider.generate_key("ML-KEM-768")?;
    let sent = provider.kem_encapsulate("ML-KEM-768", &receiver.public)?;
    let received = provider.kem_decapsulate("ML-KEM-768", &receiver.handle, &sent.ciphertext)?;
    println!(
        "ML-KEM-768: public key {} bytes, ciphertext {} bytes",
        receiver.public.len(),
        sent.ciphertext.len()
    );
    // Shared secrets stay in the provider as handles; exported here only to compare them. Use
    // them as key material (the engine derives data keys from them with HKDF).
    let same = *provider.export_key(&sent.shared_secret)? == *provider.export_key(&received)?;
    println!("both sides hold the same 32-byte secret: {same}");
    Ok(())
}
