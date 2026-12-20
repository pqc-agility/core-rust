//! The MySQL driver builds its TLS configuration from rustls's process-wide default provider,
//! which Cargo features select. This adapter enables `rustls-tls` (aws-lc-rs), so connections
//! offer the hybrid post-quantum key exchange `X25519MLKEM768` first (Blueprint Sections 5 and
//! 7.7). If another dependency enabled a second provider (for example `ring`), rustls could not
//! pick a default and this test would fail.

#![allow(clippy::unwrap_used)]

#[test]
// The driver calls this (deprecated) constructor, so the test checks the same call.
#[allow(deprecated)]
fn driver_tls_prefers_hybrid_post_quantum_key_exchange() {
    let config = rustls::ClientConfig::builder();
    let groups: Vec<_> = config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
}
