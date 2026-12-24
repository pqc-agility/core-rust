//! Shared Rust core of the PQC Agility library.
//!
//! This crate implements the normative specification
//! ([Blueprint v8.2](https://github.com/pqc-agility/spec), Part II) and is validated against the
//! specification's conformance vectors:
//!
//! * [`encoding`]: the canonical, length-prefixed byte encoding of signed and derived inputs (Section 9.1).
//! * [`ids`]: UUID normalization, `key_label` rules, and canonical `record_pk` forms (Sections 8.1, 9.1).
//! * [`signed_inputs`]: typed builders for `DB_FIELD:v1`, `BLIND_INDEX:v1`, `WIRE:v1`, and `LOG_FIELD:v1` (Sections 9.3–9.7).
//! * [`kem_dek`]: `KEM_DEK:v1` data-key derivation with HKDF-SHA-256 (Section 9.2).
//! * [`file_format`]: the `FILE:v1` object layout (Section 9.4).
//! * [`audit`]: the `AUDIT_EVENT:v1` hash chain of the key lifecycle audit log.
//! * [`provider`]: the backend-neutral cryptographic provider port.
//! * [`chain`]: the provider chain and the startup capability check (Sections 6.1, 6.2, 6.4).
//! * [`hybrid`]: the `X25519MLKEM768` post-quantum hybrid KEM composed from provider components.
//! * [`composite`]: RFC 10073 composite signatures (all three registry combinations).
//! * [`crypto_core`]: the sans-I/O cryptographic core—database fields, blind indexes, and log fields
//!   with encrypt-then-sign/MAC and verify-before-decrypt, and `WIRE:v1` envelopes (interface
//!   contracts, Execution Model).
//! * [`engine`]: the runtime engine and key resolver over the core: field policies, current and
//!   stored key versions, normalization for blind indexes, and a key cache.
//! * [`memory`]: in-memory reference adapter for the engine's ports (development and tests).
//! * [`files`]: `FILE:v1` objects in the core—constant-memory sealing, progressive and ranged
//!   opening with verification before release, and whole-file stream verification.
//! * [`wire`]: the `WIRE:v1` JSON envelope: strict parsing, serialization, and stream framing.
//!
//! Backends live in separate crates (first: `pqc-agility-provider-aws-lc`). Runtime operations,
//! the policy evaluator, and language bindings are added in later releases. Nothing in this crate
//! is ready for production use yet.

pub mod async_ports;
pub mod audit;
mod cache;
pub mod cbom;
pub mod chain;
pub mod checkpoint;
pub mod composite;
pub mod credentials;
pub mod crypto_core;
pub mod encoding;
pub mod engine;
pub mod erasure;
pub mod error;
pub mod file_format;
pub mod files;
pub mod hybrid;
pub mod ids;
pub mod json;
pub mod kem_dek;
pub mod key_import;
pub mod limits;
pub mod logging;
pub mod memory;
pub mod policy;
pub mod provider;
pub mod provisioning;
pub mod retention;
pub mod signed_inputs;
pub mod storage;
pub mod subject;
pub mod wire;

pub use error::Error;
