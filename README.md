# PQC Agility — Rust Core (`core-rust`)

The shared, memory-safe Rust core of the PQC Agility library, implementing the normative specification in [`pqc-agility/spec`](https://github.com/pqc-agility/spec) (Blueprint v8.2, Part II). Language bindings for Node.js, .NET, JVM languages, Python, Go, PHP, Ruby, and others will call this core through FFI, alongside native implementations that pass the same conformance vectors (Blueprint Sections 6.3 and 6.4).

> **Status: early development — not for production use.** The current release implements the deterministic byte formats and identifier rules of the specification and is verified against its conformance vectors. Cryptographic operations are not implemented yet.

## What Is Implemented

| Module | Specification | Verified by |
| :--- | :--- | :--- |
| `encoding` | Canonical length-prefixed encoding (Section 9.1) | `canonical-v1.json` (all 11 vectors, generic runner) |
| `ids` | UUID normalization, `key_label` rule, `record_pk` canonical and sidecar forms (Sections 8.1, 9.1, 10) | `identifiers-v1.json` |
| `signed_inputs` | Typed builders for `DB_FIELD:v1`, `BLIND_INDEX:v1`, `WIRE:v1`, `LOG_FIELD:v1` (Sections 9.3, 9.5, 9.7) | `db-field-001..003`, `blind-index-001`, `wire-001..002`, `log-field-001` |
| `kem_dek` | `KEM_DEK:v1` data-key derivation, HKDF-SHA-256 (Section 9.2) | `kem-dek-001` |
| `file_format` | `FILE:v1` header, chunk hashes, signed input, footer, object framing (Section 9.4) | `file-001` |
| `audit` | `AUDIT_EVENT:v1` hash chain (interface contracts, Section 4.4) | `audit-chain-001` |

## Roadmap
1. **Provider chain** (`ICryptoProvider`): AES-256-CTR, HMAC, KMAC, AES Key Wrap; ML-KEM, ML-DSA, SLH-DSA; hybrid KEM and RFC 10073 composite signatures; selectable backends—`aws-lc-rs` (FIPS), the `openssl` crate (OpenSSL FIPS provider), and RustCrypto—with the startup capability check (Sections 6.1, 6.2, 6.4).
2. **Runtime operations** (`ICryptoAgilityEngine`): fields, blind indexes, files, log fields, and wire envelopes, including the `wire-envelope-v1.json` suite.
3. **Policy evaluator**, verified by `policy-resolution-v1.json`.
4. **C ABI** and the first language bindings.

## Conformance Vectors
The specification repository is included as a git submodule at [`spec/`](spec), pinned to a specific commit, so the tests always run against an exact, reviewable version of the vectors.

```bash
git clone --recurse-submodules https://github.com/pqc-agility/core-rust.git
cd core-rust
cargo test

# Test against a different checkout of the specification
PQCA_SPEC_DIR=/path/to/spec cargo test
```

Updating the pinned specification is an explicit, reviewed change: `git submodule update --remote spec`, then `cargo test`, then commit.

## Requirements
* Rust 1.85 or later (edition 2024).
* Unsafe code is forbidden across the workspace (`unsafe_code = "forbid"` workspace lint); the future C ABI will live in a separate crate.

## Continuous Integration
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs formatting, Clippy with warnings as errors, and the full test suite on Linux, Windows, and macOS, plus a build and test on the minimum supported Rust version.

## License
[Apache License 2.0](LICENSE).
