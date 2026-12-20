# PQC Agility — Rust Core (`core-rust`)

The shared, memory-safe Rust core of the PQC Agility library, implementing the normative specification in [`pqc-agility/spec`](https://github.com/pqc-agility/spec) (Blueprint v8.2, Part II). Language bindings for Node.js, .NET, JVM languages, Python, Go, PHP, Ruby, and others will call this core through FFI, alongside native implementations that pass the same conformance vectors (Blueprint Sections 6.3 and 6.4).

> **Status: early development — not for production use.** The current release implements the deterministic byte formats and identifier rules of the specification, the provider chain, and two cryptographic backends (`aws-lc-rs` and RustCrypto) that together cover every algorithm in the NIST profile. The sans-I/O core protects and opens database fields, blind indexes, log fields, wire envelopes, and files; the runtime engine and key resolver serve fields (including Mode C per-data-subject keys with erasure), standalone and compound blind indexes, log fields, wire envelopes, and files (streaming protection, whole-file and progressive opening, ranged reads) through storage ports (in-memory adapter so far).

## What Is Implemented

| Module | Specification | Verified by |
| :--- | :--- | :--- |
| `encoding` | Canonical length-prefixed encoding (Section 9.1) | `canonical-v1.json` (all 11 vectors, generic runner) |
| `ids` | UUID normalization, `key_label` rule, `record_pk` canonical and sidecar forms (Sections 8.1, 9.1, 10) | `identifiers-v1.json` |
| `signed_inputs` | Typed builders for `DB_FIELD:v1`, `BLIND_INDEX:v1`, `WIRE:v1`, `LOG_FIELD:v1` (Sections 9.3, 9.5, 9.7) | `db-field-001..003`, `blind-index-001`, `wire-001..002`, `log-field-001` |
| `kem_dek` | `KEM_DEK:v1` data-key derivation, HKDF-SHA-256 (Section 9.2) | `kem-dek-001` |
| `file_format` | `FILE:v1` header, chunk hashes, signed input, footer, object framing (Section 9.4) | `file-001` |
| `audit` | `AUDIT_EVENT:v1` hash chain (interface contracts, Section 4.4) | `audit-chain-001` |
| `provider` | Backend-neutral `CryptoProvider` port (interface contracts 4.2): opaque `KeyHandle`s bound to one provider and one algorithm, incremental hashing, key import and export; algorithms named by registry `algorithm_name` | Backend tests, including key-isolation tests |
| `chain` | Provider chain and startup capability check, with the validated-module requirement (Sections 6.1, 6.2, 6.4) | Checked against the `nist_default` settings of policy pack 2026.12.4 |
| `hybrid` | `X25519MLKEM768` composed from provider components; `Z' = Z_MLKEM \|\| Z_X25519` into `KEM_DEK:v1` (Section 9.2) | Round trip, tamper test |
| `composite` | RFC 10073 `MLDSA65-Ed25519-SHA512`, `MLDSA87-Ed448-SHAKE256`, and opt-in `MLDSA87-ECDSA-P384-SHA512` (Section 9.2) | RFC 10073 published test vectors (all three combinations, with and without context, private-key round trip); round trips, component-stripping and cross-provider tests |
| `crypto_core` | Sans-I/O core (contracts, Execution Model): database fields, blind indexes, log fields, and `WIRE:v1` envelopes (receiver verification order of Section 9.5, replay state passed in); Modes A, B (KEM envelope, writer cannot read), and C; encrypt-then-sign/MAC, verify-before-decrypt, lock-step bindings, key-status rules, uniform `CryptoError` (Sections 9.2, 9.3, 9.7) | `tests/crypto_core.rs` (RustCrypto crate): every tamper case over a two-provider chain, with a spy proving nothing is decrypted after a failed verification |
| `wire` | `WIRE:v1` JSON envelope: schema-strict parsing (unknown fields and versions, `uint64` as JSON numbers, non-canonical UUIDs, and channel-required fields are rejected), serialization, WebTransport length-prefix framing | `wire-envelope-v1.json` (all 10 cases); seal/open on all four channels |
| `files` | `FILE:v1` objects in the core: constant-memory sealing; progressive and ranged opening that verifies the file signature over the chunk-hash list before anything else (including Mode B decapsulation) and each chunk's hash before releasing its plaintext; whole-file stream verification (Section 9.4) | Chunk-boundary sizes, counter continuity, Mode B and hybrid, ranged reads, reordered/modified/truncated chunks, altered headers and footers, algorithm cross-checks |
| `engine`, `async_ports` | Runtime engine (`AsyncEngine`, and the blocking `Engine` driving the same logic) and key resolver over the core: field policies, current key version to write and stored version to read, blind-index normalization rules, key cache with TTL and invalidation, fingerprint checks of private keys against registered public keys; wire envelopes with channel policies, counterparties resolved by `partner_org_id`, partner public keys, and a replay store (contracts, Section 1) | `tests/engine.rs` (RustCrypto crate): search, rotation across versions, cache expiry, policy enforcement, write-only Mode B, composite and hybrid key sets, mismatched key material; `tests/engine_wire.rs`: two organizations exchanging b2b and WebSocket messages, replay, endpoint binding, sequences, unknown or suspended partners, policy direction, stale timestamps, internal traffic |
| `policy` | Policy resolution and evaluation over a snapshot built from a data pack or a database (Sections 7.3–7.5): per-publication rules over time, strictest status wins, earliest milestone, checks for new key versions (including the profile's minimum NIST security category, Section 7.7), findings with severities | `policy-resolution-v1.json` (all algorithm and milestone cases); `tests/conformance.rs` (new-key checks, scheduled restrictions, internal due dates) |
| `logging` | Structured security events (Section 9.6): every failure recorded with its reason code under the correlation identifier returned with the error; successes of protection changes; no-op, JSON-lines, and in-memory sinks; never plaintext, keys, values, or record keys | unit tests; engine tests (correlation identifiers, audited successes, JSON lines without plaintext) |
| `limits` | Size limits (Section 9.9), checked before decoding, parsing, or cryptographic work | unit boundaries; engine tests |
| `pqc-agility-store-postgres` (crate) | PostgreSQL 19 store adapter (schema `spec/schema/postgresql`): every runtime port, the provisioning service (history, audit chain, rotation jobs, policy evaluation), the retention-aware erasure service, the sidecar and inline bindings with rotation reads, and the development store; request, result, and layout types shared with the MySQL adapter through the core; bounded connection pool; TLS over rustls with aws-lc-rs (hybrid X25519MLKEM768 key exchange preferred); prepared statements only | adapter conformance suite (sidecar and inline) and the provisioning, erasure, and binding tests ported from MySQL, on PostgreSQL 19 (CI job `postgres`); prepared-statement source scan |
| `pqc-agility-ffi` (crate) and `bindings/python` | C ABI for language bindings (`include/pqc_agility.h`): engine and provisioning handles driven by named operations with JSON requests, so new operations never change the ABI; configured by the deployment configuration schema v1 (`spec/interfaces/schemas/deployment-config-v1.schema.json`), parsed strictly (unknown keys and options this build lacks are refused by name); database credentials only from the environment; returned strings wiped on free; no panic crosses the boundary; `unsafe` only in `src/abi.rs`. Python package over the C ABI through cffi (ABI mode). The development secret store requires `"profile": "development"`; a production secret store adapter is still to come | header checked against the exports; boundary tests; Python tests end to end on PostgreSQL 19 (CI job `postgres`), including concurrent use of one handle |
| `pqc-agility-adapter-conformance` (crate) | Runs the spec's adapter scenarios (`conformance/adapters`) against any implementation of the storage ports, one implementation per database role | in-memory adapters; MySQL 8.4 (sidecar and inline); a faulty adapter must fail; catalogue completeness |
| `storage` | Storage binding port (Section 10): stored text form per key version (`HEX` / `BASE64`), record-key forms, `StorageBinding` and `RotationSource` ports, memory adapter; the engine's `rotate_batch` moves values to a new key version and `validate_batch` / `count_values` check them before cutover (Section 11) | unit tests (encodings, record keys, lookup, per-label clearing) |
| `retention` | Retention decisions for erasure (Section 9.8): a label is erasable when every application-supplied constraint covering it has ended and no legal hold applies; date arithmetic | unit tests (dates, constraint combination, triggers, legal holds) |
| `memory` | In-memory reference adapter for the engine's ports, with development-only provisioning of lock-step key version sets | Engine tests |

## Adapters

| Crate | Port | Notes |
| :--- | :--- | :--- |
| `pqc-agility-store-mysql` | Metadata, field and wire policies, counterparties, replay state, subject keys (MySQL 8.4) | Blocking (`mysql` 28, rustls over aws-lc-rs with hybrid `X25519MLKEM768` preferred), prepared statements only (a test rejects text-protocol calls), schema names validated, errors carry MySQL codes only; public keys loaded by reference and checked against their SHA-256 fingerprints; duplicate replay records and concurrent sequence advances are detected (conditional `UPDATE` or primary-key `INSERT`, retried on deadlock). TLS required by default. `binding` module: storage binding adapters (sidecar `crypto_envelopes` and inline columns, transaction-scoped writes, blind-index lookup and per-subject clearing). `erasure` module: retention-aware erasure (application-supplied constraints, deferred and scheduled erasure per label, tombstones, cancellation, restore replay) under the erasure operator role. `policy` module: policy snapshot loader and assignment resolution; validated-module findings read the provider inventory that `MySqlStore::record_inventory` writes. `provisioning` module: policy enforcement for new key versions, profile assignment, policy evaluation into transition actions (with out-of-band change detection) and their workflow; key versions, status transitions, counterparties, policies, and rotation jobs (two-person approval), each one transaction with history snapshots and a hash-chained audit event, plus audit-chain verification. `dev` module: development secret store, its writer, and a minimal provisioner for local work. Tested in CI against MySQL 8.4 with one role per user (`pqca_runtime`, `pqca_provisioning`, `pqca_erasure_operator`; `ci/mysql-test-users.sql`). |
| `pqc-agility-objectstore-s3` | `RangeReader` (file objects) | S3-compatible object storage: ranged reads pinned to the object's `ETag` (`If-Match`), exact `206` responses, small-object upload; tested in CI against SeaweedFS, which verifies SigV4. |
| `pqc-agility-aws-sigv4` | (shared) | AWS Signature Version 4 and credentials for the AWS adapters, checked against AWS's published examples. |
| `pqc-agility-keywrap-awskms` | `IKeyWrapper` (Mode C KEKs) | AWS KMS; the KEK never leaves KMS. Blocking I/O (`ureq`, rustls over aws-lc-rs with hybrid `X25519MLKEM768` preferred) with SigV4 signing implemented here and checked against AWS's published examples; encryption context binds each wrapped key to its purpose key version; FIPS endpoint option; credentials from a pluggable source (environment by default); settings from `PQCA_AWS_KMS_*`. Tested in CI against the `local-kms` emulator (an emulator does not prove IAM or key-policy behaviour; verify against a real account before release). |
| `pqc-agility-keywrap-transit` | `IKeyWrapper` (Mode C KEKs) | HashiCorp Vault / OpenBao Transit; the KEK never leaves Transit. Blocking I/O (`ureq`, rustls over aws-lc-rs with hybrid `X25519MLKEM768` preferred); HTTPS only, no redirects, bounded timeouts and retries, response size limit; token from a file (Vault Agent / OpenBao Agent sink) or static; settings from `PQCA_TRANSIT_*`. Tested against OpenBao 2.7.3 and Vault 2.2.2 in CI (`tests/transit.rs`: Mode C round trip, version binding, tampering, rotation and re-wrap, erasure, least-privilege token, unreachable server). |

## Backends

| Crate | Algorithms | Not supported (needs another backend) |
| :--- | :--- | :--- |
| `pqc-agility-provider-aws-lc` (FIPS-capable) | AES-256-CTR, HMAC-SHA256/384/512, SHA-256/384/512, HKDF-SHA-256, AES-256-KW, ML-KEM-768/1024, X25519, ML-DSA-65/87, Ed25519 | SLH-DSA, KMAC256, Ed448, ECDSA-P384, XChaCha20 |
| `pqc-agility-provider-rustcrypto` (not validated) | All of the above, plus SLH-DSA-SHA2-128s/192s/256s, KMAC256, Ed448 (experimental: pre-release crate), ECDSA-P384, XChaCha20, SHAKE256 | — |
| `pqc-agility-provider-openssl` (OpenSSL 3.5+; FIPS provider capable) | AES-256-CTR, AES-256-KW, HMAC-SHA256/384/512, KMAC256, SHA-256/384/512, SHAKE256, HKDF-SHA-256, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/192s/256s, Ed25519, Ed448, ECDSA-P384, X25519 (default configuration only) | XChaCha20; X25519 when the FIPS provider is enforced |

A chain of `aws-lc-rs` followed by RustCrypto resolves the whole `nist_default` profile: `aws-lc-rs` serves what it supports, RustCrypto serves SLH-DSA and KMAC256, and the ECDSA and Ed448 composites take ML-DSA from `aws-lc-rs` and the classical component from RustCrypto.

**Portability.** Both backends use the stored private-key formats of Blueprint Section 9.2, so a key written by one loads in the other. `tests/cross_provider.rs` checks identical outputs for deterministic algorithms, cross-backend encapsulation and signature verification, hybrid KEMs and composites built from components of both backends, and stored-key transfer.

**End-to-end flows.** `tests/end_to_end.rs` runs encrypt-then-MAC (HMAC-SHA512) and encrypt-then-sign (ML-DSA-65, ML-DSA-87, `MLDSA65-Ed25519-SHA512`) for database fields in Mode A, and Mode B envelopes with ML-KEM-768 and `X25519MLKEM768`. Each stored field is altered in 12 or more ways (ciphertext, IV, tag, row, column, table, row version, key version, organization, KEM ciphertext); every alteration must fail verification, and a spy provider confirms that nothing is decrypted or decapsulated after a failed verification. These flows are reference implementations; the runtime engine will be held to the same tests.

Both backends are checked with published known-answer tests (NIST SP 800-38A F.5.5, RFC 4231, RFC 5869, RFC 3394 §4.6, RFC 8032 for Ed25519 and Ed448, and NIST SP 800-185 KMAC samples), the specification's `db-field-001` and `kem-dek-001` vectors, and round trips with registry sizes for ML-KEM, ML-DSA, and SLH-DSA. RustCrypto's ECDSA P-384 signatures are verified by `aws-lc-rs` and vice versa.

**NIST ACVP vectors** (`tests/acvp.rs`, from the specification's `conformance/vectors/external/acvp/`): through the provider port on both backends—stored-key import with the FIPS 203 hash check, public keys from seeds, decapsulation including implicit rejection, encapsulation-key checks, and ML-DSA and SLH-DSA verification; and directly against the RustCrypto libraries—key generation from seeds, deterministic encapsulation, and deterministic or given-randomness ML-DSA signing. Signing through the provider port is always hedged with fresh randomness, so those modes are deliberately not part of it.

**FIPS mode.** Build with `--no-default-features --features fips` to link the AWS-LC FIPS module (requires CMake and Go). The provider then reports as validated only AES, HMAC, SHA-2, HKDF, AES Key Wrap, and ML-KEM. ML-DSA is not reported as validated until its inclusion in the module's certificate is confirmed. The FIPS module rejects ML-DSA context strings, so RFC 10073 composites are unavailable in FIPS mode. On Windows, the default build uses prebuilt NASM objects, so NASM does not need to be installed.

**OpenSSL FIPS provider.** The OpenSSL backend discovers its algorithms at startup under the OpenSSL configuration in effect. With the FIPS provider activated and `default_properties = fips=yes`, every operation runs inside the FIPS provider, `OpenSslProvider::new_fips()` succeeds, and the post-quantum and symmetric algorithms are reported as validated (OpenSSL FIPS Provider 3.5.9, CMVP #5586). Unlike the AWS-LC FIPS module, it accepts ML-DSA context strings, so RFC 10073 composites use validated ML-DSA. X25519 is not offered by the FIPS provider; the chain takes it from another backend, which is allowed for the classical half of a hybrid. With the validated-module requirement on, a chain of OpenSSL (FIPS) followed by RustCrypto resolves the whole `nist_default` profile with every post-quantum and symmetric algorithm served by the FIPS provider. The crate is outside the default workspace members because it needs OpenSSL 3.5+ development files: `ci/build-openssl-fips.sh` builds OpenSSL 3.5.9 with the FIPS provider, and `ci/test-openssl.sh` runs the tests in the default configuration, with the FIPS provider enforced, and (with `VALGRIND=1`) under Valgrind. Building from source exercises the validated code; a deployment is compliant only with a FIPS provider built and installed as its security policy requires.

## Roadmap
1. **More backends**: the `openssl` crate (OpenSSL FIPS provider).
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
* Rust 1.89 or later (edition 2024).
* Unsafe code is forbidden across the workspace (`unsafe_code = "forbid"`), with one exception so far: the OpenSSL provider's `src/ffi.rs`, which calls the OpenSSL 3.5 functions the `openssl` crate does not yet expose safely (KEM encapsulation, message signing with a context string, SLH-DSA keys, KMAC, FIPS status). Every `unsafe` block holds one operation with a `// SAFETY:` comment, every OpenSSL object is freed on drop, and CI runs the crate under Valgrind. The rules are in the [engineering standards](https://github.com/pqc-agility/spec/blob/main/docs/engineering-standards.md#32-unsafe-code); the C ABI crate will be the second exception.
* **No panics in library code.** `unwrap`, `expect`, `panic!`, `unreachable!`, unchecked indexing and slicing, and unchecked arithmetic are denied by workspace Clippy lints; every failure is returned as an error. Tests may panic (a failed assertion is a test failure).

## Continuous Integration
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs formatting, Clippy with warnings as errors, and the full test suite on Linux, Windows, and macOS, plus a build and test on the minimum supported Rust version and a Linux build and test of the `aws-lc-rs` backend in FIPS mode. A separate job builds OpenSSL 3.5.9 with its FIPS provider and runs the OpenSSL backend in the default configuration, with the FIPS provider enforced, and under Valgrind.

[`.github/workflows/supply-chain.yml`](.github/workflows/supply-chain.yml) runs on every change and weekly: `cargo deny` (RustSec advisories, licenses, registries and git sources, duplicate versions; exceptions documented in [`deny.toml`](deny.toml)), `cargo audit --deny warnings` ([`.cargo/audit.toml`](.cargo/audit.toml)), and a CycloneDX 1.6 SBOM per crate, published as a build artifact.

[`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) fuzzes every parser and decoder that handles untrusted bytes with `cargo fuzz` (libFuzzer, AddressSanitizer): wire envelopes, `FILE:v1` objects in both verification modes, database, log, and Mode C fields from arbitrary stored bytes and text, text decoders (encodings, record keys, inventory JSON, UUIDs, key labels, normalization), policy packs, and key import into each provider. Each target runs 60 seconds on every change and 10 minutes weekly; targets are in [`fuzz/`](fuzz).

The `mariadb` CI job runs every `pqc-agility-store-mysql` test, including the adapter conformance suite, against MariaDB 12.3 LTS with the generated schema in `spec/schema/mariadb`: the MySQL store adapter supports both databases.

## Security
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License
[Apache License 2.0](LICENSE).
