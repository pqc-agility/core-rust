# Security Policy

## Supported versions

The library has not been released yet. Security fixes are made on the `main` branch only. Once releases begin, this section lists the release lines that receive fixes.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, pull request, or discussion for a suspected vulnerability.

A useful report includes:

* the affected crate, function, or adapter, and the commit;
* the impact (for example, a verification bypass, plaintext or key exposure, or a crash on untrusted input);
* steps or a minimal test that reproduces it;
* whether the issue is already public.

Reports are acknowledged as soon as possible, normally within seven days. Fixes are developed in a private advisory, released, and then disclosed with credit to the reporter unless anonymity is requested.

## Scope

In scope:

* Cryptographic errors: verification skipped or performed after decryption, signatures or MACs accepted for the wrong binding, record, or data subject, nonce or IV reuse, downgrade to an algorithm the key metadata does not name, weak or predictable randomness.
* Exposure of plaintext, key material, or blind-index keys through errors, logs, debug output, or memory not wiped as documented.
* Policy enforcement: a profile's restrictions or `require_validated_module` bypassed, an algorithm accepted that the registry marks `legacy_verify_only`.
* Erasure and retention: a subject key surviving erasure, a tombstone bypassed, a cleared blind index restored.
* Storage adapters: SQL injection, privilege beyond the documented roles, audit-chain tampering that verification does not detect.
* Panics, unbounded memory, or excessive work on untrusted input (wire envelopes, files, stored values).
* Unsafe code in `pqc-agility-provider-openssl/src/ffi.rs`.

Out of scope:

* Vulnerabilities in dependencies, unless the way this library uses them makes them exploitable (report those upstream; a note here is welcome).
* Development and test material: the `dev_database_table` secret store (refused by the production profile) and the fixed test passwords in `ci/`.
* Deployments that disable documented safeguards (for example, running without TLS to the database or granting roles beyond `09_roles_and_grants.sql`).

## Security practices

* Library code may not panic, index without checks, or use `unsafe` outside the OpenSSL FFI module; Clippy enforces these rules in CI.
* Every SQL statement is prepared; a source scan enforces it in CI.
* Dependencies are checked in CI with `cargo deny` (RustSec advisories, licenses, sources, duplicate versions) and `cargo audit`; CI generates a CycloneDX SBOM for every crate on each run, and releases will carry it.
* The rules every implementation follows are in the specification's [engineering standards](https://github.com/pqc-agility/spec/blob/main/docs/engineering-standards.md); the threat model is in the blueprint.
