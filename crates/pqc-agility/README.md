# pqc-agility

PQC Agility for Rust: the engine and the provisioning service built from a deployment
configuration file, the same file the Python and PHP packages read.

```rust
use pqc_agility::{Engine, FieldContext, FromConfig};

let config = std::fs::read_to_string("pqc-agility.json")?;
let engine = Engine::from_config(&config)?;
let email = FieldContext {
    table: "customers".into(),
    column: "email".into(),
    record_pk: vec!["0190f1a2-7c00-7a11-9b22-0123456789ab".into()],
    row_version: None,
};
let protected = engine.protect_field(&email, b"alice@example.com", None)?;
let stored = engine.to_stored(&protected)?; // text for the row's columns
```

Working examples, run against PostgreSQL by `crates/pqc-agility-examples/run.sh`:
<https://github.com/pqc-agility/pqc-agility-rust/tree/main/crates/pqc-agility-examples>.

Part of **PQC Agility**, a library for post-quantum cryptographic agility of application data:
database fields, blind indexes, log fields, files, and messages between organizations, with
algorithms chosen by policy and recorded with every value, so deployments move between algorithms
without rewriting applications or data.

* Specification (Blueprint v8.2, interface contracts, conformance vectors, configuration schema):
  <https://github.com/pqc-agility/spec>
* Rust workspace and the list of crates:
  <https://github.com/pqc-agility/pqc-agility-rust>

**Status:** a pre-release for evaluation. Interfaces and byte formats may change before 1.0; do
not protect production data with it yet.

Security issues: report privately through
<https://github.com/pqc-agility/pqc-agility-rust/security>.

License: Apache-2.0.
