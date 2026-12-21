# pqc-agility-aws-client

AWS JSON 1.1 client shared by the PQC Agility AWS adapters (KMS key wrapping, Secrets Manager): SigV4, bounded retries, hybrid post-quantum TLS.

Part of **PQC Agility**, a library for post-quantum cryptographic agility of application data:
database fields, blind indexes, log fields, files, and messages between organizations, with
algorithms chosen by policy and recorded with every value, so deployments move between algorithms
without rewriting applications or data.

* Specification (Blueprint v8.2, interface contracts, conformance vectors):
  <https://github.com/pqc-agility/spec>
* Rust workspace, examples, and the list of crates:
  <https://github.com/pqc-agility/pqc-agility-rust>
* Python package: <https://github.com/pqc-agility/pqc-agility-python>

**Status:** `0.1.0-beta.3`, a pre-release for evaluation. Interfaces and byte formats may change before
1.0; do not protect production data with it yet.

Security issues: report privately through
<https://github.com/pqc-agility/pqc-agility-rust/security>.

License: Apache-2.0.
