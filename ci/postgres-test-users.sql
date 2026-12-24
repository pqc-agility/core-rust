-- Test users for crates/pqc-agility-store-postgres/tests (DISPOSABLE databases only; fixed test passwords).
-- Each user holds exactly one of the roles defined in spec/schema/postgresql/09_roles_and_grants.sql,
-- plus the application-schema and development-store grants a deployment adds for itself.
DROP USER IF EXISTS pqca_rt, pqca_prov, pqca_erase, pqca_pol, pqca_tamper;
CREATE USER pqca_rt PASSWORD 'rt-test-only' IN ROLE pqca_runtime;
CREATE USER pqca_prov PASSWORD 'prov-test-only' IN ROLE pqca_provisioning;
CREATE USER pqca_erase PASSWORD 'erase-test-only' IN ROLE pqca_erasure_operator;
CREATE USER pqca_pol PASSWORD 'pol-test-only' IN ROLE pqca_policy_admin;
-- Application schema: wire replay state and storage binding (owned by the application).
GRANT USAGE ON SCHEMA app_service_example TO pqca_rt;
GRANT SELECT, INSERT, UPDATE, DELETE ON app_service_example.wire_replay_guard TO pqca_rt;
GRANT SELECT, INSERT, UPDATE ON app_service_example.wire_sequence_state TO pqca_rt;
GRANT SELECT, INSERT, UPDATE, DELETE ON app_service_example.crypto_envelopes TO pqca_rt;
GRANT SELECT, INSERT, UPDATE, DELETE ON app_service_example.customers_example TO pqca_rt;
-- Development secret store: read by every service, written by the provisioner.
GRANT USAGE ON SCHEMA security_keys_dev TO pqca_rt, pqca_prov;
GRANT SELECT ON security_keys_dev.dev_secret_store TO pqca_rt;
GRANT SELECT, INSERT, DELETE ON security_keys_dev.dev_secret_store TO pqca_prov;
-- Test-only attacker with write access to the audit log, used to prove that chain verification
-- detects an altered event (no role in 09_roles_and_grants.sql may modify the log).
CREATE USER pqca_tamper PASSWORD 'tamper-test-only';
GRANT USAGE ON SCHEMA security_keys TO pqca_tamper;
GRANT SELECT, UPDATE ON security_keys.key_lifecycle_audit_log TO pqca_tamper;
-- ... and the rights to rebuild the chain (move the head) and delete checkpoint rows, to prove that
-- signed checkpoints detect a rebuilt chain.
GRANT SELECT, UPDATE ON security_keys.audit_chain_head TO pqca_tamper;
GRANT SELECT, DELETE ON security_keys.audit_checkpoints TO pqca_tamper;
