-- Test users for crates/pqc-agility-store-mysql/tests (DISPOSABLE databases only; fixed test passwords).
-- Each user holds exactly one of the roles defined in spec/schema/mysql/09_roles_and_grants.sql,
-- plus the application-schema and development-store grants a deployment adds for itself.
DROP USER IF EXISTS 'pqca_rt'@'%', 'pqca_prov'@'%', 'pqca_erase'@'%', 'pqca_tamper'@'%', 'pqca_pol'@'%';
CREATE USER 'pqca_rt'@'%' IDENTIFIED BY 'rt-test-only';
CREATE USER 'pqca_prov'@'%' IDENTIFIED BY 'prov-test-only';
CREATE USER 'pqca_erase'@'%' IDENTIFIED BY 'erase-test-only';
CREATE USER 'pqca_pol'@'%' IDENTIFIED BY 'pol-test-only';
GRANT 'pqca_runtime' TO 'pqca_rt'@'%';
GRANT 'pqca_provisioning' TO 'pqca_prov'@'%';
GRANT 'pqca_erasure_operator' TO 'pqca_erase'@'%';
GRANT 'pqca_policy_admin' TO 'pqca_pol'@'%';
SET DEFAULT ROLE 'pqca_runtime' TO 'pqca_rt'@'%';
SET DEFAULT ROLE 'pqca_provisioning' TO 'pqca_prov'@'%';
SET DEFAULT ROLE 'pqca_erasure_operator' TO 'pqca_erase'@'%';
SET DEFAULT ROLE 'pqca_policy_admin' TO 'pqca_pol'@'%';
-- Application schema: wire replay state (owned by the application, Section 9.5).
GRANT SELECT, INSERT, UPDATE, DELETE ON `app_service_example`.`wire_replay_guard` TO 'pqca_rt'@'%';
GRANT SELECT, INSERT, UPDATE ON `app_service_example`.`wire_sequence_state` TO 'pqca_rt'@'%';
-- Application schema: storage binding (sidecar envelopes and an inline business table, Section 10).
GRANT SELECT, INSERT, UPDATE, DELETE ON `app_service_example`.`crypto_envelopes` TO 'pqca_rt'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON `app_service_example`.`customers_example` TO 'pqca_rt'@'%';
-- Development secret store: read by every service, written by the provisioner.
GRANT SELECT ON `security_keys_dev`.`dev_secret_store` TO 'pqca_rt'@'%';
GRANT SELECT, INSERT, DELETE ON `security_keys_dev`.`dev_secret_store` TO 'pqca_prov'@'%';
-- Test-only attacker with write access to the audit log, used to prove that chain verification
-- detects an altered event (no role in 09_roles_and_grants.sql may modify the log).
CREATE USER 'pqca_tamper'@'%' IDENTIFIED BY 'tamper-test-only';
GRANT SELECT, UPDATE ON `security_keys`.`key_lifecycle_audit_log` TO 'pqca_tamper'@'%';
GRANT SELECT, UPDATE ON `security_keys`.`audit_chain_head` TO 'pqca_tamper'@'%';
GRANT SELECT, DELETE ON `security_keys`.`audit_checkpoints` TO 'pqca_tamper'@'%';
