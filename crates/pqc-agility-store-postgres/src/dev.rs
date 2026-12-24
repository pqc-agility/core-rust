//! **Development and test only.** Key material in `security_keys_dev.dev_secret_store` and a
//! provisioner that writes lock-step key sets and field policies with prepared statements.
//! Production deployments use a real secret store (`ISecretKeyStore` adapters) and a
//! provisioning service (history snapshots, audit chain, approvals), which this module does not
//! replace.

use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{SecretKeyStore, SecretKeyWriter, StoreError, StoreResult};
use pqc_agility_core::memory::{KeySetSpec, generate_key_material};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{PgPool, col, db, epoch_ms, ident, ouid, uid};

/// `secret_store_provider` of the development store (refused by the production profile).
pub const PROVIDER_ID: &str = "dev_database_table";

/// Key material in `dev_secret_store`; the reference is the `secret_id`.
pub struct DevSecretStore {
    pool: PgPool,
    select: String,
    insert: String,
}

impl std::fmt::Debug for DevSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DevSecretStore")
    }
}

impl DevSecretStore {
    /// Uses `schema` (normally `security_keys_dev`).
    pub fn new(pool: PgPool, schema: &str) -> StoreResult<Self> {
        let s = ident(schema)?;
        Ok(Self {
            pool,
            select: format!(
                "SELECT secret_value_b64 FROM {s}.dev_secret_store WHERE secret_id = $1"
            ),
            insert: format!(
                "INSERT INTO {s}.dev_secret_store (secret_id, secret_kind, algorithm_name, secret_value_b64, \
                 created_datetime, created_datetime_epoch) VALUES ($1, $2, $3, $4, $5, $6)"
            ),
        })
    }

    /// Stores material under `id` and returns the reference.
    pub fn put(
        &self,
        kind: &str,
        algorithm: &str,
        material: &[u8],
        id: String,
    ) -> StoreResult<String> {
        let now = SystemTime::now();
        let value = Zeroizing::new(B64.encode(material));
        let mut c = self.pool.get()?;
        c.client()?
            .execute(
                &self.insert,
                &[
                    &uid(&id)?,
                    &kind,
                    &algorithm,
                    &value.as_str(),
                    &now,
                    &epoch_ms(now),
                ],
            )
            .map_err(db)?;
        Ok(id)
    }
}

/// The development store as a [`SecretKeyWriter`] for the provisioning service (development and
/// tests only; the production profile refuses it).
pub struct DevSecretWriter {
    store: Arc<DevSecretStore>,
    chain: Arc<ProviderChain>,
    delete: String,
}

impl std::fmt::Debug for DevSecretWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DevSecretWriter")
    }
}

impl DevSecretWriter {
    /// Writes to `store`; `schema` is the store's schema (normally `security_keys_dev`).
    pub fn new(
        store: Arc<DevSecretStore>,
        chain: Arc<ProviderChain>,
        schema: &str,
    ) -> StoreResult<Self> {
        let s = ident(schema)?;
        Ok(Self {
            store,
            chain,
            delete: format!("DELETE FROM {s}.dev_secret_store WHERE secret_id = $1"),
        })
    }
}

impl SecretKeyWriter for DevSecretWriter {
    fn provider_id(&self) -> &str {
        PROVIDER_ID
    }

    fn store(&self, kind: &str, algorithm: &str, material: &[u8]) -> StoreResult<String> {
        let now = u64::try_from(epoch_ms(SystemTime::now())).unwrap_or(0);
        let id = self
            .chain
            .new_uuid_v7(now)
            .ok_or(StoreError::unavailable("random"))?;
        self.store.put(kind, algorithm, material, id)
    }

    fn destroy(&self, reference: &str) -> StoreResult<()> {
        let mut c = self.store.pool.get()?;
        c.client()?
            .execute(&self.delete, &[&uid(reference)?])
            .map_err(db)?;
        Ok(())
    }
}

impl SecretKeyStore for DevSecretStore {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        let mut c = self.pool.get()?;
        let row = c
            .client()?
            .query_opt(&self.select, &[&uid(reference)?])
            .map_err(db)?
            .ok_or(StoreError::data("secret not found"))?;
        let value: Zeroizing<String> = Zeroizing::new(col(&row, 0)?);
        B64.decode(value.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| StoreError::data("secret is not Base64"))
    }
}

/// Registers development key sets and field policies (development and tests only).
pub struct DevProvisioner {
    pool: PgPool,
    k: String,
    actor_id: Uuid,
    secrets: Arc<DevSecretStore>,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for DevProvisioner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DevProvisioner")
    }
}

fn hex_sha256(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

impl DevProvisioner {
    /// `keys_schema` is normally `security_keys`; `actor_id` is recorded in the audit columns.
    pub fn new(
        pool: PgPool,
        keys_schema: &str,
        actor_id: &str,
        secrets: Arc<DevSecretStore>,
        chain: Arc<ProviderChain>,
    ) -> StoreResult<Self> {
        Ok(Self {
            pool,
            k: ident(keys_schema)?.to_owned(),
            actor_id: uid(actor_id)?,
            secrets,
            chain,
        })
    }

    fn uuid(&self) -> StoreResult<String> {
        self.chain
            .new_uuid_v7(u64::try_from(epoch_ms(SystemTime::now())).unwrap_or(0))
            .ok_or(StoreError::unavailable("random"))
    }

    fn generate(&self, algorithm: &str) -> StoreResult<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        generate_key_material(&self.chain, algorithm)
            .map_err(|_| StoreError::invalid_input(format!("cannot generate {algorithm}")))
    }

    /// Generates and registers a lock-step key set (encryption, signature or MAC, optional blind
    /// index, optional Mode C KEK) in one transaction.
    pub fn provision(&self, b: &Binding, spec: &KeySetSpec) -> StoreResult<()> {
        let (enc_secret, enc_public) = match &spec.kem {
            None => (self.generate(&spec.cipher)?.0, None),
            Some(kem) => {
                let (s, p) = self.generate(kem)?;
                (s, Some(p))
            }
        };
        let enc_alg = spec.kem.as_deref().unwrap_or(&spec.cipher);
        let enc_ref = self
            .secrets
            .put("private_key", enc_alg, &enc_secret, self.uuid()?)?;
        let enc_pub_ref = match &enc_public {
            Some(p) => Some(self.secrets.put("public_key", enc_alg, p, self.uuid()?)?),
            None => None,
        };
        let kek_ref = if spec.subject_kek {
            Some(self.secrets.put(
                "symmetric_key",
                "AES-256-KW",
                &self.generate("AES-256-KW")?.0,
                self.uuid()?,
            )?)
        } else {
            None
        };
        let (ds_secret, ds_public) = self.generate(&spec.ds_algorithm)?;
        let ds_ref =
            self.secrets
                .put("private_key", &spec.ds_algorithm, &ds_secret, self.uuid()?)?;
        let ds_pub_ref = if ds_public.is_empty() {
            None
        } else {
            Some(
                self.secrets
                    .put("public_key", &spec.ds_algorithm, &ds_public, self.uuid()?)?,
            )
        };
        let bi = match &spec.blind_index {
            Some(alg) => Some((
                alg.clone(),
                self.secrets
                    .put("symmetric_key", alg, &self.generate(alg)?.0, self.uuid()?)?,
            )),
            None => None,
        };

        let now = SystemTime::now();
        let epoch = epoch_ms(now);
        let org = ouid(b.org_id.as_deref())?;
        let version = i64::from(b.key_version);
        let k = &self.k;
        let mut conn = self.pool.get()?;
        let mut tx = conn.client()?.transaction().map_err(db)?;
        let algorithm_id = |tx: &mut postgres::Transaction<'_>, name: &str| -> StoreResult<Uuid> {
            let row = tx
                .query_opt(
                    &format!("SELECT algorithm_id FROM {k}.crypto_algorithm_registry WHERE algorithm_name = $1"),
                    &[&name],
                )
                .map_err(db)?
                .ok_or(StoreError::invalid_input(format!("algorithm {name} is not in the registry")))?;
            col(&row, 0)
        };
        let cipher_id = algorithm_id(&mut tx, &spec.cipher)?;
        let kem_id = spec
            .kem
            .as_deref()
            .map(|n| algorithm_id(&mut tx, n))
            .transpose()?;
        let ds_id = algorithm_id(&mut tx, &spec.ds_algorithm)?;
        tx.execute(
            &format!(
                "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, encryption_algorithm_id, \
                 kem_algorithm_id, secret_store_provider, secret_key_ref, subject_kek_ref, public_key_ref, public_key_fingerprint, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)"
            ),
            &[
                &uid(&self.uuid()?)?,
                &org,
                &b.key_label,
                &version,
                &cipher_id,
                &kem_id,
                &PROVIDER_ID,
                &enc_ref,
                &kek_ref,
                &enc_pub_ref,
                &enc_public.as_deref().map(hex_sha256),
                &now,
                &epoch,
                &self.actor_id,
            ],
        )
        .map_err(db)?;
        let ds_fp = ds_pub_ref.as_ref().map(|_| hex_sha256(&ds_public));
        tx.execute(
            &format!(
                "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, ds_algorithm_id, \
                 secret_store_provider, signing_key_ref, verification_key_ref, public_key_fingerprint, created_datetime, \
                 created_datetime_epoch, created_by_sm_memb_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
            ),
            &[
                &uid(&self.uuid()?)?,
                &org,
                &b.key_label,
                &version,
                &ds_id,
                &PROVIDER_ID,
                &ds_ref,
                &ds_pub_ref,
                &ds_fp,
                &now,
                &epoch,
                &self.actor_id,
            ],
        )
        .map_err(db)?;
        if let Some((alg, bi_ref)) = bi {
            let bi_id = algorithm_id(&mut tx, &alg)?;
            tx.execute(
                &format!(
                    "INSERT INTO {k}.message_blind_index_keys (mbik_id, org_id, key_label, key_version, blind_index_algorithm_id, \
                     secret_store_provider, bi_key_ref, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
                ),
                &[
                    &uid(&self.uuid()?)?,
                    &org,
                    &b.key_label,
                    &version,
                    &bi_id,
                    &PROVIDER_ID,
                    &bi_ref,
                    &now,
                    &epoch,
                    &self.actor_id,
                ],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)
    }

    /// Sets the status of a key version in all three tables.
    pub fn set_status(&self, b: &Binding, status: KeyStatus) -> StoreResult<()> {
        let s = match status {
            KeyStatus::Active => "active",
            KeyStatus::VerifyDecryptOnly => "verify_decrypt_only",
            KeyStatus::CompromisedRevoked => "compromised_revoked",
            KeyStatus::Disabled => "disabled",
            KeyStatus::Destroyed => "destroyed",
        };
        let org = ouid(b.org_id.as_deref())?;
        let version = i64::from(b.key_version);
        let mut conn = self.pool.get()?;
        let client = conn.client()?;
        for table in [
            "message_encryption_keys",
            "message_digital_signature_keys",
            "message_blind_index_keys",
        ] {
            client
                .execute(
                    &format!(
                        "UPDATE {}.{table} SET is_active_status = $1, record_version = record_version + 1 \
                         WHERE org_id IS NOT DISTINCT FROM $2 AND key_label = $3 AND key_version = $4",
                        self.k
                    ),
                    &[&s, &org, &b.key_label, &version],
                )
                .map_err(db)?;
        }
        Ok(())
    }

    /// Adds a field policy (`classification` per the schema; `compound_columns` for compound
    /// indexes).
    #[allow(clippy::too_many_arguments)]
    pub fn put_field_policy(
        &self,
        service_name: &str,
        table: &str,
        column: &str,
        classification: &str,
        key_label: &str,
        data_subject_scope: bool,
        blind_index_mode: &str,
        normalization_rule: Option<&str>,
        compound_columns: &[&str],
    ) -> StoreResult<()> {
        let now = SystemTime::now();
        let compound = if compound_columns.is_empty() {
            None
        } else {
            Some(serde_json::json!(compound_columns))
        };
        let scope = if data_subject_scope {
            "data_subject"
        } else {
            "purpose"
        };
        let mut conn = self.pool.get()?;
        conn.client()?
            .execute(
                &format!(
                    "INSERT INTO {}.field_crypto_policies (field_policy_id, service_name, table_name, column_name, classification, \
                     key_label, key_scope, blind_index_mode, compound_bi_columns_json, normalization_rule, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                    self.k
                ),
                &[
                    &uid(&self.uuid()?)?,
                    &service_name,
                    &table,
                    &column,
                    &classification,
                    &key_label,
                    &scope,
                    &blind_index_mode,
                    &compound,
                    &normalization_rule,
                    &now,
                    &epoch_ms(now),
                    &self.actor_id,
                ],
            )
            .map_err(db)?;
        Ok(())
    }
}
