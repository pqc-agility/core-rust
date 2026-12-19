//! **Development and test only.** Key material in `security_keys_dev.dev_secret_store` and a
//! provisioner that writes lock-step key sets, counterparties, and policies with prepared
//! statements. Production deployments use a real secret store (`ISecretKeyStore` adapters) and
//! the provisioning service (history snapshots, audit chain, approvals), which this module does
//! not replace.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mysql::prelude::Queryable;
use mysql::{Pool, TxOpts};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, KeyStatus};
use pqc_agility_core::engine::{SecretKeyStore, SecretKeyWriter, StoreError, StoreResult};
use pqc_agility_core::memory::{KeySetSpec, generate_key_material};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{db, ident, time};

/// `secret_store_provider` of the development store (refused by the production profile).
pub const PROVIDER_ID: &str = "dev_database_table";

/// Key material in `dev_secret_store`; the reference is the `secret_id`.
pub struct DevSecretStore {
    pool: Pool,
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
    pub fn new(pool: Pool, schema: &str) -> StoreResult<Self> {
        let s = ident(schema)?;
        Ok(Self {
            pool,
            select: format!(
                "SELECT secret_value_b64 FROM {s}.dev_secret_store WHERE secret_id = ?"
            ),
            insert: format!(
                "INSERT INTO {s}.dev_secret_store (secret_id, secret_kind, algorithm_name, secret_value_b64, \
                 created_datetime, created_datetime_epoch) VALUES (?, ?, ?, ?, ?, ?)"
            ),
        })
    }

    /// Stores material and returns its reference.
    pub fn put(
        &self,
        kind: &str,
        algorithm: &str,
        material: &[u8],
        id: String,
    ) -> StoreResult<String> {
        let ms = time::now_ms();
        let value = Zeroizing::new(B64.encode(material));
        self.pool
            .get_conn()
            .map_err(db)?
            .exec_drop(
                &self.insert,
                (
                    &id,
                    kind,
                    algorithm,
                    value.as_str(),
                    time::datetime(ms),
                    i64::try_from(ms).unwrap_or(i64::MAX),
                ),
            )
            .map_err(db)?;
        Ok(id)
    }
}

/// [`SecretKeyWriter`] over the development store (identifiers are UUIDv7 from the chain's
/// random generator).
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
            delete: format!("DELETE FROM {s}.dev_secret_store WHERE secret_id = ?"),
        })
    }
}

impl SecretKeyWriter for DevSecretWriter {
    fn provider_id(&self) -> &str {
        PROVIDER_ID
    }

    fn store(&self, kind: &str, algorithm: &str, material: &[u8]) -> StoreResult<String> {
        let p = self
            .chain
            .provider(0)
            .ok_or(StoreError("no provider".into()))?;
        let r: [u8; 10] = p
            .random_bytes(10)
            .map_err(|_| StoreError("random".into()))?
            .try_into()
            .map_err(|_| StoreError("random".into()))?;
        self.store.put(
            kind,
            algorithm,
            material,
            pqc_agility_core::ids::uuid_v7(time::now_ms(), &r),
        )
    }

    fn destroy(&self, reference: &str) -> StoreResult<()> {
        self.store
            .pool
            .get_conn()
            .map_err(db)?
            .exec_drop(&self.delete, (reference,))
            .map_err(db)
    }
}

impl SecretKeyStore for DevSecretStore {
    fn load(&self, reference: &str) -> StoreResult<Zeroizing<Vec<u8>>> {
        let value: Option<String> = self
            .pool
            .get_conn()
            .map_err(db)?
            .exec_first(&self.select, (reference,))
            .map_err(db)?;
        let value = Zeroizing::new(value.ok_or(StoreError("secret not found".into()))?);
        Ok(Zeroizing::new(
            B64.decode(value.as_bytes())
                .map_err(|_| StoreError("secret is not Base64".into()))?,
        ))
    }
}

/// Writes key metadata, counterparties, and policies for development and tests.
pub struct DevProvisioner {
    pool: Pool,
    k: String,
    actor_id: String,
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
        pool: Pool,
        keys_schema: &str,
        actor_id: &str,
        secrets: Arc<DevSecretStore>,
        chain: Arc<ProviderChain>,
    ) -> StoreResult<Self> {
        Ok(Self {
            pool,
            k: ident(keys_schema)?.to_owned(),
            actor_id: actor_id.to_owned(),
            secrets,
            chain,
        })
    }

    fn uuid(&self) -> StoreResult<String> {
        let p = self
            .chain
            .provider(0)
            .ok_or(StoreError("no provider".into()))?;
        let r: [u8; 10] = p
            .random_bytes(10)
            .map_err(|_| StoreError("random".into()))?
            .try_into()
            .map_err(|_| StoreError("random".into()))?;
        Ok(pqc_agility_core::ids::uuid_v7(time::now_ms(), &r))
    }

    fn audit(&self) -> (String, i64, String) {
        let ms = time::now_ms();
        (
            time::datetime(ms),
            i64::try_from(ms).unwrap_or(i64::MAX),
            self.actor_id.clone(),
        )
    }

    fn algorithm_id(&self, conn: &mut impl Queryable, name: &str) -> StoreResult<String> {
        let sql = format!(
            "SELECT algorithm_id FROM {}.crypto_algorithm_registry WHERE algorithm_name = ?",
            self.k
        );
        let id: Option<String> = conn.exec_first(sql, (name,)).map_err(db)?;
        id.ok_or(StoreError(format!(
            "algorithm {name} is not in the registry"
        )))
    }

    fn generate(&self, algorithm: &str) -> StoreResult<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        generate_key_material(&self.chain, algorithm)
            .map_err(|_| StoreError(format!("cannot generate {algorithm}")))
    }

    /// Generates and registers a lock-step key set (encryption, signature or MAC, optional blind
    /// index, optional Mode C KEK) for this deployment.
    pub fn provision(&self, b: &Binding, spec: &KeySetSpec) -> StoreResult<()> {
        let (enc_secret, enc_public) = match &spec.kem {
            None => (self.generate(&spec.cipher)?.0, None),
            Some(kem) => {
                let (s, p) = self.generate(kem)?;
                (s, Some(p))
            }
        };
        let enc_ref = self.secrets.put(
            "private_key",
            spec.kem.as_deref().unwrap_or(&spec.cipher),
            &enc_secret,
            self.uuid()?,
        )?;
        let enc_pub_ref = match &enc_public {
            Some(p) => Some(self.secrets.put(
                "public_key",
                spec.kem.as_deref().unwrap_or_default(),
                p,
                self.uuid()?,
            )?),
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

        let (now, epoch, actor) = self.audit();
        let mut conn = self.pool.get_conn().map_err(db)?;
        let cipher_id = self.algorithm_id(&mut conn, &spec.cipher)?;
        let kem_id = spec
            .kem
            .as_deref()
            .map(|k| self.algorithm_id(&mut conn, k))
            .transpose()?;
        let ds_id = self.algorithm_id(&mut conn, &spec.ds_algorithm)?;
        let bi_id = bi
            .as_ref()
            .map(|(alg, _)| self.algorithm_id(&mut conn, alg))
            .transpose()?;
        let (mek_id, mdsk_id, mbik_id) = (self.uuid()?, self.uuid()?, self.uuid()?);
        let k = &self.k;
        let mut tx = conn.start_transaction(TxOpts::default()).map_err(db)?;
        let enc_params: Vec<mysql::Value> = vec![
            mek_id.into(),
            b.org_id.as_deref().into(),
            b.key_label.as_str().into(),
            b.key_version.into(),
            cipher_id.into(),
            kem_id.into(),
            PROVIDER_ID.into(),
            enc_ref.into(),
            kek_ref.into(),
            enc_pub_ref.into(),
            enc_public.as_deref().map(hex_sha256).into(),
            now.as_str().into(),
            epoch.into(),
            actor.as_str().into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {k}.message_encryption_keys (mek_id, org_id, key_label, key_version, encryption_algorithm_id, \
                 kem_algorithm_id, secret_store_provider, secret_key_ref, subject_kek_ref, public_key_ref, public_key_fingerprint, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            enc_params,
        )
        .map_err(db)?;
        let ds_fp = ds_pub_ref.as_ref().map(|_| hex_sha256(&ds_public));
        let ds_params: Vec<mysql::Value> = vec![
            mdsk_id.into(),
            b.org_id.as_deref().into(),
            b.key_label.as_str().into(),
            b.key_version.into(),
            ds_id.into(),
            PROVIDER_ID.into(),
            ds_ref.into(),
            ds_pub_ref.into(),
            ds_fp.into(),
            now.as_str().into(),
            epoch.into(),
            actor.as_str().into(),
        ];
        tx.exec_drop(
            format!(
                "INSERT INTO {k}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, ds_algorithm_id, \
                 secret_store_provider, signing_key_ref, verification_key_ref, public_key_fingerprint, created_datetime, \
                 created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            ds_params,
        )
        .map_err(db)?;
        if let (Some((_, bi_ref)), Some(bi_id)) = (bi, bi_id) {
            let bi_params: Vec<mysql::Value> = vec![
                mbik_id.into(),
                b.org_id.as_deref().into(),
                b.key_label.as_str().into(),
                b.key_version.into(),
                bi_id.into(),
                PROVIDER_ID.into(),
                bi_ref.into(),
                now.as_str().into(),
                epoch.into(),
                actor.as_str().into(),
            ];
            tx.exec_drop(
                format!(
                    "INSERT INTO {k}.message_blind_index_keys (mbik_id, org_id, key_label, key_version, blind_index_algorithm_id, \
                     secret_store_provider, bi_key_ref, created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                bi_params,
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
        let mut conn = self.pool.get_conn().map_err(db)?;
        for table in [
            "message_encryption_keys",
            "message_digital_signature_keys",
            "message_blind_index_keys",
        ] {
            conn.exec_drop(
                format!(
                    "UPDATE {}.{table} SET is_active_status = ?, record_version = record_version + 1 \
                     WHERE org_id <=> ? AND key_label = ? AND key_version = ?",
                    self.k
                ),
                (s, b.org_id.as_deref(), &b.key_label, b.key_version),
            )
            .map_err(db)?;
        }
        Ok(())
    }

    /// Registers a counterparty held by `org_id`.
    pub fn register_counterparty(
        &self,
        counterparty_id: &str,
        org_id: Option<&str>,
        partner_org_id: &str,
        display_name: &str,
    ) -> StoreResult<()> {
        let (now, epoch, actor) = self.audit();
        self.pool
            .get_conn()
            .map_err(db)?
            .exec_drop(
                format!(
                    "INSERT INTO {}.counterparties (counterparty_id, org_id, partner_org_id, display_name, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                (counterparty_id, org_id, partner_org_id, display_name, now, epoch, actor),
            )
            .map_err(db)
    }

    /// Sets a counterparty's status (`active`, `suspended`, `offboarded`).
    pub fn set_counterparty_status(&self, counterparty_id: &str, status: &str) -> StoreResult<()> {
        self.pool
            .get_conn()
            .map_err(db)?
            .exec_drop(
                format!(
                    "UPDATE {}.counterparties SET status = ?, record_version = record_version + 1 WHERE counterparty_id = ?",
                    self.k
                ),
                (status, counterparty_id),
            )
            .map_err(db)
    }

    /// Registers a partner's KEM public key (`key_owner = 'counterparty'`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_counterparty_encryption_key(
        &self,
        counterparty_id: &str,
        org_id: Option<&str>,
        key_label: &str,
        key_version: u32,
        cipher: &str,
        kem: &str,
        public_key: &[u8],
    ) -> StoreResult<()> {
        let pub_ref = self
            .secrets
            .put("public_key", kem, public_key, self.uuid()?)?;
        let (now, epoch, actor) = self.audit();
        let mut conn = self.pool.get_conn().map_err(db)?;
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            org_id.into(),
            key_label.into(),
            key_version.into(),
            counterparty_id.into(),
            self.algorithm_id(&mut conn, cipher)?.into(),
            self.algorithm_id(&mut conn, kem)?.into(),
            PROVIDER_ID.into(),
            pub_ref.into(),
            hex_sha256(public_key).into(),
            now.into(),
            epoch.into(),
            actor.into(),
        ];
        conn.exec_drop(
            format!(
                "INSERT INTO {}.message_encryption_keys (mek_id, org_id, key_label, key_version, key_owner, counterparty_id, \
                 encryption_algorithm_id, kem_algorithm_id, secret_store_provider, public_key_ref, public_key_fingerprint, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                 VALUES (?, ?, ?, ?, 'counterparty', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
        )
        .map_err(db)
    }

    /// Registers a partner's signature public key (`key_owner = 'counterparty'`).
    pub fn register_counterparty_signature_key(
        &self,
        counterparty_id: &str,
        org_id: Option<&str>,
        key_label: &str,
        key_version: u32,
        algorithm: &str,
        public_key: &[u8],
    ) -> StoreResult<()> {
        let pub_ref = self
            .secrets
            .put("public_key", algorithm, public_key, self.uuid()?)?;
        let (now, epoch, actor) = self.audit();
        let mut conn = self.pool.get_conn().map_err(db)?;
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            org_id.into(),
            key_label.into(),
            key_version.into(),
            counterparty_id.into(),
            self.algorithm_id(&mut conn, algorithm)?.into(),
            PROVIDER_ID.into(),
            pub_ref.into(),
            hex_sha256(public_key).into(),
            now.into(),
            epoch.into(),
            actor.into(),
        ];
        conn.exec_drop(
            format!(
                "INSERT INTO {}.message_digital_signature_keys (mdsk_id, org_id, key_label, key_version, key_owner, \
                 counterparty_id, ds_algorithm_id, secret_store_provider, verification_key_ref, public_key_fingerprint, \
                 created_datetime, created_datetime_epoch, created_by_sm_memb_id) \
                 VALUES (?, ?, ?, ?, 'counterparty', ?, ?, ?, ?, ?, ?, ?, ?)",
                self.k
            ),
            params,
        )
        .map_err(db)
    }

    /// Adds a field policy (`classification` per the schema; `compound_columns` for compound indexes).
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
        let (now, epoch, actor) = self.audit();
        let compound = if compound_columns.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(compound_columns)
                    .map_err(|_| StoreError("compound columns".into()))?,
            )
        };
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            service_name.into(),
            table.into(),
            column.into(),
            classification.into(),
            key_label.into(),
            if data_subject_scope {
                "data_subject"
            } else {
                "purpose"
            }
            .into(),
            blind_index_mode.into(),
            compound.into(),
            normalization_rule.into(),
            now.into(),
            epoch.into(),
            actor.into(),
        ];
        self.pool
            .get_conn()
            .map_err(db)?
            .exec_drop(
                format!(
                    "INSERT INTO {}.field_crypto_policies (field_policy_id, service_name, table_name, column_name, classification, \
                     key_label, key_scope, blind_index_mode, compound_bi_columns_json, normalization_rule, created_datetime, \
                     created_datetime_epoch, created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                params,
            )
            .map_err(db)
    }

    /// Adds a wire channel policy.
    #[allow(clippy::too_many_arguments)]
    pub fn put_wire_policy(
        &self,
        org_id: Option<&str>,
        counterparty_id: Option<&str>,
        channel: &str,
        direction: &str,
        signer_key_label: &str,
        recipient_key_label: &str,
        replay_window_seconds: u32,
    ) -> StoreResult<()> {
        let (now, epoch, actor) = self.audit();
        let params: Vec<mysql::Value> = vec![
            self.uuid()?.into(),
            org_id.into(),
            counterparty_id.into(),
            channel.into(),
            direction.into(),
            signer_key_label.into(),
            recipient_key_label.into(),
            replay_window_seconds.into(),
            now.into(),
            epoch.into(),
            actor.into(),
        ];
        self.pool
            .get_conn()
            .map_err(db)?
            .exec_drop(
                format!(
                    "INSERT INTO {}.wire_channel_policies (wire_policy_id, org_id, counterparty_id, channel, direction, \
                     signer_key_label, recipient_key_label, replay_window_seconds, created_datetime, created_datetime_epoch, \
                     created_by_sm_memb_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    self.k
                ),
                params,
            )
            .map_err(db)
    }
}
