//! Storage binding (`IStorageBindingAdapter`, Blueprint Section 10) for PostgreSQL: the
//! `crypto_envelopes` sidecar of one service (Pattern B), with rotation reads.
//!
//! [`PgSidecarBinding::write_with`] and [`PgSidecarBinding::delete_with`] take the caller's
//! transaction, so a business row and its protected values commit together. Lookups and
//! label filters bind their lists as one array parameter (`= ANY($n)`), so the statement text
//! does not depend on the list length.

use std::sync::Arc;
use std::time::SystemTime;

use postgres::GenericClient;
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext};
use pqc_agility_core::engine::{StoreError, StoreResult};
use pqc_agility_core::ids::{is_canonical_uuid, validate_key_label};
use pqc_agility_core::storage::{
    MAX_ROTATION_BATCH, RecordPk, RotationRow, RotationSource, StorageBinding, StoredValue,
    check_lookup, parse_record_pk, record_pk_string,
};
use uuid::Uuid;

use crate::{PgPool, col, db, epoch_ms, ident, ouid, uid, ustr};

fn name(s: &str) -> StoreResult<String> {
    if s.len() > 63 {
        return Err(StoreError("invalid identifier".into()));
    }
    ident(s).map(str::to_owned)
}

fn check_value(value: &StoredValue, data_subject_id: Option<&str>) -> StoreResult<()> {
    let b = &value.binding;
    if b.org_id.as_deref().is_some_and(|o| !is_canonical_uuid(o))
        || data_subject_id.is_some_and(|d| !is_canonical_uuid(d))
        || validate_key_label(&b.key_label).is_err()
        || value.ciphertext.is_empty()
        || value.signature.is_empty()
        || value.blind_index.as_ref().is_some_and(String::is_empty)
    {
        return Err(StoreError("invalid stored value".into()));
    }
    Ok(())
}

/// Pattern B: the `crypto_envelopes` sidecar of one service.
pub struct PgSidecarBinding {
    pool: PgPool,
    service: String,
    t: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for PgSidecarBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgSidecarBinding")
    }
}

const COLUMNS: &str = "record_pk, org_id, key_label, key_version, row_version, ciphertext_value, value_ds, value_bi, data_subject_id";

fn stored(row: &postgres::Row) -> StoreResult<(String, StoredValue, Option<String>)> {
    let pk: String = col(row, 0)?;
    let ciphertext: Option<String> = col(row, 5)?;
    let value = StoredValue {
        binding: Binding {
            org_id: col::<Option<Uuid>>(row, 1)?.map(ustr),
            key_label: col(row, 2)?,
            key_version: crate::version(row, 3)?,
        },
        // This adapter keeps the ciphertext in the envelope; an envelope without it fails closed.
        ciphertext: ciphertext.ok_or(StoreError("envelope without ciphertext".into()))?,
        signature: col(row, 6)?,
        blind_index: col(row, 7)?,
        row_version: col::<Option<i64>>(row, 4)?
            .map(|v| u32::try_from(v).map_err(|_| StoreError("row version".into())))
            .transpose()?,
    };
    Ok((pk, value, col::<Option<Uuid>>(row, 8)?.map(ustr)))
}

impl PgSidecarBinding {
    /// The sidecar `schema.table` (normally the service's own schema and `crypto_envelopes`) for
    /// `service_name`.
    pub fn new(
        pool: PgPool,
        service_name: &str,
        schema: &str,
        table: &str,
        chain: Arc<ProviderChain>,
    ) -> StoreResult<Self> {
        if service_name.is_empty()
            || service_name.len() > 100
            || !service_name.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(StoreError("invalid service name".into()));
        }
        Ok(Self {
            pool,
            service: service_name.to_owned(),
            t: format!("{}.{}", name(schema)?, name(table)?),
            chain,
        })
    }

    fn pk(ctx: &FieldContext) -> StoreResult<String> {
        name(&ctx.table)?;
        name(&ctx.column)?;
        record_pk_string(&ctx.record_pk).ok_or(StoreError("invalid record_pk".into()))
    }

    /// [`StorageBinding::write`] on the caller's client or transaction.
    pub fn write_with<C: GenericClient>(
        &self,
        client: &mut C,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let pk = Self::pk(ctx)?;
        check_value(value, data_subject_id)?;
        let now = SystemTime::now();
        let id = uid(&self
            .chain
            .new_uuid_v7(u64::try_from(epoch_ms(now)).unwrap_or(0))
            .ok_or(StoreError("random".into()))?)?;
        let b = &value.binding;
        let row_version = value.row_version.map(i64::from);
        client
            .execute(
                &format!(
                    "INSERT INTO {} (envelope_id, service_name, table_name, record_pk, column_name, org_id, key_label, \
                     key_version, data_subject_id, row_version, ciphertext_value, value_ds, value_bi, created_datetime, \
                     created_datetime_epoch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
                     ON CONFLICT (service_name, table_name, record_pk, column_name) DO UPDATE SET \
                     org_id = EXCLUDED.org_id, key_label = EXCLUDED.key_label, key_version = EXCLUDED.key_version, \
                     data_subject_id = EXCLUDED.data_subject_id, row_version = EXCLUDED.row_version, \
                     ciphertext_value = EXCLUDED.ciphertext_value, value_ds = EXCLUDED.value_ds, value_bi = EXCLUDED.value_bi, \
                     last_updated_datetime = EXCLUDED.created_datetime, last_updated_datetime_epoch = EXCLUDED.created_datetime_epoch",
                    self.t
                ),
                &[
                    &id,
                    &self.service,
                    &ctx.table,
                    &pk,
                    &ctx.column,
                    &ouid(b.org_id.as_deref())?,
                    &b.key_label,
                    &i64::from(b.key_version),
                    &ouid(data_subject_id)?,
                    &row_version,
                    &value.ciphertext,
                    &value.signature,
                    &value.blind_index,
                    &now,
                    &epoch_ms(now),
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    /// [`StorageBinding::delete`] on the caller's client or transaction.
    pub fn delete_with<C: GenericClient>(
        &self,
        client: &mut C,
        ctx: &FieldContext,
    ) -> StoreResult<u64> {
        let pk = Self::pk(ctx)?;
        client
            .execute(
                &format!(
                    "DELETE FROM {} WHERE service_name = $1 AND table_name = $2 AND record_pk = $3 AND column_name = $4",
                    self.t
                ),
                &[&self.service, &ctx.table, &pk, &ctx.column],
            )
            .map_err(db)
    }
}

impl StorageBinding for PgSidecarBinding {
    fn write(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let mut c = self.pool.get()?;
        self.write_with(c.client()?, ctx, value, data_subject_id)
    }

    fn read(&self, ctx: &FieldContext) -> StoreResult<Option<StoredValue>> {
        let pk = Self::pk(ctx)?;
        let mut c = self.pool.get()?;
        let row = c
            .client()?
            .query_opt(
                &format!(
                    "SELECT {COLUMNS} FROM {} WHERE service_name = $1 AND table_name = $2 AND record_pk = $3 AND column_name = $4",
                    self.t
                ),
                &[&self.service, &ctx.table, &pk, &ctx.column],
            )
            .map_err(db)?;
        row.map(|r| stored(&r).map(|(_, v, _)| v)).transpose()
    }

    fn delete(&self, ctx: &FieldContext) -> StoreResult<u64> {
        let mut c = self.pool.get()?;
        self.delete_with(c.client()?, ctx)
    }

    fn find_by_blind_index(
        &self,
        table: &str,
        column: &str,
        blind_indexes: &[String],
    ) -> StoreResult<Vec<RecordPk>> {
        check_lookup(blind_indexes)?;
        let mut c = self.pool.get()?;
        let rows = c
            .client()?
            .query(
                &format!(
                    "SELECT record_pk FROM {} WHERE service_name = $1 AND table_name = $2 AND column_name = $3 \
                     AND value_bi = ANY($4) ORDER BY record_pk",
                    self.t
                ),
                &[&self.service, &name(table)?, &name(column)?, &blind_indexes],
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| {
                let pk: String = col(r, 0)?;
                parse_record_pk(&pk).ok_or(StoreError("stored record_pk".into()))
            })
            .collect()
    }

    fn clear_blind_indexes_for_subject(
        &self,
        org_id: Option<&str>,
        data_subject_id: &str,
        key_labels: Option<&[String]>,
    ) -> StoreResult<u64> {
        if !is_canonical_uuid(data_subject_id) || org_id.is_some_and(|o| !is_canonical_uuid(o)) {
            return Err(StoreError("invalid data subject".into()));
        }
        if key_labels.is_some_and(<[String]>::is_empty) {
            return Ok(0);
        }
        let now = SystemTime::now();
        let labels: Option<Vec<String>> = key_labels.map(<[String]>::to_vec);
        let mut c = self.pool.get()?;
        c.client()?
            .execute(
                &format!(
                    "UPDATE {} SET value_bi = NULL, last_updated_datetime = $1, last_updated_datetime_epoch = $2 \
                     WHERE service_name = $3 AND org_id IS NOT DISTINCT FROM $4 AND data_subject_id = $5 \
                     AND value_bi IS NOT NULL AND ($6::varchar[] IS NULL OR key_label = ANY($6))",
                    self.t
                ),
                &[
                    &now,
                    &epoch_ms(now),
                    &self.service,
                    &ouid(org_id)?,
                    &uid(data_subject_id)?,
                    &labels,
                ],
            )
            .map_err(db)
    }
}

impl RotationSource for PgSidecarBinding {
    fn scan_for_rotation(
        &self,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        key_label: &str,
        below_version: u32,
        after: Option<&[String]>,
        limit: u32,
    ) -> StoreResult<Vec<RotationRow>> {
        if limit == 0 || limit > MAX_ROTATION_BATCH {
            return Err(StoreError("rotation batch size".into()));
        }
        let after = match after {
            Some(a) => Some(record_pk_string(a).ok_or(StoreError("invalid record_pk".into()))?),
            None => None,
        };
        let mut c = self.pool.get()?;
        let rows = c
            .client()?
            .query(
                &format!(
                    "SELECT {COLUMNS} FROM {} WHERE service_name = $1 AND table_name = $2 AND column_name = $3 \
                     AND org_id IS NOT DISTINCT FROM $4 AND key_label = $5 AND key_version < $6 \
                     AND ($7::varchar IS NULL OR record_pk > $7) ORDER BY record_pk LIMIT $8",
                    self.t
                ),
                &[
                    &self.service,
                    &name(table)?,
                    &name(column)?,
                    &ouid(org_id)?,
                    &key_label,
                    &i64::from(below_version),
                    &after,
                    &i64::from(limit),
                ],
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| {
                let (pk, value, data_subject_id) = stored(r)?;
                Ok(RotationRow {
                    record_pk: parse_record_pk(&pk).ok_or(StoreError("stored record_pk".into()))?,
                    value,
                    data_subject_id,
                })
            })
            .collect()
    }
}
