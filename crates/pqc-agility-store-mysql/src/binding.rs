//! Storage binding adapters (`IStorageBindingAdapter`, Blueprint Section 10) for MySQL.
//!
//! * [`MySqlSidecarBinding`] (Pattern B): envelopes in `crypto_envelopes`, keyed by service,
//!   table, canonical record key, and column; business tables stay unchanged.
//! * [`MySqlInlineBinding`] (Pattern A): columns on the business table, described per table by
//!   [`InlineTable`].
//!
//! Both run under the application's own credential in the service's own database. The `*_with`
//! methods take the caller's connection or transaction, so a business row and its protected
//! values are written in one transaction; the [`StorageBinding`] methods use a pooled connection.
//! Every statement is prepared; table and column names come from configuration and are
//! validated as plain identifiers.

use std::sync::Arc;

use mysql::prelude::Queryable;
use mysql::{Pool, PooledConn, Row, Value};
use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, FieldContext};
use pqc_agility_core::engine::{StoreError, StoreResult};
use pqc_agility_core::ids::{is_canonical_uuid, validate_key_label};
use pqc_agility_core::storage::{
    MAX_ROTATION_BATCH, RecordPk, RotationRow, RotationSource, StorageBinding, StoredValue,
    check_lookup, parse_record_pk, record_pk_string,
};

use crate::{db, ident, time};

/// A plain identifier of at most 64 characters (MySQL's limit).
fn name(s: &str) -> StoreResult<String> {
    if s.len() > 64 {
        return Err(StoreError("invalid identifier".into()));
    }
    ident(s).map(str::to_owned)
}

fn check_ctx(ctx: &FieldContext) -> StoreResult<()> {
    name(&ctx.table)?;
    name(&ctx.column)?;
    Ok(())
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

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

fn epoch(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

// ============================================================================= sidecar

/// Pattern B: the `crypto_envelopes` sidecar of one service.
pub struct MySqlSidecarBinding {
    pool: Pool,
    service: String,
    t: String,
    chain: Arc<ProviderChain>,
}

impl std::fmt::Debug for MySqlSidecarBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MySqlSidecarBinding")
    }
}

impl MySqlSidecarBinding {
    /// The sidecar `schema.table` (normally the service's own database and `crypto_envelopes`)
    /// for `service_name`.
    pub fn new(
        pool: Pool,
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
            t: format!("`{}`.`{}`", name(schema)?, name(table)?),
            chain,
        })
    }

    fn conn(&self) -> StoreResult<PooledConn> {
        self.pool.get_conn().map_err(db)
    }

    fn uuid(&self) -> StoreResult<String> {
        self.chain
            .new_uuid_v7(time::now_ms())
            .ok_or(StoreError("random".into()))
    }

    fn pk(ctx: &FieldContext) -> StoreResult<String> {
        check_ctx(ctx)?;
        record_pk_string(&ctx.record_pk).ok_or(StoreError("invalid record_pk".into()))
    }

    /// [`StorageBinding::write`] on the caller's connection or transaction.
    pub fn write_with<Q: Queryable>(
        &self,
        q: &mut Q,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let pk = Self::pk(ctx)?;
        check_value(value, data_subject_id)?;
        let ms = time::now_ms();
        let b = &value.binding;
        // The new field values, bound once for the insert and again for the update.
        let fields: Vec<Value> = vec![
            b.org_id.as_deref().into(),
            b.key_label.as_str().into(),
            b.key_version.into(),
            data_subject_id.into(),
            value.row_version.into(),
            value.ciphertext.as_str().into(),
            value.signature.as_str().into(),
            value.blind_index.as_deref().into(),
        ];
        let (now, now_epoch) = (Value::from(time::datetime(ms)), Value::from(epoch(ms)));
        let mut params: Vec<Value> = vec![
            self.uuid()?.into(),
            self.service.as_str().into(),
            ctx.table.as_str().into(),
            pk.into(),
            ctx.column.as_str().into(),
        ];
        params.extend(fields.iter().cloned());
        params.extend([now.clone(), now_epoch.clone()]);
        params.extend(fields);
        params.extend([now, now_epoch]);
        // Bound parameters in the update clause (no row alias or VALUES()): the same prepared
        // statement runs on MySQL and MariaDB.
        q.exec_drop(
            format!(
                "INSERT INTO {} (envelope_id, service_name, table_name, record_pk, column_name, org_id, key_label, \
                 key_version, data_subject_id, row_version, ciphertext_value, value_ds, value_bi, created_datetime, \
                 created_datetime_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE org_id = ?, key_label = ?, key_version = ?, data_subject_id = ?, row_version = ?, \
                 ciphertext_value = ?, value_ds = ?, value_bi = ?, last_updated_datetime = ?, last_updated_datetime_epoch = ?",
                self.t
            ),
            params,
        )
        .map_err(db)
    }

    /// [`StorageBinding::delete`] on the caller's connection or transaction.
    pub fn delete_with<Q: Queryable>(&self, q: &mut Q, ctx: &FieldContext) -> StoreResult<u64> {
        let pk = Self::pk(ctx)?;
        let n = q
            .exec_iter(
            format!(
                "DELETE FROM {} WHERE service_name = ? AND table_name = ? AND record_pk = ? AND column_name = ?",
                self.t
            ),
            (&self.service, &ctx.table, pk, &ctx.column),
        )
        .map_err(db)?
        .affected_rows();
        Ok(n)
    }
}

type EnvelopeRow = (
    Option<String>,
    String,
    u32,
    Option<u32>,
    Option<String>,
    String,
    Option<String>,
);

impl StorageBinding for MySqlSidecarBinding {
    fn write(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        self.write_with(&mut self.conn()?, ctx, value, data_subject_id)
    }

    fn read(&self, ctx: &FieldContext) -> StoreResult<Option<StoredValue>> {
        let pk = Self::pk(ctx)?;
        let row: Option<EnvelopeRow> = self
            .conn()?
            .exec_first(
                format!(
                    "SELECT org_id, key_label, key_version, row_version, ciphertext_value, value_ds, value_bi FROM {} \
                     WHERE service_name = ? AND table_name = ? AND record_pk = ? AND column_name = ?",
                    self.t
                ),
                (&self.service, &ctx.table, pk, &ctx.column),
            )
            .map_err(db)?;
        let Some((org_id, key_label, key_version, row_version, ciphertext, signature, bi)) = row
        else {
            return Ok(None);
        };
        // This adapter keeps the ciphertext in the envelope; an envelope without it fails closed.
        let ciphertext = ciphertext.ok_or(StoreError("envelope without ciphertext".into()))?;
        Ok(Some(StoredValue {
            binding: Binding {
                org_id,
                key_label,
                key_version,
            },
            ciphertext,
            signature,
            blind_index: bi,
            row_version,
        }))
    }

    fn delete(&self, ctx: &FieldContext) -> StoreResult<u64> {
        self.delete_with(&mut self.conn()?, ctx)
    }

    fn find_by_blind_index(
        &self,
        table: &str,
        column: &str,
        blind_indexes: &[String],
    ) -> StoreResult<Vec<RecordPk>> {
        check_lookup(blind_indexes)?;
        let mut params: Vec<Value> = vec![
            self.service.as_str().into(),
            name(table)?.into(),
            name(column)?.into(),
        ];
        params.extend(blind_indexes.iter().map(|b| Value::from(b.as_str())));
        let rows: Vec<String> = self
            .conn()?
            .exec(
                format!(
                    "SELECT record_pk FROM {} WHERE service_name = ? AND table_name = ? AND column_name = ? \
                     AND value_bi IN ({}) ORDER BY record_pk",
                    self.t,
                    placeholders(blind_indexes.len())
                ),
                params,
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| parse_record_pk(r).ok_or(StoreError("stored record_pk".into())))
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
        let ms = time::now_ms();
        let mut params: Vec<Value> = vec![
            time::datetime(ms).into(),
            epoch(ms).into(),
            self.service.as_str().into(),
            org_id.into(),
            data_subject_id.into(),
        ];
        let label_filter = match key_labels {
            Some(labels) => {
                params.extend(labels.iter().map(|l| Value::from(l.as_str())));
                format!(" AND key_label IN ({})", placeholders(labels.len()))
            }
            None => String::new(),
        };
        let mut c = self.conn()?;
        c.exec_drop(
            format!(
                "UPDATE {} SET value_bi = NULL, last_updated_datetime = ?, last_updated_datetime_epoch = ? \
                 WHERE service_name = ? AND org_id <=> ? AND data_subject_id = ? AND value_bi IS NOT NULL{label_filter}",
                self.t
            ),
            params,
        )
        .map_err(db)?;
        Ok(c.affected_rows())
    }
}

// ============================================================================= inline

/// One protected column of an inline table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineField {
    /// The column holding the encoded ciphertext.
    pub column: String,
    /// Signature or MAC column (default `<column>_ds`).
    pub ds_column: String,
    /// Blind-index column for searchable fields (`<column>_bi` via [`Self::searchable`]).
    pub bi_column: Option<String>,
    /// `key_label` column (default `key_label`, shared by the row's fields).
    pub label_column: String,
    /// `key_version` column (default `key_version`).
    pub version_column: String,
}

impl InlineField {
    /// A field with the default column names.
    pub fn new(column: &str) -> Self {
        Self {
            column: column.to_owned(),
            ds_column: format!("{column}_ds"),
            bi_column: None,
            label_column: "key_label".into(),
            version_column: "key_version".into(),
        }
    }

    /// Adds the `<column>_bi` blind-index column.
    #[must_use]
    pub fn searchable(mut self) -> Self {
        self.bi_column = Some(format!("{}_bi", self.column));
        self
    }

    /// Uses dedicated key columns, for a field whose key label differs from the row's other
    /// fields (e.g., a Mode C field next to Mode A fields).
    #[must_use]
    pub fn key_columns(mut self, label_column: &str, version_column: &str) -> Self {
        label_column.clone_into(&mut self.label_column);
        version_column.clone_into(&mut self.version_column);
        self
    }

    fn validate(&self) -> StoreResult<()> {
        for c in [
            &self.column,
            &self.ds_column,
            &self.label_column,
            &self.version_column,
        ] {
            name(c)?;
        }
        if let Some(b) = &self.bi_column {
            name(b)?;
        }
        Ok(())
    }
}

/// A business table with inline protected columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineTable {
    /// Table name.
    pub table: String,
    /// Primary-key columns, in declared order (the order of `record_pk` parts).
    pub pk_columns: Vec<String>,
    /// The row's `org_id` column (default `org_id`); `None` for single-tenant tables.
    pub org_column: Option<String>,
    /// The row's `data_subject_id` column, required to clear a subject's blind indexes.
    pub subject_column: Option<String>,
    /// The row's version counter column, if any.
    pub row_version_column: Option<String>,
    /// Protected fields.
    pub fields: Vec<InlineField>,
}

impl InlineTable {
    /// A table keyed by `pk_columns`, with an `org_id` column.
    pub fn new(table: &str, pk_columns: &[&str]) -> Self {
        Self {
            table: table.to_owned(),
            pk_columns: pk_columns.iter().map(|c| (*c).to_owned()).collect(),
            org_column: Some("org_id".into()),
            subject_column: None,
            row_version_column: None,
            fields: Vec::new(),
        }
    }

    /// Sets the `data_subject_id` column.
    #[must_use]
    pub fn subject_column(mut self, column: &str) -> Self {
        self.subject_column = Some(column.to_owned());
        self
    }

    /// Sets the row version column.
    #[must_use]
    pub fn row_version_column(mut self, column: &str) -> Self {
        self.row_version_column = Some(column.to_owned());
        self
    }

    /// Sets or removes the `org_id` column.
    #[must_use]
    pub fn org_column(mut self, column: Option<&str>) -> Self {
        self.org_column = column.map(str::to_owned);
        self
    }

    /// Adds a protected field.
    #[must_use]
    pub fn field(mut self, field: InlineField) -> Self {
        self.fields.push(field);
        self
    }

    fn validate(&self) -> StoreResult<()> {
        name(&self.table)?;
        if self.pk_columns.is_empty() || self.fields.is_empty() {
            return Err(StoreError(
                "inline table needs key columns and fields".into(),
            ));
        }
        for c in self
            .pk_columns
            .iter()
            .chain(&self.org_column)
            .chain(&self.subject_column)
            .chain(&self.row_version_column)
        {
            name(c)?;
        }
        self.fields.iter().try_for_each(InlineField::validate)
    }

    fn pk_filter(&self) -> String {
        self.pk_columns
            .iter()
            .map(|c| format!("`{c}` = ?"))
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    fn pk_params(&self, record_pk: &[String]) -> StoreResult<Vec<Value>> {
        if record_pk.len() != self.pk_columns.len() || record_pk.iter().any(String::is_empty) {
            return Err(StoreError(
                "record_pk does not match the key columns".into(),
            ));
        }
        Ok(record_pk.iter().map(|p| Value::from(p.as_str())).collect())
    }
}

/// Pattern A: inline columns on business tables.
pub struct MySqlInlineBinding {
    pool: Pool,
    schema: String,
    tables: Vec<InlineTable>,
}

impl std::fmt::Debug for MySqlInlineBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MySqlInlineBinding")
    }
}

impl MySqlInlineBinding {
    /// Binds the described tables of `schema` (the service's own database).
    pub fn new(pool: Pool, schema: &str, tables: Vec<InlineTable>) -> StoreResult<Self> {
        tables.iter().try_for_each(InlineTable::validate)?;
        Ok(Self {
            pool,
            schema: name(schema)?,
            tables,
        })
    }

    fn conn(&self) -> StoreResult<PooledConn> {
        self.pool.get_conn().map_err(db)
    }

    fn table(&self, table: &str) -> StoreResult<&InlineTable> {
        self.tables
            .iter()
            .find(|t| t.table == table)
            .ok_or(StoreError("table not bound".into()))
    }

    fn field<'a>(&'a self, ctx: &FieldContext) -> StoreResult<(&'a InlineTable, &'a InlineField)> {
        let t = self.table(&ctx.table)?;
        let f = t
            .fields
            .iter()
            .find(|f| f.column == ctx.column)
            .ok_or(StoreError("column not bound".into()))?;
        Ok((t, f))
    }

    fn qualified(&self, t: &InlineTable) -> String {
        format!("`{}`.`{}`", self.schema, t.table)
    }

    /// Column names and values of a protected field, for the application's own `INSERT` (or
    /// ORM) of a new business row; the row's `org_id` and `data_subject_id` columns are the
    /// application's.
    pub fn columns(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
    ) -> StoreResult<Vec<(String, Value)>> {
        let (_, f) = self.field(ctx)?;
        check_value(value, None)?;
        let mut out: Vec<(String, Value)> = vec![
            (f.column.clone(), value.ciphertext.as_str().into()),
            (f.ds_column.clone(), value.signature.as_str().into()),
            (
                f.label_column.clone(),
                value.binding.key_label.as_str().into(),
            ),
            (f.version_column.clone(), value.binding.key_version.into()),
        ];
        match (&f.bi_column, &value.blind_index) {
            (Some(c), b) => out.push((c.clone(), b.as_deref().into())),
            (None, Some(_)) => return Err(StoreError("column is not searchable".into())),
            (None, None) => {}
        }
        Ok(out)
    }

    /// [`StorageBinding::write`] on the caller's connection or transaction: updates the field of
    /// an existing row of the value's organization (and data subject, when given).
    pub fn write_with<Q: Queryable>(
        &self,
        q: &mut Q,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let (t, _) = self.field(ctx)?;
        check_value(value, data_subject_id)?;
        let cols = self.columns(ctx, value)?;
        let set = cols
            .iter()
            .map(|(c, _)| format!("`{c}` = ?"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut filter = t.pk_filter();
        let mut where_params = t.pk_params(&ctx.record_pk)?;
        if let Some(o) = &t.org_column {
            filter.push_str(&format!(" AND `{o}` <=> ?"));
            where_params.push(value.binding.org_id.as_deref().into());
        }
        if let (Some(s), Some(d)) = (&t.subject_column, data_subject_id) {
            filter.push_str(&format!(" AND `{s}` = ?"));
            where_params.push(d.into());
        }
        let mut params: Vec<Value> = cols.into_iter().map(|(_, v)| v).collect();
        params.extend(where_params.iter().cloned());
        let table = self.qualified(t);
        let n = q
            .exec_iter(format!("UPDATE {table} SET {set} WHERE {filter}"), params)
            .map_err(db)?
            .affected_rows();
        if n > 0 {
            return Ok(());
        }
        // MySQL reports changed rows: an identical rewrite also affects none.
        let found: Option<u8> = q
            .exec_first(
                format!("SELECT 1 FROM {table} WHERE {filter}"),
                where_params,
            )
            .map_err(db)?;
        found
            .map(|_| ())
            .ok_or(StoreError("row not found for this organization".into()))
    }

    /// [`StorageBinding::delete`] on the caller's connection or transaction: clears the field's
    /// protected columns (they must be nullable).
    pub fn delete_with<Q: Queryable>(&self, q: &mut Q, ctx: &FieldContext) -> StoreResult<u64> {
        let (t, f) = self.field(ctx)?;
        let mut cols = vec![
            format!("`{}` = NULL", f.column),
            format!("`{}` = NULL", f.ds_column),
        ];
        if let Some(b) = &f.bi_column {
            cols.push(format!("`{b}` = NULL"));
        }
        let n = q
            .exec_iter(
                format!(
                    "UPDATE {} SET {} WHERE {} AND `{}` IS NOT NULL",
                    self.qualified(t),
                    cols.join(", "),
                    t.pk_filter(),
                    f.column
                ),
                t.pk_params(&ctx.record_pk)?,
            )
            .map_err(db)?
            .affected_rows();
        Ok(n)
    }
}

type InlineRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<String>,
    Option<u32>,
);

impl StorageBinding for MySqlInlineBinding {
    fn write(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        self.write_with(&mut self.conn()?, ctx, value, data_subject_id)
    }

    fn read(&self, ctx: &FieldContext) -> StoreResult<Option<StoredValue>> {
        let (t, f) = self.field(ctx)?;
        let opt = |c: &Option<String>| c.as_ref().map_or("NULL".to_owned(), |c| format!("`{c}`"));
        let row: Option<InlineRow> = self
            .conn()?
            .exec_first(
                format!(
                    "SELECT `{}`, `{}`, {}, `{}`, `{}`, {}, {} FROM {} WHERE {}",
                    f.column,
                    f.ds_column,
                    opt(&f.bi_column),
                    f.label_column,
                    f.version_column,
                    opt(&t.org_column),
                    opt(&t.row_version_column),
                    self.qualified(t),
                    t.pk_filter()
                ),
                t.pk_params(&ctx.record_pk)?,
            )
            .map_err(db)?;
        let Some((Some(ciphertext), signature, bi, label, version, org_id, row_version)) = row
        else {
            return Ok(None);
        };
        // A value without its signature or key references fails closed.
        let (Some(signature), Some(key_label), Some(key_version)) = (signature, label, version)
        else {
            return Err(StoreError("incomplete protected value".into()));
        };
        Ok(Some(StoredValue {
            binding: Binding {
                org_id,
                key_label,
                key_version,
            },
            ciphertext,
            signature,
            blind_index: bi,
            row_version,
        }))
    }

    fn delete(&self, ctx: &FieldContext) -> StoreResult<u64> {
        self.delete_with(&mut self.conn()?, ctx)
    }

    fn find_by_blind_index(
        &self,
        table: &str,
        column: &str,
        blind_indexes: &[String],
    ) -> StoreResult<Vec<RecordPk>> {
        check_lookup(blind_indexes)?;
        let t = self.table(table)?;
        let bi = t
            .fields
            .iter()
            .find(|f| f.column == column)
            .and_then(|f| f.bi_column.as_ref())
            .ok_or(StoreError("column is not searchable".into()))?;
        let keys = t
            .pk_columns
            .iter()
            .map(|c| format!("CAST(`{c}` AS CHAR)"))
            .collect::<Vec<_>>()
            .join(", ");
        let order = t
            .pk_columns
            .iter()
            .map(|c| format!("`{c}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let params: Vec<Value> = blind_indexes
            .iter()
            .map(|b| Value::from(b.as_str()))
            .collect();
        let rows: Vec<Row> = self
            .conn()?
            .exec(
                format!(
                    "SELECT {keys} FROM {} WHERE `{bi}` IN ({}) ORDER BY {order}",
                    self.qualified(t),
                    placeholders(blind_indexes.len())
                ),
                params,
            )
            .map_err(db)?;
        rows.into_iter()
            .map(|row| {
                (0..t.pk_columns.len())
                    .map(|i| match row.get_opt::<String, usize>(i) {
                        Some(Ok(v)) => Ok(v),
                        _ => Err(StoreError("record key".into())),
                    })
                    .collect()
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
        let mut c = self.conn()?;
        let mut cleared: u64 = 0;
        for t in &self.tables {
            let searchable: Vec<(&InlineField, &String)> = t
                .fields
                .iter()
                .filter_map(|f| f.bi_column.as_ref().map(|b| (f, b)))
                .collect();
            if searchable.is_empty() {
                continue;
            }
            let subject = t
                .subject_column
                .as_ref()
                .ok_or(StoreError("table without data_subject_id column".into()))?;
            for (f, bi) in searchable {
                let mut filter = format!("`{subject}` = ? AND `{bi}` IS NOT NULL");
                let mut params: Vec<Value> = vec![data_subject_id.into()];
                if let Some(o) = &t.org_column {
                    filter.push_str(&format!(" AND `{o}` <=> ?"));
                    params.push(org_id.into());
                }
                if let Some(labels) = key_labels {
                    filter.push_str(&format!(
                        " AND `{}` IN ({})",
                        f.label_column,
                        placeholders(labels.len())
                    ));
                    params.extend(labels.iter().map(|l| Value::from(l.as_str())));
                }
                c.exec_drop(
                    format!(
                        "UPDATE {} SET `{bi}` = NULL WHERE {filter}",
                        self.qualified(t)
                    ),
                    params,
                )
                .map_err(db)?;
                cleared = cleared.saturating_add(c.affected_rows());
            }
        }
        Ok(cleared)
    }
}

// ============================================================================= rotation reads

fn opt_at<T: mysql::prelude::FromValue>(row: &Row, i: usize) -> StoreResult<Option<T>> {
    match row.get_opt::<Option<T>, usize>(i) {
        Some(Ok(v)) => Ok(v),
        _ => Err(StoreError("unexpected column value".into())),
    }
}

fn rotation_limit(limit: u32) -> StoreResult<u32> {
    if limit == 0 || limit > MAX_ROTATION_BATCH {
        return Err(StoreError("rotation batch size".into()));
    }
    Ok(limit)
}

impl RotationSource for MySqlSidecarBinding {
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
        let limit = rotation_limit(limit)?;
        let mut params: Vec<Value> = vec![
            self.service.as_str().into(),
            name(table)?.into(),
            name(column)?.into(),
            org_id.into(),
            key_label.into(),
            below_version.into(),
        ];
        let after_filter = match after {
            Some(a) => {
                let pk = record_pk_string(a).ok_or(StoreError("invalid record_pk".into()))?;
                params.push(pk.into());
                " AND record_pk > ?"
            }
            None => "",
        };
        params.push(limit.into());
        let rows: Vec<Row> = self
            .conn()?
            .exec(
                format!(
                    "SELECT record_pk, org_id, key_label, key_version, row_version, ciphertext_value, value_ds, value_bi, \
                     data_subject_id FROM {} WHERE service_name = ? AND table_name = ? AND column_name = ? \
                     AND org_id <=> ? AND key_label = ? AND key_version < ?{after_filter} ORDER BY record_pk LIMIT ?",
                    self.t
                ),
                params,
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| {
                let pk: String = opt_at(r, 0)?.ok_or(StoreError("record_pk".into()))?;
                let (Some(key_label), Some(key_version), Some(ciphertext), Some(signature)) = (
                    opt_at::<String>(r, 2)?,
                    opt_at::<u32>(r, 3)?,
                    opt_at::<String>(r, 5)?,
                    opt_at::<String>(r, 6)?,
                ) else {
                    return Err(StoreError("incomplete envelope".into()));
                };
                Ok(RotationRow {
                    record_pk: parse_record_pk(&pk).ok_or(StoreError("stored record_pk".into()))?,
                    value: StoredValue {
                        binding: Binding {
                            org_id: opt_at(r, 1)?,
                            key_label,
                            key_version,
                        },
                        ciphertext,
                        signature,
                        blind_index: opt_at(r, 7)?,
                        row_version: opt_at(r, 4)?,
                    },
                    data_subject_id: opt_at(r, 8)?,
                })
            })
            .collect()
    }
}

impl RotationSource for MySqlInlineBinding {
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
        let limit = rotation_limit(limit)?;
        let t = self.table(table)?;
        let f = t
            .fields
            .iter()
            .find(|f| f.column == column)
            .ok_or(StoreError("column not bound".into()))?;
        let opt = |c: &Option<String>| c.as_ref().map_or("NULL".to_owned(), |c| format!("`{c}`"));
        let pk_list = t
            .pk_columns
            .iter()
            .map(|c| format!("`{c}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let pk_cast = t
            .pk_columns
            .iter()
            .map(|c| format!("CAST(`{c}` AS CHAR)"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut filter = format!(
            "`{}` = ? AND `{}` < ? AND `{}` IS NOT NULL",
            f.label_column, f.version_column, f.column
        );
        let mut params: Vec<Value> = vec![key_label.into(), below_version.into()];
        if let Some(o) = &t.org_column {
            filter.push_str(&format!(" AND `{o}` <=> ?"));
            params.push(org_id.into());
        }
        if let Some(a) = after {
            params.extend(t.pk_params(a)?);
            filter.push_str(&format!(
                " AND ({pk_list}) > ({})",
                placeholders(t.pk_columns.len())
            ));
        }
        params.push(limit.into());
        let rows: Vec<Row> = self
            .conn()?
            .exec(
                format!(
                    "SELECT {pk_cast}, `{}`, `{}`, {}, `{}`, `{}`, {}, {}, {} FROM {} WHERE {filter} ORDER BY {pk_list} LIMIT ?",
                    f.column,
                    f.ds_column,
                    opt(&f.bi_column),
                    f.label_column,
                    f.version_column,
                    opt(&t.org_column),
                    opt(&t.row_version_column),
                    opt(&t.subject_column),
                    self.qualified(t),
                ),
                params,
            )
            .map_err(db)?;
        let n = t.pk_columns.len();
        let at = |i: usize| n.saturating_add(i);
        rows.iter()
            .map(|r| {
                let record_pk = (0..n)
                    .map(|i| opt_at::<String>(r, i)?.ok_or(StoreError("record key".into())))
                    .collect::<StoreResult<Vec<String>>>()?;
                let (Some(ciphertext), Some(signature), Some(key_label), Some(key_version)) = (
                    opt_at::<String>(r, at(0))?,
                    opt_at::<String>(r, at(1))?,
                    opt_at::<String>(r, at(3))?,
                    opt_at::<u32>(r, at(4))?,
                ) else {
                    return Err(StoreError("incomplete protected value".into()));
                };
                Ok(RotationRow {
                    record_pk,
                    value: StoredValue {
                        binding: Binding {
                            org_id: opt_at(r, at(5))?,
                            key_label,
                            key_version,
                        },
                        ciphertext,
                        signature,
                        blind_index: opt_at(r, at(2))?,
                        row_version: opt_at(r, at(6))?,
                    },
                    data_subject_id: opt_at(r, at(7))?,
                })
            })
            .collect()
    }
}
