//! Storage binding (`IStorageBindingAdapter`, Blueprint Section 10) for PostgreSQL, with rotation
//! reads: the `crypto_envelopes` sidecar of one service (Pattern B, [`PgSidecarBinding`]) and
//! inline columns on business tables (Pattern A, [`PgInlineBinding`]).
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
        return Err(StoreError::invalid_input("invalid identifier"));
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
        return Err(StoreError::data("invalid stored value"));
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
        ciphertext: ciphertext.ok_or(StoreError::data("envelope without ciphertext"))?,
        signature: col(row, 6)?,
        blind_index: col(row, 7)?,
        row_version: col::<Option<i64>>(row, 4)?
            .map(|v| u32::try_from(v).map_err(|_| StoreError::data("row version")))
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
            return Err(StoreError::invalid_input("invalid service name"));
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
        record_pk_string(&ctx.record_pk).ok_or(StoreError::invalid_input("invalid record_pk"))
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
            .ok_or(StoreError::unavailable("random"))?)?;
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
                parse_record_pk(&pk).ok_or(StoreError::data("stored record_pk"))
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
            return Err(StoreError::invalid_input("invalid data subject"));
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
            return Err(StoreError::invalid_input("rotation batch size"));
        }
        let after = match after {
            Some(a) => {
                Some(record_pk_string(a).ok_or(StoreError::invalid_input("invalid record_pk"))?)
            }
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
                    record_pk: parse_record_pk(&pk).ok_or(StoreError::data("stored record_pk"))?,
                    value,
                    data_subject_id,
                })
            })
            .collect()
    }
}

// ============================================================================= inline

pub use pqc_agility_core::storage::{InlineField, InlineTable};

/// A bound table with the declared SQL type of each of its columns (read from the catalog), so
/// text parameters are cast to the column's own type and comparisons can use its indexes.
#[derive(Debug, Clone)]
struct BoundTable {
    layout: InlineTable,
    types: std::collections::BTreeMap<String, String>,
}

impl BoundTable {
    /// `$n::text::<declared type>`.
    fn cast(&self, column: &str, n: usize) -> StoreResult<String> {
        let ty = self
            .types
            .get(column)
            .ok_or(StoreError::invalid_input(format!(
                "column {column} not found"
            )))?;
        Ok(format!("${n}::text::{ty}"))
    }

    /// `"pk1" = $n::… AND "pk2" = $n+1::…`, starting at `$first`.
    fn pk_filter(&self, first: usize) -> StoreResult<String> {
        Ok(self
            .layout
            .pk_columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                Ok(format!(
                    "\"{c}\" = {}",
                    self.cast(c, first.saturating_add(i))?
                ))
            })
            .collect::<StoreResult<Vec<_>>>()?
            .join(" AND "))
    }
}

/// Pattern A: inline columns on business tables.
///
/// Values cross the port as text: [`PgInlineBinding::columns`] returns each column with its text
/// value, and [`PgInlineBinding::column_type`] the declared type to cast it to in the
/// application's own `INSERT` (`$n::text::<type>`).
pub struct PgInlineBinding {
    pool: PgPool,
    schema: String,
    tables: Vec<BoundTable>,
}

impl std::fmt::Debug for PgInlineBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgInlineBinding")
    }
}

fn opt_text(row: &postgres::Row, i: usize) -> StoreResult<Option<String>> {
    col::<Option<String>>(row, i)
}

fn opt_u32(row: &postgres::Row, i: usize) -> StoreResult<Option<u32>> {
    opt_text(row, i)?
        .map(|v| {
            v.parse::<u32>()
                .map_err(|_| StoreError::data("value out of range"))
        })
        .transpose()
}

fn params_ref(params: &[Option<String>]) -> Vec<crate::Param<'_>> {
    params.iter().map(|p| p as crate::Param<'_>).collect()
}

impl PgInlineBinding {
    /// Binds the described tables of `schema` (the service's own schema), reading each column's
    /// declared type from the catalog; every named column must exist.
    pub fn new(pool: PgPool, schema: &str, tables: Vec<InlineTable>) -> StoreResult<Self> {
        let schema = name(schema)?;
        let check = |c: &str| name(c).map(|_| ());
        let mut bound = Vec::new();
        {
            let mut conn = pool.get()?;
            let client = conn.client()?;
            for layout in tables {
                layout.validate(&check)?;
                let rows = client
                    .query(
                        "SELECT a.attname::text, format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute a \
                         WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped",
                        &[&format!("{schema}.{}", layout.table)],
                    )
                    .map_err(db)?;
                let types: std::collections::BTreeMap<String, String> = rows
                    .iter()
                    .map(|r| Ok((col::<String>(r, 0)?, col::<String>(r, 1)?)))
                    .collect::<StoreResult<_>>()?;
                if types.is_empty() {
                    return Err(StoreError::invalid_input(format!(
                        "table {} not found",
                        layout.table
                    )));
                }
                let t = BoundTable { layout, types };
                let l = &t.layout;
                for c in l
                    .pk_columns
                    .iter()
                    .chain(&l.org_column)
                    .chain(&l.subject_column)
                    .chain(&l.row_version_column)
                    .chain(l.fields.iter().flat_map(InlineField::column_names))
                {
                    t.cast(c, 1)?;
                }
                bound.push(t);
            }
        }
        Ok(Self {
            pool,
            schema,
            tables: bound,
        })
    }

    fn table(&self, table: &str) -> StoreResult<&BoundTable> {
        self.tables
            .iter()
            .find(|t| t.layout.table == table)
            .ok_or(StoreError::invalid_input("table not bound"))
    }

    fn field<'a>(&'a self, ctx: &FieldContext) -> StoreResult<(&'a BoundTable, &'a InlineField)> {
        let t = self.table(&ctx.table)?;
        Ok((t, t.layout.find_field(&ctx.column)?))
    }

    fn qualified(&self, t: &BoundTable) -> String {
        format!("{}.\"{}\"", self.schema, t.layout.table)
    }

    /// The declared SQL type of a bound column (for `$n::text::<type>` in the application's own
    /// statements).
    pub fn column_type(&self, table: &str, column: &str) -> StoreResult<&str> {
        self.table(table)?
            .types
            .get(column)
            .map(String::as_str)
            .ok_or(StoreError::invalid_input(format!(
                "column {column} not found"
            )))
    }

    /// Column names and text values of a protected field, for the application's own `INSERT` (or
    /// ORM) of a new business row; the row's `org_id` and `data_subject_id` columns are the
    /// application's.
    pub fn columns(
        &self,
        ctx: &FieldContext,
        value: &StoredValue,
    ) -> StoreResult<Vec<(String, Option<String>)>> {
        let (_, f) = self.field(ctx)?;
        check_value(value, None)?;
        let mut out = vec![
            (f.column.clone(), Some(value.ciphertext.clone())),
            (f.ds_column.clone(), Some(value.signature.clone())),
            (
                f.label_column.clone(),
                Some(value.binding.key_label.clone()),
            ),
            (
                f.version_column.clone(),
                Some(value.binding.key_version.to_string()),
            ),
        ];
        match (&f.bi_column, &value.blind_index) {
            (Some(c), b) => out.push((c.clone(), b.clone())),
            (None, Some(_)) => return Err(StoreError::invalid_input("column is not searchable")),
            (None, None) => {}
        }
        Ok(out)
    }

    /// [`StorageBinding::write`] on the caller's client or transaction: updates the field of an
    /// existing row of the value's organization (and data subject, when given).
    pub fn write_with<C: GenericClient>(
        &self,
        client: &mut C,
        ctx: &FieldContext,
        value: &StoredValue,
        data_subject_id: Option<&str>,
    ) -> StoreResult<()> {
        let (t, _) = self.field(ctx)?;
        check_value(value, data_subject_id)?;
        t.layout.check_record_pk(&ctx.record_pk)?;
        let mut params: Vec<Option<String>> = Vec::new();
        let mut set = Vec::new();
        for (c, v) in self.columns(ctx, value)? {
            params.push(v);
            set.push(format!("\"{c}\" = {}", t.cast(&c, params.len())?));
        }
        let mut filter = t.pk_filter(params.len().saturating_add(1))?;
        params.extend(ctx.record_pk.iter().cloned().map(Some));
        if let Some(o) = &t.layout.org_column {
            params.push(value.binding.org_id.clone());
            filter.push_str(&format!(
                " AND \"{o}\" IS NOT DISTINCT FROM {}",
                t.cast(o, params.len())?
            ));
        }
        if let (Some(s), Some(d)) = (&t.layout.subject_column, data_subject_id) {
            params.push(Some(d.to_owned()));
            filter.push_str(&format!(" AND \"{s}\" = {}", t.cast(s, params.len())?));
        }
        // PostgreSQL counts matched rows, so an identical rewrite still reports one.
        let n = client
            .execute(
                &format!(
                    "UPDATE {} SET {} WHERE {filter}",
                    self.qualified(t),
                    set.join(", ")
                ),
                &params_ref(&params),
            )
            .map_err(db)?;
        if n == 0 {
            return Err(StoreError::invalid_input(
                "row not found for this organization",
            ));
        }
        Ok(())
    }

    /// [`StorageBinding::delete`] on the caller's client or transaction: clears the field's
    /// protected columns (they must be nullable).
    pub fn delete_with<C: GenericClient>(
        &self,
        client: &mut C,
        ctx: &FieldContext,
    ) -> StoreResult<u64> {
        let (t, f) = self.field(ctx)?;
        t.layout.check_record_pk(&ctx.record_pk)?;
        let mut cols = vec![
            format!("\"{}\" = NULL", f.column),
            format!("\"{}\" = NULL", f.ds_column),
        ];
        if let Some(b) = &f.bi_column {
            cols.push(format!("\"{b}\" = NULL"));
        }
        let params: Vec<Option<String>> = ctx.record_pk.iter().cloned().map(Some).collect();
        client
            .execute(
                &format!(
                    "UPDATE {} SET {} WHERE {} AND \"{}\" IS NOT NULL",
                    self.qualified(t),
                    cols.join(", "),
                    t.pk_filter(1)?,
                    f.column
                ),
                &params_ref(&params),
            )
            .map_err(db)
    }

    /// `"col"::text`, or a text `NULL` when the table has no such column.
    fn text_or_null(c: &Option<String>) -> String {
        c.as_ref()
            .map_or("NULL::text".to_owned(), |c| format!("\"{c}\"::text"))
    }

    /// The field's value columns as text: ciphertext, signature, blind index, label, version,
    /// org, row version, subject.
    fn value_columns(t: &BoundTable, f: &InlineField) -> String {
        format!(
            "\"{}\"::text, \"{}\"::text, {}, \"{}\"::text, \"{}\"::text, {}, {}, {}",
            f.column,
            f.ds_column,
            Self::text_or_null(&f.bi_column),
            f.label_column,
            f.version_column,
            Self::text_or_null(&t.layout.org_column),
            Self::text_or_null(&t.layout.row_version_column),
            Self::text_or_null(&t.layout.subject_column),
        )
    }

    /// Parses [`Self::value_columns`] starting at column `at`; `None` when the field is empty.
    fn parse_value(
        row: &postgres::Row,
        at: usize,
    ) -> StoreResult<Option<(StoredValue, Option<String>)>> {
        let i = |n: usize| at.saturating_add(n);
        let Some(ciphertext) = opt_text(row, i(0))? else {
            return Ok(None);
        };
        // A value without its signature or key references fails closed.
        let (Some(signature), Some(key_label), Some(key_version)) = (
            opt_text(row, i(1))?,
            opt_text(row, i(3))?,
            opt_u32(row, i(4))?,
        ) else {
            return Err(StoreError::data("incomplete protected value"));
        };
        Ok(Some((
            StoredValue {
                binding: Binding {
                    org_id: opt_text(row, i(5))?,
                    key_label,
                    key_version,
                },
                ciphertext,
                signature,
                blind_index: opt_text(row, i(2))?,
                row_version: opt_u32(row, i(6))?,
            },
            opt_text(row, i(7))?,
        )))
    }

    fn pk_text(t: &BoundTable) -> String {
        t.layout
            .pk_columns
            .iter()
            .map(|c| format!("\"{c}\"::text"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn pk_order(t: &BoundTable) -> String {
        t.layout
            .pk_columns
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl StorageBinding for PgInlineBinding {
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
        let (t, f) = self.field(ctx)?;
        t.layout.check_record_pk(&ctx.record_pk)?;
        let params: Vec<Option<String>> = ctx.record_pk.iter().cloned().map(Some).collect();
        let mut c = self.pool.get()?;
        let row = c
            .client()?
            .query_opt(
                &format!(
                    "SELECT {} FROM {} WHERE {}",
                    Self::value_columns(t, f),
                    self.qualified(t),
                    t.pk_filter(1)?
                ),
                &params_ref(&params),
            )
            .map_err(db)?;
        match row {
            Some(r) => Ok(Self::parse_value(&r, 0)?.map(|(v, _)| v)),
            None => Ok(None),
        }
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
        let t = self.table(table)?;
        let bi = t
            .layout
            .fields
            .iter()
            .find(|f| f.column == column)
            .and_then(|f| f.bi_column.as_ref())
            .ok_or(StoreError::invalid_input("column is not searchable"))?;
        let ty = self.column_type(table, bi)?;
        let mut c = self.pool.get()?;
        let rows = c
            .client()?
            .query(
                &format!(
                    "SELECT {} FROM {} WHERE \"{bi}\" = ANY($1::text[]::{ty}[]) ORDER BY {}",
                    Self::pk_text(t),
                    self.qualified(t),
                    Self::pk_order(t)
                ),
                &[&blind_indexes],
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| {
                (0..t.layout.pk_columns.len())
                    .map(|i| col::<String>(r, i))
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
            return Err(StoreError::invalid_input("invalid data subject"));
        }
        if key_labels.is_some_and(<[String]>::is_empty) {
            return Ok(0);
        }
        let labels: Option<Vec<String>> = key_labels.map(<[String]>::to_vec);
        let mut c = self.pool.get()?;
        let client = c.client()?;
        let mut cleared: u64 = 0;
        for t in &self.tables {
            let searchable: Vec<(&InlineField, &String)> = t
                .layout
                .fields
                .iter()
                .filter_map(|f| f.bi_column.as_ref().map(|b| (f, b)))
                .collect();
            if searchable.is_empty() {
                continue;
            }
            let subject = t
                .layout
                .subject_column
                .as_ref()
                .ok_or(StoreError::invalid_input(
                    "table without data_subject_id column",
                ))?;
            for (f, bi) in searchable {
                // Every parameter is referenced, so each statement has the same three parameters.
                let org_filter = match &t.layout.org_column {
                    Some(o) => format!("\"{o}\" IS NOT DISTINCT FROM {}", t.cast(o, 2)?),
                    None => "($2::text IS NULL OR $2::text IS NOT NULL)".to_owned(),
                };
                let label_ty = self.column_type(&t.layout.table, &f.label_column)?;
                let sql = format!(
                    "UPDATE {} SET \"{bi}\" = NULL WHERE \"{subject}\" = {} AND \"{bi}\" IS NOT NULL AND {org_filter} \
                     AND ($3::text[] IS NULL OR \"{}\" = ANY($3::text[]::{label_ty}[]))",
                    self.qualified(t),
                    t.cast(subject, 1)?,
                    f.label_column
                );
                let n = client
                    .execute(&sql, &[&data_subject_id, &org_id, &labels])
                    .map_err(db)?;
                cleared = cleared.saturating_add(n);
            }
        }
        Ok(cleared)
    }
}

impl RotationSource for PgInlineBinding {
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
            return Err(StoreError::invalid_input("rotation batch size"));
        }
        let t = self.table(table)?;
        let f = t.layout.find_field(column)?;
        let mut params: Vec<Option<String>> =
            vec![Some(key_label.to_owned()), Some(below_version.to_string())];
        let mut filter = format!(
            "\"{}\" = {} AND \"{}\" < {} AND \"{}\" IS NOT NULL",
            f.label_column,
            t.cast(&f.label_column, 1)?,
            f.version_column,
            t.cast(&f.version_column, 2)?,
            f.column
        );
        if let Some(o) = &t.layout.org_column {
            params.push(org_id.map(str::to_owned));
            filter.push_str(&format!(
                " AND \"{o}\" IS NOT DISTINCT FROM {}",
                t.cast(o, params.len())?
            ));
        }
        if let Some(a) = after {
            t.layout.check_record_pk(a)?;
            let first = params.len().saturating_add(1);
            let marks = t
                .layout
                .pk_columns
                .iter()
                .enumerate()
                .map(|(i, c)| t.cast(c, first.saturating_add(i)))
                .collect::<StoreResult<Vec<_>>>()?
                .join(", ");
            params.extend(a.iter().cloned().map(Some));
            filter.push_str(&format!(" AND ({}) > ({marks})", Self::pk_order(t)));
        }
        params.push(Some(limit.to_string()));
        let limit_mark = format!("${}::text::bigint", params.len());
        let n = t.layout.pk_columns.len();
        let mut c = self.pool.get()?;
        let rows = c
            .client()?
            .query(
                &format!(
                    "SELECT {}, {} FROM {} WHERE {filter} ORDER BY {} LIMIT {limit_mark}",
                    Self::pk_text(t),
                    Self::value_columns(t, f),
                    self.qualified(t),
                    Self::pk_order(t)
                ),
                &params_ref(&params),
            )
            .map_err(db)?;
        rows.iter()
            .map(|r| {
                let record_pk = (0..n)
                    .map(|i| col::<String>(r, i))
                    .collect::<StoreResult<Vec<String>>>()?;
                let (value, data_subject_id) = Self::parse_value(r, n)?
                    .ok_or(StoreError::data("incomplete protected value"))?;
                Ok(RotationRow {
                    record_pk,
                    value,
                    data_subject_id,
                })
            })
            .collect()
    }
}
