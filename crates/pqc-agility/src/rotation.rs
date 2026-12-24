//! Rotation batches (Blueprint Section 11 steps 3 and 4) over the application's tables, from the
//! deployment configuration.
//!
//! A [`RotationTarget`] names where a field's values live (inline columns of the business table,
//! or the sidecar `crypto_envelopes` table) and where the rotated values go: the same table by
//! default, or the same layout in another database. The layout is checked against the database
//! catalog once, when the target is opened.

use std::sync::Arc;

use pqc_agility_core::crypto_core::CoreResult;
use pqc_agility_core::engine::{
    Engine, RotationBatch, RotationProgress, SubjectValueCount, ValidationReport,
};
use pqc_agility_core::storage::{MAX_ROTATION_BATCH, RotationSource, StorageBinding};

pub use pqc_agility_core::storage::{InlineField, InlineTable};

use crate::{DatabaseKind, Deployment, Error, Result};

/// Where a field's protected values live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Columns of the business table (Pattern A).
    Inline(InlineTable),
    /// The sidecar table (Pattern B), usually `crypto_envelopes`, rows of this service.
    Sidecar {
        /// The sidecar table's name.
        table: String,
    },
}

/// One side of a rotation: the values to read, or where to write them.
struct Side {
    reader: Arc<dyn RotationSource>,
    writer: Arc<dyn StorageBinding>,
}

/// The source and target of a rotation.
pub struct RotationTarget {
    source: Side,
    target: Side,
}

impl std::fmt::Debug for RotationTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RotationTarget")
    }
}

impl RotationTarget {
    /// Opens the source in the configured database and the target in the database named by
    /// `target_env_prefix` (`None`: the same database and table, so values are rotated in
    /// place). Each side needs `{prefix}_APP_SCHEMA`; the sidecar layout also needs
    /// `service_name`.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::Engine;
    /// # use pqc_agility::rotation::{InlineField, InlineTable, Layout, RotationTarget};
    /// # use pqc_agility::RotationBatch;
    /// # fn example(engine: &Engine, config: &str, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let layout = Layout::Inline(
    ///     InlineTable::new("customers", &["customer_id"]).field(InlineField::new("email").searchable()),
    /// );
    /// let target = RotationTarget::from_config(config, &layout, None)?; // in place
    /// let mut after = None;
    /// loop {
    ///     let batch = RotationBatch {
    ///         table: "customers".into(),
    ///         column: "email".into(),
    ///         org_id: Some(org_id.into()),
    ///         target_version: 2,
    ///         after,
    ///         limit: 500,
    ///     };
    ///     let progress = target.rotate_batch(engine, &batch)?;
    ///     if progress.done {
    ///         break;
    ///     }
    ///     after = progress.next_after;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Key rotation](https://pqcagility.dev/docs/guides/rotation/).
    pub fn from_config(
        config_json: &str,
        layout: &Layout,
        target_env_prefix: Option<&str>,
    ) -> Result<Self> {
        let d = Deployment::parse(config_json)?;
        let source = side(&d, layout)?;
        let target = match target_env_prefix {
            None => Side {
                reader: source.reader.clone(),
                writer: source.writer.clone(),
            },
            Some(prefix) => {
                let mut t = d.clone();
                t.database_prefix = prefix.to_owned();
                side(&t, layout)?
            }
        };
        Ok(Self { source, target })
    }

    /// One batch: re-protects values under `batch.target_version` and writes them to the target
    /// (see [`Engine::rotate_batch`]).
    pub fn rotate_batch(
        &self,
        engine: &Engine,
        batch: &RotationBatch,
    ) -> CoreResult<RotationProgress> {
        engine.rotate_batch(
            self.source.reader.clone(),
            self.target.writer.clone(),
            batch,
        )
    }

    /// Validates one batch of the target against the source (see [`Engine::validate_batch`]).
    pub fn validate_batch(
        &self,
        engine: &Engine,
        batch: &RotationBatch,
    ) -> CoreResult<ValidationReport> {
        engine.validate_batch(
            self.source.reader.clone(),
            self.target.writer.clone(),
            batch,
        )
    }

    /// The number of values of the field on the source and on the target, for the row-count
    /// check.
    pub fn count_values(
        &self,
        engine: &Engine,
        table: &str,
        column: &str,
        org_id: Option<&str>,
    ) -> CoreResult<(u64, u64)> {
        Ok((
            engine.count_values(self.source.reader.clone(), table, column, org_id)?,
            engine.count_values(self.target.reader.clone(), table, column, org_id)?,
        ))
    }

    /// One page of a Mode C field's values on the source, by stored format (see
    /// [`Engine::count_subject_values`]).
    pub fn count_subject_values(
        &self,
        engine: &Engine,
        table: &str,
        column: &str,
        org_id: Option<&str>,
        after: Option<&[String]>,
        limit: u32,
    ) -> CoreResult<SubjectValueCount> {
        engine.count_subject_values(
            self.source.reader.clone(),
            table,
            column,
            org_id,
            after,
            limit,
        )
    }

    /// All of a Mode C field's values on the source, by stored format, in pages of
    /// [`MAX_ROTATION_BATCH`]. Before setting `subject_values.accept_v1` to false, run it for
    /// each Mode C column: `uncommitted` must be 0, and `unverifiable` lists what could not be
    /// checked.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility::Engine;
    /// # use pqc_agility::rotation::RotationTarget;
    /// # fn example(engine: &Engine, target: &RotationTarget, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let count = target.count_all_subject_values(engine, "patients", "date_of_birth", Some(org_id))?;
    /// if count.uncommitted > 0 {
    ///     println!("{} values still in the old format: run a rotation job first", count.uncommitted);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn count_all_subject_values(
        &self,
        engine: &Engine,
        table: &str,
        column: &str,
        org_id: Option<&str>,
    ) -> CoreResult<SubjectValueCount> {
        let mut total = SubjectValueCount::default();
        loop {
            let after = total.next_after.clone();
            let page = self.count_subject_values(
                engine,
                table,
                column,
                org_id,
                after.as_deref(),
                MAX_ROTATION_BATCH,
            )?;
            total.merge(page);
            if total.done {
                return Ok(total);
            }
        }
    }
}

/// Binds the layout in the database of `d.database_prefix`.
fn side(d: &Deployment, layout: &Layout) -> Result<Side> {
    let chain = d.chain()?;
    let missing_schema = || {
        Error::config(format!(
            "database ({}): APP_SCHEMA is required for rotation",
            d.database_prefix
        ))
    };
    let service = || {
        d.service_name
            .clone()
            .ok_or_else(|| Error::config("service_name is required for a sidecar layout"))
    };
    if d.database == DatabaseKind::Postgres {
        use pqc_agility_store_postgres::binding::{PgInlineBinding, PgSidecarBinding};
        let cfg = d.pg_config()?;
        let schema = cfg.app_schema.clone().ok_or_else(missing_schema)?;
        let pool = cfg.pool()?;
        Ok(match layout {
            Layout::Inline(t) => {
                let b = Arc::new(PgInlineBinding::new(pool, &schema, vec![t.clone()])?);
                Side {
                    reader: b.clone(),
                    writer: b,
                }
            }
            Layout::Sidecar { table } => {
                let b = Arc::new(PgSidecarBinding::new(
                    pool,
                    &service()?,
                    &schema,
                    table,
                    chain,
                )?);
                Side {
                    reader: b.clone(),
                    writer: b,
                }
            }
        })
    } else {
        use pqc_agility_store_mysql::binding::{MySqlInlineBinding, MySqlSidecarBinding};
        let cfg = d.mysql_config()?;
        let schema = cfg.app_schema.clone().ok_or_else(missing_schema)?;
        let pool = cfg.pool()?;
        Ok(match layout {
            Layout::Inline(t) => {
                let b = Arc::new(MySqlInlineBinding::new(pool, &schema, vec![t.clone()])?);
                Side {
                    reader: b.clone(),
                    writer: b,
                }
            }
            Layout::Sidecar { table } => {
                let b = Arc::new(MySqlSidecarBinding::new(
                    pool,
                    &service()?,
                    &schema,
                    table,
                    chain,
                )?);
                Side {
                    reader: b.clone(),
                    writer: b,
                }
            }
        })
    }
}
