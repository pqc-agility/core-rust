//! The connection pool used by every MySQL / MariaDB adapter.
//!
//! With static credentials it is the driver's pool. With dynamic credentials
//! ([`DatabaseCredentials`], for example users issued by the Vault / OpenBao database secrets
//! engine), the driver's pool is rebuilt with newly issued credentials once the current ones are
//! due for renewal. Connections in use finish on the previous pool, which closes when the last of
//! them is returned, so no connection outlives its credentials by more than one checkout.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use mysql::{OptsBuilder, Pool, PooledConn};
use pqc_agility_core::credentials::DatabaseCredentials;

/// A cloneable pool handle (clones share the pool).
#[derive(Clone)]
pub struct MySqlPool {
    inner: Arc<Inner>,
}

struct Inner {
    /// Connection settings without user and password when credentials are dynamic.
    opts: OptsBuilder,
    credentials: Option<Arc<dyn DatabaseCredentials>>,
    /// The current driver pool and when its credentials are due for renewal.
    current: Mutex<(Pool, Option<Instant>)>,
}

impl std::fmt::Debug for MySqlPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlPool")
            .field("dynamic_credentials", &self.inner.credentials.is_some())
            .finish_non_exhaustive()
    }
}

/// Credential failures reach the adapters as an I/O error ("mysql unavailable"), never with the
/// secrets engine's details.
fn unavailable() -> mysql::Error {
    mysql::Error::IoError(std::io::Error::other("database credentials unavailable"))
}

fn build(
    opts: &OptsBuilder,
    credentials: Option<&Arc<dyn DatabaseCredentials>>,
) -> Result<(Pool, Option<Instant>), mysql::Error> {
    match credentials {
        None => Ok((Pool::new(opts.clone())?, None)),
        Some(source) => {
            let c = source.current().map_err(|_| unavailable())?;
            let opts = opts
                .clone()
                .user(Some(c.username.clone()))
                .pass(Some(c.password.as_str().to_owned()));
            Ok((Pool::new(opts)?, c.renew_at))
        }
    }
}

impl MySqlPool {
    /// Opens the pool (with static credentials already in `opts`, or with the current dynamic
    /// ones).
    pub(crate) fn open(
        opts: OptsBuilder,
        credentials: Option<Arc<dyn DatabaseCredentials>>,
    ) -> Result<Self, mysql::Error> {
        let current = build(&opts, credentials.as_ref())?;
        Ok(Self {
            inner: Arc::new(Inner {
                opts,
                credentials,
                current: Mutex::new(current),
            }),
        })
    }

    /// A connection. When the credentials are due, the pool is rebuilt first; if renewal fails,
    /// the current pool keeps serving until the next attempt (its credentials remain valid
    /// until the end of their lease).
    pub fn get_conn(&self) -> Result<PooledConn, mysql::Error> {
        let pool = {
            let mut current = self
                .inner
                .current
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let due = current.1.is_some_and(|at| Instant::now() >= at);
            if due && let Ok(next) = build(&self.inner.opts, self.inner.credentials.as_ref()) {
                *current = next;
            }
            current.0.clone()
        };
        pool.get_conn()
    }
}
