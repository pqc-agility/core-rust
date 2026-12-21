//! The connection pool used by every MySQL / MariaDB adapter.
//!
//! The driver's own pool waits for a free connection without a limit, and connects while holding
//! its lock, so one slow connection stops every thread. Here a call waits at most the timeout.
//!
//! With dynamic credentials ([`DatabaseCredentials`], for example users issued by the Vault /
//! OpenBao database secrets engine), new credentials are fetched once the current ones are due for
//! renewal, and connections opened with the old ones are closed instead of being used again.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use mysql::prelude::{AsStatement, Queryable};
use mysql::{Binary, Conn, DriverError, OptsBuilder, Params, QueryResult, Result, Statement, Text};
use pqc_agility_core::credentials::DatabaseCredentials;

/// A cloneable pool handle (clones share the pool).
#[derive(Clone)]
pub struct MySqlPool {
    inner: Arc<Inner>,
}

/// Connection settings with the current credentials.
#[derive(Clone)]
struct Login {
    opts: OptsBuilder,
    renew_at: Option<Instant>,
    generation: u64,
}

struct Idle {
    conn: Conn,
    generation: u64,
}

struct State {
    idle: Vec<Idle>,
    open: usize,
}

struct Inner {
    /// Connection settings without user and password when credentials are dynamic.
    opts: OptsBuilder,
    credentials: Option<Arc<dyn DatabaseCredentials>>,
    login: Mutex<Login>,
    /// Held by the one thread that fetches new credentials.
    renewing: Mutex<()>,
    max: usize,
    timeout: Duration,
    state: Mutex<State>,
    freed: Condvar,
}

impl std::fmt::Debug for MySqlPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlPool")
            .field("dynamic_credentials", &self.inner.credentials.is_some())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Credential failures reach the adapters as an I/O error ("mysql unavailable"), never with the
/// secrets engine's details.
fn unavailable() -> mysql::Error {
    mysql::Error::IoError(std::io::Error::other("database credentials unavailable"))
}

fn timed_out() -> mysql::Error {
    DriverError::Timeout.into()
}

fn login(
    opts: &OptsBuilder,
    credentials: Option<&Arc<dyn DatabaseCredentials>>,
    generation: u64,
) -> Result<Login> {
    let Some(source) = credentials else {
        return Ok(Login {
            opts: opts.clone(),
            renew_at: None,
            generation,
        });
    };
    let c = source.current().map_err(|_| unavailable())?;
    Ok(Login {
        opts: opts
            .clone()
            .user(Some(c.username.clone()))
            .pass(Some(c.password.as_str().to_owned())),
        renew_at: c.renew_at,
        generation,
    })
}

impl Inner {
    /// Fetches new credentials when the current ones are due. If that fails, or another thread is
    /// already doing it, the current ones stay in use (they are valid until the end of their
    /// lease). Returns the current generation.
    fn renew(&self) -> u64 {
        let (due, generation) = {
            let login = lock(&self.login);
            (
                login.renew_at.is_some_and(|at| Instant::now() >= at),
                login.generation,
            )
        };
        if !due {
            return generation;
        }
        let Ok(_only_one) = self.renewing.try_lock() else {
            return generation;
        };
        // Another thread may have finished between the two locks.
        let current = lock(&self.login).generation;
        if current != generation {
            return current;
        }
        let next = generation.wrapping_add(1);
        match login(&self.opts, self.credentials.as_ref(), next) {
            Ok(renewed) => {
                *lock(&self.login) = renewed;
                // Idle connections with the old credentials close now, outside the lock.
                let old = {
                    let mut state = lock(&self.state);
                    let old = std::mem::take(&mut state.idle);
                    state.open = state.open.saturating_sub(old.len());
                    old
                };
                drop(old);
                self.freed.notify_all();
                next
            }
            Err(_) => generation,
        }
    }
}

/// A connection; it returns to the pool when dropped.
pub struct PooledConn {
    /// Present until dropped.
    conn: Option<Conn>,
    generation: u64,
    since: Instant,
    pool: Arc<Inner>,
}

impl std::fmt::Debug for PooledConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PooledConn")
    }
}

// `conn` is `None` only inside this module, before a caller has the value and in `drop`.
#[allow(clippy::expect_used)]
impl Deref for PooledConn {
    type Target = Conn;

    fn deref(&self) -> &Conn {
        self.conn.as_ref().expect("a connection")
    }
}

#[allow(clippy::expect_used)]
impl DerefMut for PooledConn {
    fn deref_mut(&mut self) -> &mut Conn {
        self.conn.as_mut().expect("a connection")
    }
}

impl Queryable for PooledConn {
    fn query_iter<Q: AsRef<str>>(&mut self, query: Q) -> Result<QueryResult<'_, '_, '_, Text>> {
        (**self).query_iter(query)
    }

    fn prep<Q: AsRef<str>>(&mut self, query: Q) -> Result<Statement> {
        (**self).prep(query)
    }

    fn close(&mut self, statement: Statement) -> Result<()> {
        (**self).close(statement)
    }

    fn exec_iter<S, P>(
        &mut self,
        statement: S,
        params: P,
    ) -> Result<QueryResult<'_, '_, '_, Binary>>
    where
        S: AsStatement,
        P: Into<Params>,
    {
        (**self).exec_iter(statement, params)
    }

    fn exec_batch<S, P, I>(&mut self, statement: S, params: I) -> Result<()>
    where
        S: AsStatement,
        P: Into<Params>,
        I: IntoIterator<Item = P>,
    {
        (**self).exec_batch(statement, params)
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        // After a read timed out, its answer can still arrive, and the next statement would take it
        // for its own. The driver does not report this, but the connection was then in use for
        // about the timeout or longer: such a connection is closed. One that the server closed is
        // found by the check in `get_conn`.
        let limit = self.pool.timeout.mul_f64(0.9);
        let mut conn = self.conn.take();
        let old = lock(&self.pool.login).generation != self.generation;
        if old || self.since.elapsed() >= limit {
            drop(conn.take());
        }
        let mut state = lock(&self.pool.state);
        match conn {
            Some(conn) => state.idle.push(Idle {
                conn,
                generation: self.generation,
            }),
            None => state.open = state.open.saturating_sub(1),
        }
        drop(state);
        self.pool.freed.notify_one();
    }
}

impl MySqlPool {
    /// Opens the pool and its first connection (with static credentials already in `opts`, or with
    /// the current dynamic ones). `timeout` is also the read and write timeout in `opts`.
    pub(crate) fn open(
        opts: OptsBuilder,
        credentials: Option<Arc<dyn DatabaseCredentials>>,
        max: usize,
        timeout: Duration,
    ) -> Result<Self> {
        let first = login(&opts, credentials.as_ref(), 0)?;
        let pool = Self {
            inner: Arc::new(Inner {
                opts,
                credentials,
                login: Mutex::new(first),
                renewing: Mutex::new(()),
                max: max.max(1),
                timeout,
                state: Mutex::new(State {
                    idle: Vec::new(),
                    open: 0,
                }),
                freed: Condvar::new(),
            }),
        };
        drop(pool.get_conn()?);
        Ok(pool)
    }

    /// A connection: an idle one that still answers, a new one while fewer than the maximum are
    /// open, or the next one that is returned. Fails when that takes longer than the timeout.
    pub fn get_conn(&self) -> Result<PooledConn> {
        let inner = &self.inner;
        let start = Instant::now();
        let left = || inner.timeout.saturating_sub(start.elapsed());
        let generation = inner.renew();
        let mut state = lock(&inner.state);
        loop {
            while let Some(idle) = state.idle.pop() {
                // The check is a round trip, and closing takes time: not while holding the lock.
                drop(state);
                let mut conn = PooledConn {
                    conn: Some(idle.conn),
                    generation: idle.generation,
                    since: Instant::now(),
                    pool: inner.clone(),
                };
                if conn.generation == generation && conn.ping().is_ok() {
                    conn.since = Instant::now();
                    return Ok(conn);
                }
                // Closed, and its place in the pool is free.
                drop(conn.conn.take());
                drop(conn);
                if left().is_zero() {
                    return Err(timed_out());
                }
                state = lock(&inner.state);
            }
            if state.open < inner.max {
                state.open = state.open.saturating_add(1);
                drop(state);
                return Self::connect(
                    PooledConn {
                        conn: None,
                        generation,
                        since: Instant::now(),
                        pool: inner.clone(),
                    },
                    left(),
                );
            }
            let wait = left();
            if wait.is_zero() {
                return Err(timed_out());
            }
            state = inner
                .freed
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Connects on another thread, because connecting takes several round trips and the driver
    /// limits only each one. A connection that is ready too late goes to the pool; until then it
    /// keeps its place there, so there are never more attempts than the maximum.
    fn connect(mut conn: PooledConn, wait: Duration) -> Result<PooledConn> {
        let (done, result) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("pqca-my-connect".into())
            .spawn(move || {
                let login = lock(&conn.pool.login).clone();
                let connected = Conn::new(login.opts).map(|new| {
                    conn.conn = Some(new);
                    conn.generation = login.generation;
                    conn.since = Instant::now();
                    conn
                });
                // Nobody waits any more: dropping the connection returns it to the pool.
                let _ = done.send(connected);
            })
            .map_err(mysql::Error::IoError)?;
        result.recv_timeout(wait).map_err(|_| timed_out())?
    }
}
