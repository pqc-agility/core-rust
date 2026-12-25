//! Connection settings, a bounded connection pool, and TLS.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use postgres::types::Type;
use postgres::{Client, NoTls};
use pqc_agility_core::credentials::DatabaseCredentials;
use pqc_agility_core::engine::{StoreError, StoreResult};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

use crate::timed::TimedTls;
use crate::{db, ident};

/// Connection settings. [`PgConfig::from_env`] reads them from the environment.
#[derive(Clone)]
pub struct PgConfig {
    /// Host name or address.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Database holding the schemas.
    pub database: String,
    /// User (a member of `pqca_runtime`, or of the provisioning or erasure role).
    pub user: String,
    /// Password.
    pub password: Zeroizing<String>,
    /// Metadata schema.
    pub keys_schema: String,
    /// Mode C schema.
    pub subject_schema: String,
    /// Application schema holding the wire replay tables (optional).
    pub app_schema: Option<String>,
    /// `created_by_sm_memb_id` / `last_updated_by_sm_memb_id` for rows this service writes.
    pub actor_id: String,
    /// Require TLS (default; certificate and host name verified). Disable only for local
    /// development.
    pub require_tls: bool,
    /// PEM file with the CA certificates to trust (default: the Mozilla root set).
    pub ca_file: Option<PathBuf>,
    /// Lowest TLS version (`{prefix}_TLS_MIN_VERSION`, `1.2` or `1.3`). `None` (not set): TLS 1.2
    /// or 1.3; the production profile of `pqc-agility` then requires TLS 1.3, the only version
    /// with the post-quantum hybrid key exchange. `Some(true)`: TLS 1.3 only. `Some(false)`: TLS 1.2
    /// allowed explicitly, for a server without TLS 1.3.
    pub tls13_only: Option<bool>,
    /// Largest pool size.
    pub pool_max: usize,
    /// Longest time to connect, to wait for a free connection, and for one statement to run. A
    /// server that disappeared from the network is noticed a few seconds after this time.
    pub timeout: Duration,
    /// Credentials that change over time (for example Vault / OpenBao dynamic database users);
    /// when set, they replace `user` and `password`, and connections are retired when their
    /// credentials are due for renewal.
    pub credentials: Option<Arc<dyn DatabaseCredentials>>,
}

impl std::fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("require_tls", &self.require_tls)
            .field("tls13_only", &self.tls13_only)
            .finish_non_exhaustive()
    }
}

impl PgConfig {
    /// Defaults: port 5432, database `pqca`, the standard schema names, TLS required, pool of
    /// 10, 5-second timeouts.
    pub fn new(
        host: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
        actor_id: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port: 5432,
            database: "pqca".into(),
            user: user.into(),
            password: Zeroizing::new(password.into()),
            keys_schema: "security_keys".into(),
            subject_schema: "security_subject_keys".into(),
            app_schema: None,
            actor_id: actor_id.into(),
            require_tls: true,
            tls13_only: None,
            ca_file: None,
            pool_max: 10,
            timeout: Duration::from_secs(5),
            credentials: None,
        }
    }

    /// Reads `{prefix}_HOST`, `{prefix}_PORT`, `{prefix}_DATABASE`, `{prefix}_USER`,
    /// `{prefix}_PASSWORD_FILE` (preferred) or `{prefix}_PASSWORD`, `{prefix}_ACTOR_ID`,
    /// `{prefix}_APP_SCHEMA`, `{prefix}_KEYS_SCHEMA`, `{prefix}_SUBJECT_SCHEMA`,
    /// `{prefix}_REQUIRE_TLS` (`false` to disable), `{prefix}_CA_FILE`, `{prefix}_POOL_MAX`,
    /// `{prefix}_TIMEOUT_MS`.
    pub fn from_env(prefix: &str) -> StoreResult<Self> {
        let var = |name: &str| {
            std::env::var(format!("{prefix}_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        };
        let need = |name: &'static str| {
            var(name).ok_or(StoreError::invalid_input(format!("{name} is required")))
        };
        let password = match var("PASSWORD_FILE") {
            Some(path) => {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(path)
                        .map_err(|_| StoreError::invalid_input("PASSWORD_FILE unreadable"))?,
                );
                raw.trim_end_matches(['\r', '\n']).to_owned()
            }
            // Optional here: dynamic credentials may supply them (checked when the pool opens).
            None => var("PASSWORD").unwrap_or_default(),
        };
        let mut c = Self::new(
            need("HOST")?,
            var("USER").unwrap_or_default(),
            password,
            need("ACTOR_ID")?,
        );
        if let Some(p) = var("PORT") {
            c.port = p.parse().map_err(|_| StoreError::invalid_input("PORT"))?;
        }
        if let Some(d) = var("DATABASE") {
            c.database = d;
        }
        c.app_schema = var("APP_SCHEMA");
        if let Some(s) = var("KEYS_SCHEMA") {
            c.keys_schema = s;
        }
        if let Some(s) = var("SUBJECT_SCHEMA") {
            c.subject_schema = s;
        }
        c.require_tls = var("REQUIRE_TLS").is_none_or(|v| v != "false");
        c.ca_file = var("CA_FILE").map(PathBuf::from);
        c.tls13_only = match var("TLS_MIN_VERSION").as_deref() {
            None => None,
            Some("1.3") => Some(true),
            Some("1.2") => Some(false),
            Some(_) => {
                return Err(StoreError::invalid_input(
                    "TLS_MIN_VERSION must be 1.2 or 1.3",
                ));
            }
        };
        if let Some(n) = var("POOL_MAX") {
            c.pool_max = n
                .parse()
                .map_err(|_| StoreError::invalid_input("POOL_MAX"))?;
        }
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout = Duration::from_millis(
                ms.parse()
                    .map_err(|_| StoreError::invalid_input("TIMEOUT_MS"))?,
            );
        }
        Ok(c)
    }

    /// Opens a connection pool with these settings.
    pub fn pool(&self) -> StoreResult<PgPool> {
        for schema in [
            Some(&self.keys_schema),
            Some(&self.subject_schema),
            self.app_schema.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ident(schema)?;
        }
        if !pqc_agility_core::ids::is_canonical_uuid(&self.actor_id) {
            return Err(StoreError::invalid_input(
                "ACTOR_ID must be a lowercase UUID",
            ));
        }
        if self.credentials.is_none() && (self.user.is_empty() || self.password.is_empty()) {
            return Err(StoreError::invalid_input(
                "USER and PASSWORD (or dynamic credentials) are required",
            ));
        }
        let mut config = postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .dbname(&self.database)
            .user(&self.user)
            .password(self.password.as_bytes())
            .connect_timeout(self.timeout)
            // A server that is gone answers no probes; the statement timeout runs on the server.
            .tcp_user_timeout(self.timeout)
            // Whole seconds: Linux refuses 0, and no connection would open.
            .keepalives_idle(self.timeout.max(Duration::from_secs(1)))
            .keepalives_interval(Duration::from_secs(1))
            .keepalives_retries(3)
            .application_name("pqc-agility");
        let tls = if self.require_tls {
            config.ssl_mode(postgres::config::SslMode::Require);
            Some(TimedTls {
                tls: self.tls()?,
                limit: self.timeout.saturating_add(ANSWER_MARGIN),
            })
        } else {
            config.ssl_mode(postgres::config::SslMode::Disable);
            None
        };
        Ok(PgPool {
            inner: Arc::new(PoolInner {
                config,
                tls,
                credentials: self.credentials.clone(),
                max: self.pool_max.max(1),
                wait: self.timeout,
                state: Mutex::new(PoolState {
                    idle: Vec::new(),
                    open: 0,
                    broken_at: None,
                }),
                freed: Condvar::new(),
            }),
        })
    }

    /// TLS 1.2+ (TLS 1.3 only with `tls13_only`) with certificate and host-name verification over the aws-lc-rs provider, whose
    /// default key-exchange groups put the post-quantum hybrid X25519MLKEM768 first (used when the
    /// server offers it, for example PostgreSQL built with OpenSSL 3.5 or later).
    fn tls(&self) -> StoreResult<MakeRustlsConnect> {
        let mut roots = RootCertStore::empty();
        match &self.ca_file {
            Some(path) => {
                for cert in CertificateDer::pem_file_iter(path)
                    .map_err(|_| StoreError::invalid_input("CA_FILE unreadable"))?
                {
                    let cert = cert.map_err(|_| StoreError::invalid_input("CA_FILE is not PEM"))?;
                    roots
                        .add(cert)
                        .map_err(|_| StoreError::invalid_input("CA_FILE certificate rejected"))?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ));
        let config = if self.tls13_only == Some(true) {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|_| StoreError::invalid_input("TLS configuration"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(MakeRustlsConnect::new(config))
    }
}

/// A connection idle for longer than this is checked before it is used again: the server may have
/// restarted, or a network device dropped it, and the client learns that only from its next request.
const CHECK_AFTER_IDLE: Duration = Duration::from_secs(1);

/// How much longer than the statement timeout the client waits, so that the server's own error
/// arrives first.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);

struct Idle {
    client: Client,
    /// When the connection must be retired (dynamic credentials).
    retire_at: Option<Instant>,
    since: Instant,
}

struct PoolState {
    idle: Vec<Idle>,
    open: usize,
    /// When a connection last turned out broken: a server restart or a network cut usually
    /// breaks every connection at once, so each one idle since then is checked before use.
    broken_at: Option<Instant>,
}

impl PoolState {
    fn note_broken(&mut self) {
        self.broken_at = Some(Instant::now());
    }

    /// Whether a connection idle since `since` must be checked before use.
    fn suspect(&self, since: Instant) -> bool {
        since.elapsed() >= CHECK_AFTER_IDLE || self.broken_at.is_some_and(|b| since <= b)
    }
}

struct PoolInner {
    config: postgres::Config,
    tls: Option<TimedTls>,
    credentials: Option<Arc<dyn DatabaseCredentials>>,
    max: usize,
    wait: Duration,
    state: Mutex<PoolState>,
    freed: Condvar,
}

impl PoolInner {
    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a connection, with the current dynamic credentials when configured.
    fn connect(&self) -> StoreResult<(Client, Option<Instant>)> {
        let (config, retire_at) = match &self.credentials {
            Some(source) => {
                let c = source.current()?;
                let mut config = self.config.clone();
                config.user(&c.username).password(c.password.as_bytes());
                (config, c.renew_at)
            }
            None => (self.config.clone(), None),
        };
        let mut client = match &self.tls {
            Some(tls) => config.connect(tls.clone()),
            None => config.connect(NoTls),
        }
        .map_err(db)?;
        // Not in the startup options, which PgBouncer refuses by default. 0 would mean no limit.
        let ms = self.wait.as_millis().clamp(1, 2_147_483_647).to_string();
        client
            .query_typed(
                "SELECT set_config('statement_timeout', $1, false)",
                &[(&ms, Type::TEXT)],
            )
            .map_err(db)?;
        Ok((client, retire_at))
    }
}

/// Whether a connection's credentials are due for renewal.
fn due(retire_at: Option<Instant>) -> bool {
    retire_at.is_some_and(|t| Instant::now() >= t)
}

/// A bounded pool of connections; a connection returns to the pool when its guard is dropped.
#[derive(Clone)]
pub struct PgPool {
    inner: Arc<PoolInner>,
}

impl std::fmt::Debug for PgPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgPool")
    }
}

impl PgPool {
    /// A connection: an idle one, a new one while fewer than `pool_max` are open, or the next
    /// one returned within the timeout.
    pub fn get(&self) -> StoreResult<PgConn> {
        let inner = &self.inner;
        // One limit for the whole call, however often another thread is faster.
        let start = Instant::now();
        let left = || inner.wait.saturating_sub(start.elapsed());
        let mut st = inner.state();
        loop {
            while let Some(idle) = st.idle.pop() {
                let check = st.suspect(idle.since);
                // The check is a round trip, and closing takes time: not while holding the lock.
                drop(st);
                let mut conn = PgConn {
                    client: Some(idle.client),
                    retire_at: idle.retire_at,
                    pool: inner.clone(),
                };
                if conn.usable(check, left()) {
                    return Ok(conn);
                }
                conn.discard();
                st = inner.state();
                st.note_broken();
            }
            if st.open < inner.max {
                st.open = st.open.saturating_add(1);
                drop(st);
                return Self::connect(
                    PgConn {
                        client: None,
                        retire_at: None,
                        pool: inner.clone(),
                    },
                    left(),
                );
            }
            let wait = left();
            if wait.is_zero() {
                return Err(StoreError::busy("postgres pool exhausted"));
            }
            st = inner
                .freed
                .wait_timeout(st, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Connects on another thread, because the driver has no time limit for a server that accepts
    /// the connection and then says nothing. A connection that is ready too late goes to the pool;
    /// until then it keeps its place there, so there are never more than `pool_max` attempts.
    fn connect(mut conn: PgConn, wait: Duration) -> StoreResult<PgConn> {
        let (done, result) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("pqca-pg-connect".into())
            .spawn(move || {
                let connected = conn.pool.connect().map(|(client, retire_at)| {
                    conn.client = Some(client);
                    conn.retire_at = retire_at;
                    conn
                });
                // Nobody waits any more: dropping the connection returns it to the pool.
                let _ = done.send(connected);
            })
            .map_err(|_| StoreError::unavailable("cannot start a thread to connect"))?;
        result
            .recv_timeout(wait)
            .map_err(|_| StoreError::unavailable("postgres connection timed out"))?
    }
}

/// A pooled connection.
pub struct PgConn {
    client: Option<Client>,
    retire_at: Option<Instant>,
    pool: Arc<PoolInner>,
}

impl std::fmt::Debug for PgConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgConn")
    }
}

impl PgConn {
    /// Whether an idle connection can be used; `check` asks the server first.
    fn usable(&mut self, check: bool, wait: Duration) -> bool {
        let retired = due(self.retire_at);
        self.client.as_mut().is_some_and(|client| {
            !client.is_closed() && !retired && (!check || client.is_valid(wait).is_ok())
        })
    }

    /// Closes the connection instead of returning it to the pool.
    fn discard(mut self) {
        drop(self.client.take());
    }

    /// The client (always present until the guard is dropped).
    pub fn client(&mut self) -> StoreResult<&mut Client> {
        self.client
            .as_mut()
            .ok_or(StoreError::unavailable("connection already returned"))
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let client = self.client.take();
        let broken = client.as_ref().is_some_and(Client::is_closed);
        let keep = client.filter(|client| !client.is_closed() && !due(self.retire_at));
        let mut st = self.pool.state();
        if broken {
            st.note_broken();
        }
        match keep {
            Some(client) => st.idle.push(Idle {
                client,
                retire_at: self.retire_at,
                since: Instant::now(),
            }),
            None => st.open = st.open.saturating_sub(1),
        }
        drop(st);
        self.pool.freed.notify_one();
    }
}
