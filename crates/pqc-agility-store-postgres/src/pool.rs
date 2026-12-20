//! Connection settings, a bounded connection pool, and TLS.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use postgres::{Client, NoTls};
use pqc_agility_core::engine::{StoreError, StoreResult};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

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
    /// Largest pool size.
    pub pool_max: usize,
    /// Connect timeout, and the longest wait for a free connection.
    pub timeout: Duration,
}

impl std::fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("require_tls", &self.require_tls)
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
            ca_file: None,
            pool_max: 10,
            timeout: Duration::from_secs(5),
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
        let need = |name: &'static str| var(name).ok_or(StoreError(format!("{name} is required")));
        let password = match var("PASSWORD_FILE") {
            Some(path) => {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(path)
                        .map_err(|_| StoreError("PASSWORD_FILE unreadable".into()))?,
                );
                raw.trim_end_matches(['\r', '\n']).to_owned()
            }
            None => need("PASSWORD")?,
        };
        let mut c = Self::new(need("HOST")?, need("USER")?, password, need("ACTOR_ID")?);
        if let Some(p) = var("PORT") {
            c.port = p.parse().map_err(|_| StoreError("PORT".into()))?;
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
        if let Some(n) = var("POOL_MAX") {
            c.pool_max = n.parse().map_err(|_| StoreError("POOL_MAX".into()))?;
        }
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout =
                Duration::from_millis(ms.parse().map_err(|_| StoreError("TIMEOUT_MS".into()))?);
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
            return Err(StoreError("ACTOR_ID must be a lowercase UUID".into()));
        }
        let mut config = postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .dbname(&self.database)
            .user(&self.user)
            .password(self.password.as_bytes())
            .connect_timeout(self.timeout)
            .application_name("pqc-agility");
        let tls = if self.require_tls {
            config.ssl_mode(postgres::config::SslMode::Require);
            Some(self.tls()?)
        } else {
            config.ssl_mode(postgres::config::SslMode::Disable);
            None
        };
        Ok(PgPool {
            inner: Arc::new(PoolInner {
                config,
                tls,
                max: self.pool_max.max(1),
                wait: self.timeout,
                state: Mutex::new(PoolState {
                    idle: Vec::new(),
                    open: 0,
                }),
                freed: Condvar::new(),
            }),
        })
    }

    /// TLS 1.2+ with certificate and host-name verification over the aws-lc-rs provider, whose
    /// default key-exchange groups put the hybrid X25519MLKEM768 first (used when the server
    /// offers it, for example PostgreSQL built with OpenSSL 3.5 or later).
    fn tls(&self) -> StoreResult<MakeRustlsConnect> {
        let mut roots = RootCertStore::empty();
        match &self.ca_file {
            Some(path) => {
                for cert in CertificateDer::pem_file_iter(path)
                    .map_err(|_| StoreError("CA_FILE unreadable".into()))?
                {
                    let cert = cert.map_err(|_| StoreError("CA_FILE is not PEM".into()))?;
                    roots
                        .add(cert)
                        .map_err(|_| StoreError("CA_FILE certificate rejected".into()))?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| StoreError("TLS configuration".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(MakeRustlsConnect::new(config))
    }
}

struct PoolState {
    idle: Vec<Client>,
    open: usize,
}

struct PoolInner {
    config: postgres::Config,
    tls: Option<MakeRustlsConnect>,
    max: usize,
    wait: Duration,
    state: Mutex<PoolState>,
    freed: Condvar,
}

impl PoolInner {
    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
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
        let mut st = inner.state();
        loop {
            while let Some(client) = st.idle.pop() {
                if !client.is_closed() {
                    return Ok(PgConn {
                        client: Some(client),
                        pool: inner.clone(),
                    });
                }
                st.open = st.open.saturating_sub(1);
            }
            if st.open < inner.max {
                st.open = st.open.saturating_add(1);
                drop(st);
                let connected = match &inner.tls {
                    Some(tls) => inner.config.connect(tls.clone()),
                    None => inner.config.connect(NoTls),
                };
                return match connected {
                    Ok(client) => Ok(PgConn {
                        client: Some(client),
                        pool: inner.clone(),
                    }),
                    Err(e) => {
                        let mut st = inner.state();
                        st.open = st.open.saturating_sub(1);
                        inner.freed.notify_one();
                        Err(db(e))
                    }
                };
            }
            let (next, timeout) = inner
                .freed
                .wait_timeout(st, inner.wait)
                .unwrap_or_else(PoisonError::into_inner);
            st = next;
            if timeout.timed_out() && st.idle.is_empty() && st.open >= inner.max {
                return Err(StoreError("postgres pool exhausted".into()));
            }
        }
    }
}

/// A pooled connection.
pub struct PgConn {
    client: Option<Client>,
    pool: Arc<PoolInner>,
}

impl std::fmt::Debug for PgConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgConn")
    }
}

impl PgConn {
    /// The client (always present until the guard is dropped).
    pub fn client(&mut self) -> StoreResult<&mut Client> {
        self.client
            .as_mut()
            .ok_or(StoreError("connection already returned".into()))
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let mut st = self.pool.state();
        match self.client.take() {
            Some(client) if !client.is_closed() => st.idle.push(client),
            _ => st.open = st.open.saturating_sub(1),
        }
        self.pool.freed.notify_one();
    }
}
