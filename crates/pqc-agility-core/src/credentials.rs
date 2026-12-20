//! Database credentials that change over time (for example short-lived users issued by the
//! Vault / OpenBao database secrets engine). Store adapters ask the source for the current
//! credentials when they open a connection and retire connections once the credentials they were
//! opened with are due for renewal, so no connection outlives its database user.

use std::time::Instant;

use zeroize::Zeroizing;

use crate::engine::StoreResult;

/// One set of database credentials.
#[derive(Clone)]
pub struct DatabaseCredential {
    /// Database user name.
    pub username: String,
    /// Password.
    pub password: Zeroizing<String>,
    /// When connections opened with these credentials are retired (before the credentials
    /// expire); `None` when they do not expire.
    pub renew_at: Option<Instant>,
}

impl std::fmt::Debug for DatabaseCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseCredential")
            .field("username", &self.username)
            .field("renew_at", &self.renew_at)
            .finish_non_exhaustive()
    }
}

/// Supplies the current database credentials (cached by the implementation until `renew_at`).
pub trait DatabaseCredentials: Send + Sync {
    /// The credentials to open a new connection with.
    fn current(&self) -> StoreResult<DatabaseCredential>;
}
