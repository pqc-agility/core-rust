//! Handles as numbers, and the strings this library has handed out (no `unsafe` code here).
//!
//! The C ABI never gives a host a pointer to a handle. It gives a number that names an entry in
//! [`Table`], which owns the handle. A number that was never issued, was closed, or names another
//! kind of handle is refused with an error, so no host mistake reaches freed or foreign memory.
//! Numbers are issued by the caller from one counter, never reused, and 0 is never issued.
//!
//! A call holds its own reference to the handle (an `Arc`) for as long as it runs, so closing a
//! handle while calls are running is safe: the handle is released when the last call ends.
//!
//! [`Issued`] records the strings returned to the host, so `pqca_string_free` frees only those.
//!
//! After `fork()` the child starts new tables and never touches the inherited ones (see `abi.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::FfiError;

/// The kinds of handle, one per family of C functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `pqca_engine_*`.
    Engine,
    /// `pqca_provisioning_*`.
    Provisioning,
    /// `pqca_erasure_*`.
    Erasure,
    /// `pqca_core_*`.
    Core,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Provisioning => "provisioning",
            Self::Erasure => "erasure",
            Self::Core => "core",
        }
    }
}

struct Entry<T> {
    kind: Kind,
    value: Arc<T>,
}

/// Open handles by number.
pub struct Table<T> {
    open: RwLock<BTreeMap<u64, Entry<T>>>,
}

fn error(reason: &str, message: String) -> FfiError {
    FfiError {
        reason: reason.into(),
        message,
        correlation_id: None,
    }
}

impl<T> Table<T> {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            open: RwLock::new(BTreeMap::new()),
        }
    }

    /// Takes ownership of `value` under the number `id` (unique, from the caller's counter).
    pub fn insert(&self, id: u64, kind: Kind, value: T) {
        let entry = Entry {
            kind,
            value: Arc::new(value),
        };
        self.open
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, entry);
    }

    /// The handle numbered `id`, if it is open and of `kind` (reason `closed` or `invalid_handle`).
    pub fn get(&self, id: u64, kind: Kind) -> Result<Arc<T>, FfiError> {
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = open.get(&id) else {
            return Err(error(
                "closed",
                format!("the {} handle is closed or was never opened", kind.name()),
            ));
        };
        if entry.kind != kind {
            return Err(error(
                "invalid_handle",
                format!(
                    "a {} handle was passed where a {} handle is expected",
                    entry.kind.name(),
                    kind.name()
                ),
            ));
        }
        Ok(Arc::clone(&entry.value))
    }

    /// Closes the handle numbered `id` if it is open and of `kind`; anything else is ignored.
    /// The handle is released when the last running call on it ends.
    pub fn remove(&self, id: u64, kind: Kind) {
        let removed = {
            let mut open = self.open.write().unwrap_or_else(PoisonError::into_inner);
            match open.get(&id) {
                Some(entry) if entry.kind == kind => open.remove(&id),
                _ => None,
            }
        };
        // Released outside the lock: releasing a handle may take time.
        drop(removed);
    }

    /// Removes and returns every handle of `kind`, without waiting: `None` if the table is locked
    /// (in a child after `fork()`, a lock held at the fork is never released).
    pub fn try_take(&self, kind: Kind) -> Option<Vec<Arc<T>>> {
        let mut open = self.open.try_write().ok()?;
        let ids: Vec<u64> = open
            .iter()
            .filter(|(_, e)| e.kind == kind)
            .map(|(id, _)| *id)
            .collect();
        Some(
            ids.iter()
                .filter_map(|id| open.remove(id))
                .map(|e| e.value)
                .collect(),
        )
    }

    /// How many handles are open (tests).
    pub fn len(&self) -> usize {
        self.open
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether no handle is open (tests).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Addresses of the strings handed to the host and not yet freed.
pub struct Issued {
    live: Mutex<BTreeSet<usize>>,
}

impl Issued {
    /// An empty set.
    pub const fn new() -> Self {
        Self {
            live: Mutex::new(BTreeSet::new()),
        }
    }

    /// Records a string about to be handed to the host.
    pub fn record(&self, address: usize) {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(address);
    }

    /// Whether `address` is a live string of this library; if so, it is no longer recorded and
    /// the caller frees it. A pointer freed twice is caught only until the allocator reuses its
    /// address for a new string: freeing each string once stays the host's duty.
    pub fn redeem(&self, address: usize) -> bool {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&address)
    }

    /// How many strings are live (tests).
    pub fn len(&self) -> usize {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether no string is live (tests).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for Issued {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// Counts drops, to prove when a value is released.
    #[derive(Debug)]
    struct Probe(Arc<AtomicUsize>);
    impl Drop for Probe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn unknown_closed_and_wrong_kind_numbers_are_refused() {
        let t = Table::new();
        t.insert(1, Kind::Core, 7);
        assert_eq!(*t.get(1, Kind::Core).unwrap(), 7);
        assert_eq!(t.get(0, Kind::Core).unwrap_err().reason, "closed");
        assert_eq!(t.get(2, Kind::Core).unwrap_err().reason, "closed");
        assert_eq!(t.get(1, Kind::Engine).unwrap_err().reason, "invalid_handle");
        // Closing with the wrong kind does nothing.
        t.remove(1, Kind::Engine);
        assert!(t.get(1, Kind::Core).is_ok());
        t.remove(1, Kind::Core);
        assert_eq!(t.get(1, Kind::Core).unwrap_err().reason, "closed");
        // Double close and closing a number never issued are ignored.
        t.remove(1, Kind::Core);
        t.remove(u64::MAX, Kind::Core);
        assert!(t.is_empty());
    }

    #[test]
    fn a_running_call_keeps_its_handle_until_it_ends() {
        let drops = Arc::new(AtomicUsize::new(0));
        let t = Table::new();
        t.insert(1, Kind::Engine, Probe(Arc::clone(&drops)));
        let in_call = t.get(1, Kind::Engine).unwrap();
        t.remove(1, Kind::Engine);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            0,
            "released while a call holds it"
        );
        assert!(t.get(1, Kind::Engine).is_err());
        drop(in_call);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn try_take_removes_one_kind_and_never_waits() {
        let t = Table::new();
        t.insert(1, Kind::Core, 1);
        t.insert(2, Kind::Engine, 2);
        t.insert(3, Kind::Core, 3);
        let taken: Vec<i32> = t
            .try_take(Kind::Core)
            .unwrap()
            .iter()
            .map(|v| **v)
            .collect();
        assert_eq!(taken, [1, 3]);
        assert!(t.get(2, Kind::Engine).is_ok());
        let held = t.open.read().unwrap();
        assert!(t.try_take(Kind::Engine).is_none(), "waited for a held lock");
        drop(held);
    }

    #[test]
    fn strings_are_freed_once_and_only_if_issued() {
        let s = Issued::new();
        s.record(0x1000);
        assert!(!s.redeem(0x2000), "a pointer never issued");
        assert!(s.redeem(0x1000));
        assert!(!s.redeem(0x1000), "a double free");
        assert!(s.is_empty());
    }

    /// A small xorshift generator: deterministic sequences, no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Random open, call, close, and misuse sequences on several threads at once, checked against
    /// what each thread knows: a number it opened and has not closed always answers with its
    /// value; a number it closed, never opened, or of another kind is always refused.
    #[test]
    fn random_sequences_on_threads_match_the_model() {
        let rounds = if cfg!(miri) { 40 } else { 20_000 };
        let threads = if cfg!(miri) { 3 } else { 8 };
        let drops = Arc::new(AtomicUsize::new(0));
        let table: Arc<Table<(u64, Probe)>> = Arc::new(Table::new());
        let next = Arc::new(AtomicU64::new(1));
        let opened = Arc::new(AtomicUsize::new(0));
        let workers: Vec<_> = (0..threads)
            .map(|seed| {
                let table = Arc::clone(&table);
                let drops = Arc::clone(&drops);
                let opened = Arc::clone(&opened);
                let next = Arc::clone(&next);
                std::thread::spawn(move || {
                    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (seed + 1));
                    let mut mine: Vec<(u64, u64)> = Vec::new();
                    let mut closed: Vec<u64> = Vec::new();
                    for _ in 0..rounds {
                        match rng.next() % 6 {
                            0 | 1 => {
                                let v = rng.next();
                                let id = next.fetch_add(1, Ordering::Relaxed);
                                table.insert(id, Kind::Core, (v, Probe(Arc::clone(&drops))));
                                opened.fetch_add(1, Ordering::SeqCst);
                                mine.push((id, v));
                            }
                            2 if !mine.is_empty() => {
                                let i = (rng.next() % mine.len() as u64) as usize;
                                let (id, v) = mine[i];
                                assert_eq!(table.get(id, Kind::Core).unwrap().0, v);
                                assert!(table.get(id, Kind::Erasure).is_err());
                            }
                            3 if !mine.is_empty() => {
                                let i = (rng.next() % mine.len() as u64) as usize;
                                let (id, _) = mine.swap_remove(i);
                                // A call in flight while closing.
                                let held = table.get(id, Kind::Core).unwrap();
                                table.remove(id, Kind::Core);
                                table.remove(id, Kind::Core);
                                drop(held);
                                closed.push(id);
                            }
                            4 if !closed.is_empty() => {
                                let id = closed[(rng.next() % closed.len() as u64) as usize];
                                assert_eq!(table.get(id, Kind::Core).unwrap_err().reason, "closed");
                            }
                            _ => {
                                // A number far beyond any issued one.
                                let id = rng.next() | (1 << 63);
                                assert!(table.get(id, Kind::Core).is_err());
                                table.remove(id, Kind::Core);
                            }
                        }
                    }
                    for (id, _) in mine {
                        table.remove(id, Kind::Core);
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        assert!(table.is_empty());
        assert_eq!(
            drops.load(Ordering::SeqCst),
            opened.load(Ordering::SeqCst),
            "a handle leaked"
        );
    }
}
