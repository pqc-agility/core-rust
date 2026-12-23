//! The C functions declared in `include/pqc_agility.h`.
//!
//! This is the only module of the crate that contains `unsafe` code (engineering standards,
//! Section 3.2). Rules followed here:
//! * every `unsafe` block holds one operation and carries a `// SAFETY:` comment;
//! * every pointer argument is checked for null; input strings must be NUL-terminated UTF-8;
//! * handles are numbers naming entries in a table this library owns ([`crate::registry`]), never
//!   pointers: an unknown, closed, wrong-kind, or forked handle is refused, never dereferenced;
//! * after `fork()` the child starts new tables (`Lineage`) and never touches the inherited ones,
//!   whose locks another thread may have held at the fork;
//! * returned strings are created only by `out_string` (`CString::into_raw`), recorded, and
//!   released only by `pqca_string_free`, which frees only recorded strings and wipes them first
//!   (they may hold plaintext);
//! * no panic crosses the boundary: each call runs inside `catch_unwind`.
//!
//! What remains the host's duty, and cannot be checked here: string arguments point to
//! NUL-terminated text, and output arguments point to writable storage, for the length of the
//! call; each returned string is freed once (a second free is caught only until the allocator
//! reuses the address). The language packages do these in one place each.
//!
//! Status codes: [`PQCA_OK`], [`PQCA_ERROR`] (details in `*error_json`), [`PQCA_INVALID_ARGUMENT`]
//! (a null pointer or text that is not UTF-8; `*error_json` is set when it can be).
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::registry::{Issued, Kind, Table};
use crate::{CoreHandle, EngineHandle, ErasureHandle, FfiError, ProvisioningHandle, VERSION};

/// ABI major version (`PQCA_ABI_MAJOR`): rises when a function is removed or changed.
pub const PQCA_ABI_MAJOR: c_int = 2;
/// ABI minor version (`PQCA_ABI_MINOR`): rises when a function is added.
pub const PQCA_ABI_MINOR: c_int = 0;

/// Success.
pub const PQCA_OK: c_int = 0;
/// The operation failed; `*error_json` describes why.
pub const PQCA_ERROR: c_int = 1;
/// A pointer argument was null or a string was not UTF-8.
pub const PQCA_INVALID_ARGUMENT: c_int = 2;

/// Engine handle number (`pqca_engine` in C); 0 is never a handle.
pub type PqcaEngine = u64;
/// Provisioning handle number (`pqca_provisioning` in C).
pub type PqcaProvisioning = u64;
/// Erasure handle number (`pqca_erasure` in C).
pub type PqcaErasure = u64;
/// Sans-I/O core handle number (`pqca_core` in C).
pub type PqcaCore = u64;

/// A handle of any kind, as the table holds it (boxed: the kinds differ greatly in size).
enum Service {
    Engine(Box<EngineHandle>),
    Provisioning(Box<ProvisioningHandle>),
    Erasure(Box<ErasureHandle>),
    Core(Box<CoreHandle>),
}

impl Service {
    fn call(&self, operation: &str, request_json: &str) -> Result<Zeroizing<String>, FfiError> {
        match self {
            Self::Engine(h) => h.call(operation, request_json),
            Self::Provisioning(h) => h.call(operation, request_json),
            Self::Erasure(h) => h.call(operation, request_json),
            Self::Core(h) => h.call(operation, request_json),
        }
    }
}

/// The tables of one process; a child after `fork()` starts new ones.
struct Generation<T> {
    /// The lineage's fork count and the process id when this generation began.
    forks: u64,
    process: u32,
    /// Numbers below this were issued before the fork that began this generation.
    first_id: u64,
    handles: Table<T>,
    strings: Issued,
    /// The generation this one replaced after a fork: kept, never freed, so the parent's handles
    /// stay owned and unreleased in the child (and reachable, not leaked). Never read.
    #[expect(dead_code, reason = "holds the inherited generation; read by nothing")]
    inherited: AtomicPtr<Generation<T>>,
}

/// The tables of this process and its forked descendants. A child's first call after `fork()`
/// starts a new `Generation`: the inherited tables are never locked again (a lock another thread
/// held at the fork would never be released there), their engine, provisioning, and erasure
/// handles are never released (their connections belong to the parent), and their core handles,
/// which hold only memory, are wiped when the inherited table is free.
struct Lineage<T> {
    /// Incremented by the `fork()` handler in the child (see `watch_forks`).
    forks: &'static AtomicU64,
    next_id: AtomicU64,
    current: AtomicPtr<Generation<T>>,
}

impl<T> Lineage<T> {
    const fn new(forks: &'static AtomicU64) -> Self {
        Self {
            forks,
            next_id: AtomicU64::new(1),
            current: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// This process's generation, starting one on first use and after a fork (detected by the
    /// fork handler's count, or by a changed process id where no handler could be registered).
    fn generation(&self) -> &Generation<T> {
        loop {
            let forks = self.forks.load(Ordering::Acquire);
            let process = std::process::id();
            let seen = self.current.load(Ordering::Acquire);
            // SAFETY: `current` holds null or a pointer from `Box::into_raw` below that was
            // published by the exchange and is never freed (generations live for the process).
            let old = unsafe { seen.as_ref() };
            if let Some(g) = old
                && g.forks == forks
                && g.process == process
            {
                return g;
            }
            let fresh = Box::into_raw(Box::new(Generation {
                forks,
                process,
                first_id: self.next_id.load(Ordering::Relaxed),
                handles: Table::new(),
                strings: Issued::new(),
                inherited: AtomicPtr::new(seen),
            }));
            match self
                .current
                .compare_exchange(seen, fresh, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    // The inherited core handles hold keys in this copy of memory: wipe them if
                    // the inherited table is not locked. Nothing else is released.
                    if let Some(old) = old {
                        drop(old.handles.try_take(Kind::Core));
                    }
                }
                Err(_) => {
                    // SAFETY: `fresh` came from `Box::into_raw` above and was not published.
                    drop(unsafe { Box::from_raw(fresh) });
                }
            }
        }
    }

    fn insert(&self, kind: Kind, value: T) -> u64 {
        let g = self.generation();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        g.handles.insert(id, kind, value);
        id
    }

    fn get(&self, id: u64, kind: Kind) -> Result<std::sync::Arc<T>, FfiError> {
        let g = self.generation();
        g.handles.get(id, kind).map_err(|e| {
            if g.forks > 0 && id < g.first_id {
                FfiError {
                    reason: "forked".into(),
                    message: "the handle was opened before fork(): open one in the process that \
                              uses it"
                        .into(),
                    correlation_id: None,
                }
            } else {
                e
            }
        })
    }

    fn remove(&self, id: u64, kind: Kind) {
        self.generation().handles.remove(id, kind);
    }

    fn strings(&self) -> &Issued {
        &self.generation().strings
    }
}

/// Counts forks of this process: incremented in each child by the handler `watch_forks`
/// registers.
static FORKS: AtomicU64 = AtomicU64::new(0);
/// Every open handle and every string handed to the host and not yet freed.
static LIBRARY: Lineage<Service> = Lineage::new(&FORKS);

/// Registers, once, a `fork()` handler that counts forks in the child. Never waits: a thread that
/// finds registration under way goes on (the process id check covers that moment).
fn watch_forks() {
    #[cfg(all(unix, not(miri)))]
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    #[cfg(all(unix, not(miri)))]
    if !STARTED.swap(true, Ordering::AcqRel) {
        unsafe extern "C" {
            fn pthread_atfork(
                prepare: Option<extern "C" fn()>,
                parent: Option<extern "C" fn()>,
                child: Option<extern "C" fn()>,
            ) -> c_int;
        }
        extern "C" fn in_child() {
            // One atomic increment: safe in the child of a multithreaded process.
            FORKS.fetch_add(1, Ordering::AcqRel);
        }
        // SAFETY: registers a child handler that only increments an atomic counter; the function
        // lives as long as the library, which is never unloaded while the process runs.
        let _ = unsafe { pthread_atfork(None, None, Some(in_child)) };
    }
}

/// Writes `s` to `*out` as a newly allocated C string. Text holding NUL bytes is replaced by an
/// error description (JSON produced here never does).
fn out_string(out: *mut *mut c_char, s: &str) {
    if out.is_null() {
        return;
    }
    let c = CString::new(s).unwrap_or_else(|_| {
        CString::new(r#"{"reason":"internal","message":"unrepresentable text"}"#)
            .unwrap_or_default()
    });
    let raw = c.into_raw();
    // Recorded before the host can see it, so a free from another thread finds it.
    LIBRARY.strings().record(raw.addr());
    // SAFETY: `out` is non-null (checked above) and, by the API contract, points to writable
    // storage for one `char *`.
    unsafe { *out = raw };
}

fn out_error(error_json: *mut *mut c_char, e: &FfiError) {
    out_string(error_json, &e.to_json());
}

/// Reads a NUL-terminated UTF-8 argument.
fn arg<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` is non-null and, by the API contract, points to a NUL-terminated string that
    // stays valid for the duration of the call.
    let c = unsafe { CStr::from_ptr(p) };
    c.to_str().ok()
}

/// Clears an output pointer so callers never see a stale value on failure.
fn clear(out: *mut *mut c_char) {
    if !out.is_null() {
        // SAFETY: `out` is non-null and points to writable storage for one `char *`.
        unsafe { *out = ptr::null_mut() };
    }
}

/// Runs `f`, converting a panic into [`PQCA_ERROR`] with reason `internal`.
fn guarded(error_json: *mut *mut c_char, f: impl FnOnce() -> c_int) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => {
            out_error(
                error_json,
                &FfiError {
                    reason: "internal".into(),
                    message: "unexpected failure inside the library".into(),
                    correlation_id: None,
                },
            );
            PQCA_ERROR
        }
    }
}

fn invalid_argument(error_json: *mut *mut c_char, what: &str) -> c_int {
    out_error(
        error_json,
        &FfiError {
            reason: "invalid_argument".into(),
            message: format!("{what} is null or not UTF-8"),
            correlation_id: None,
        },
    );
    PQCA_INVALID_ARGUMENT
}

/// Opens a handle of `kind` with `open`, writing its number to `*out` (0 on failure).
fn open_with(
    kind: Kind,
    config_json: *const c_char,
    out: *mut u64,
    error_json: *mut *mut c_char,
    open: impl FnOnce(&str) -> Result<Service, FfiError>,
) -> c_int {
    clear(error_json);
    guarded(error_json, || {
        if out.is_null() {
            return invalid_argument(error_json, "out");
        }
        // SAFETY: `out` is non-null and, by the API contract, points to writable storage for one
        // handle number.
        unsafe { *out = 0 };
        let Some(config) = arg(config_json) else {
            return invalid_argument(error_json, "config_json");
        };
        watch_forks();
        match open(config) {
            Ok(service) => {
                let id = LIBRARY.insert(kind, service);
                // SAFETY: as above.
                unsafe { *out = id };
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Runs `operation` on the handle numbered `handle`, which must be an open handle of `kind`.
fn call_with(
    kind: Kind,
    handle: u64,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(response_json);
    clear(error_json);
    guarded(error_json, || {
        if handle == 0 || response_json.is_null() {
            return invalid_argument(error_json, "handle or response_json");
        }
        let (Some(op), Some(req)) = (arg(operation), arg(request_json)) else {
            return invalid_argument(error_json, "operation or request_json");
        };
        // The call holds its own reference: closing meanwhile releases the handle after it ends.
        let result = LIBRARY
            .get(handle, kind)
            .and_then(|service| service.call(op, req));
        match result {
            Ok(resp) => {
                out_string(response_json, &resp);
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Closes the handle numbered `handle` if it is an open handle of `kind`; anything else is ignored.
fn close_with(kind: Kind, handle: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| LIBRARY.remove(handle, kind)));
}

/// The library version (static string; do not free).
#[unsafe(no_mangle)]
pub extern "C" fn pqca_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// The ABI major version of this library (`PQCA_ABI_MAJOR`): a package built for another major
/// version must not use it.
#[unsafe(no_mangle)]
pub extern "C" fn pqca_abi_major() -> c_int {
    PQCA_ABI_MAJOR
}

/// Opens an engine from a JSON configuration. On success `*out` receives the handle number.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` is null or points to writable storage
/// for one handle; `error_json` is null or points to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_engine_open(
    config_json: *const c_char,
    out: *mut PqcaEngine,
    error_json: *mut *mut c_char,
) -> c_int {
    open_with(Kind::Engine, config_json, out, error_json, |c| {
        EngineHandle::open(c).map(|h| Service::Engine(Box::new(h)))
    })
}

/// Closes a engine handle. 0, an unknown or already closed number, or another kind of handle is
/// ignored. Calls still running finish first; in a child process after `fork()` nothing shared
/// with the parent is released.
#[unsafe(no_mangle)]
pub extern "C" fn pqca_engine_close(engine: PqcaEngine) {
    close_with(Kind::Engine, engine);
}

/// Runs an engine operation (listed in `include/pqc_agility.h`). The handle may be used from several threads at once. On success
/// `*response_json` receives the response; a closed, unknown, or forked handle is an error.
///
/// # Safety
/// String arguments are null or NUL-terminated; `response_json` and `error_json` are null or
/// point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_engine_call(
    engine: PqcaEngine,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    call_with(
        Kind::Engine,
        engine,
        operation,
        request_json,
        response_json,
        error_json,
    )
}

/// Opens the provisioning service from a JSON configuration. On success `*out` receives the handle number.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` is null or points to writable storage
/// for one handle; `error_json` is null or points to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_provisioning_open(
    config_json: *const c_char,
    out: *mut PqcaProvisioning,
    error_json: *mut *mut c_char,
) -> c_int {
    open_with(Kind::Provisioning, config_json, out, error_json, |c| {
        ProvisioningHandle::open(c).map(|h| Service::Provisioning(Box::new(h)))
    })
}

/// Closes a provisioning handle. 0, an unknown or already closed number, or another kind of handle is
/// ignored. Calls still running finish first; in a child process after `fork()` nothing shared
/// with the parent is released.
#[unsafe(no_mangle)]
pub extern "C" fn pqca_provisioning_close(handle: PqcaProvisioning) {
    close_with(Kind::Provisioning, handle);
}

/// Runs a provisioning operation (key versions, field policies, profiles, counterparties, the
/// CBOM, the audit chain, rotation jobs; listed in `include/pqc_agility.h`). The handle may be used from several threads at once. On success
/// `*response_json` receives the response; a closed, unknown, or forked handle is an error.
///
/// # Safety
/// String arguments are null or NUL-terminated; `response_json` and `error_json` are null or
/// point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_provisioning_call(
    handle: PqcaProvisioning,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    call_with(
        Kind::Provisioning,
        handle,
        operation,
        request_json,
        response_json,
        error_json,
    )
}

/// Opens the erasure service (erasure operator's database user) from a JSON configuration. On success `*out` receives the handle number.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` is null or points to writable storage
/// for one handle; `error_json` is null or points to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_erasure_open(
    config_json: *const c_char,
    out: *mut PqcaErasure,
    error_json: *mut *mut c_char,
) -> c_int {
    open_with(Kind::Erasure, config_json, out, error_json, |c| {
        ErasureHandle::open(c).map(|h| Service::Erasure(Box::new(h)))
    })
}

/// Closes a erasure handle. 0, an unknown or already closed number, or another kind of handle is
/// ignored. Calls still running finish first; in a child process after `fork()` nothing shared
/// with the parent is released.
#[unsafe(no_mangle)]
pub extern "C" fn pqca_erasure_close(handle: PqcaErasure) {
    close_with(Kind::Erasure, handle);
}

/// Runs an erasure operation (listed in `include/pqc_agility.h`). The handle may be used from several threads at once. On success
/// `*response_json` receives the response; a closed, unknown, or forked handle is an error.
///
/// # Safety
/// String arguments are null or NUL-terminated; `response_json` and `error_json` are null or
/// point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_erasure_call(
    handle: PqcaErasure,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    call_with(
        Kind::Erasure,
        handle,
        operation,
        request_json,
        response_json,
        error_json,
    )
}

/// Opens the sans-I/O core (no database, network, file, or clock access) from a JSON
/// configuration. On success `*out` receives the handle number.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` is null or points to writable storage
/// for one handle; `error_json` is null or points to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_core_open(
    config_json: *const c_char,
    out: *mut PqcaCore,
    error_json: *mut *mut c_char,
) -> c_int {
    open_with(Kind::Core, config_json, out, error_json, |c| {
        CoreHandle::open(c).map(|h| Service::Core(Box::new(h)))
    })
}

/// Closes a core handle. 0, an unknown or already closed number, or another kind of handle is
/// ignored. Calls still running finish first; in a child process after `fork()` nothing shared
/// with the parent is released.
#[unsafe(no_mangle)]
pub extern "C" fn pqca_core_close(core: PqcaCore) {
    close_with(Kind::Core, core);
}

/// Runs a core operation (sans-I/O, files, or the provider form; listed in
/// `include/pqc_agility.h`). The handle may be used from several threads at once. On success
/// `*response_json` receives the response; a closed, unknown, or forked handle is an error.
///
/// # Safety
/// String arguments are null or NUL-terminated; `response_json` and `error_json` are null or
/// point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_core_call(
    core: PqcaCore,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    call_with(
        Kind::Core,
        core,
        operation,
        request_json,
        response_json,
        error_json,
    )
}

/// Wipes and frees a string returned by this library. Null and a pointer this library did not
/// return are ignored; so is a string already freed, until its address is reused.
///
/// # Safety
/// `s` is null, a pointer this library did not return, or a string it returned that the caller
/// has not freed; only strings the library returned and has not freed are touched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !LIBRARY.strings().redeem(s.addr()) {
            return;
        }
        // SAFETY: `s` was recorded by `out_string` from `CString::into_raw` and, being redeemed
        // just now, is freed here exactly once.
        let c = unsafe { CString::from_raw(s) };
        let mut bytes = c.into_bytes_with_nul();
        bytes.zeroize();
    }));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn take(p: *mut c_char) -> String {
        assert!(!p.is_null());
        // SAFETY: test-only; `p` was produced by this library and is freed right after reading.
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        // SAFETY: test-only; `p` came from this library.
        unsafe { pqca_string_free(p) };
        s
    }

    fn core_call(core: PqcaCore, op: &str, req: &str) -> (c_int, String) {
        let op = CString::new(op).unwrap();
        let req = CString::new(req).unwrap();
        let mut resp: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated strings, valid output pointers.
        let rc = unsafe { pqca_core_call(core, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        if rc == PQCA_OK {
            assert!(err.is_null());
            (rc, take(resp))
        } else {
            assert!(resp.is_null());
            (rc, take(err))
        }
    }

    fn open_core() -> PqcaCore {
        let cfg = CString::new(r#"{"config_version": 1, "profile": "development"}"#).unwrap();
        let mut core: PqcaCore = 0;
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated config and valid output pointers.
        let rc = unsafe { pqca_core_open(cfg.as_ptr(), &mut core, &mut err) };
        assert_eq!(rc, PQCA_OK);
        assert!(err.is_null() && core != 0);
        core
    }

    #[test]
    fn core_handle_through_the_c_functions() {
        let core = open_core();
        let (rc, out) = core_call(
            core,
            "release_keys",
            r#"{"keys_id": "0190f1a2-0000-7000-8000-000000000001"}"#,
        );
        assert_eq!(rc, PQCA_OK);
        assert!(out.contains("false"));
        let (rc, out) = core_call(core, "open_field", r#"{"keys_id": "x"}"#);
        assert_eq!(rc, PQCA_ERROR);
        assert!(out.contains("key_not_found"));
        let (rc, out) = core_call(0, "open_field", "{}");
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        assert!(out.contains("invalid_argument"));
        pqca_core_close(core);
    }

    #[test]
    fn misused_handles_are_refused_not_dereferenced() {
        let core = open_core();
        // Wrong kind: a core number given to the engine functions.
        let op = CString::new("operations").unwrap();
        let req = CString::new("{}").unwrap();
        let mut resp: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated strings, valid output pointers.
        let rc = unsafe { pqca_engine_call(core, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_ERROR);
        assert!(take(err).contains("invalid_handle"));
        // Closing with the wrong kind leaves it open.
        pqca_engine_close(core);
        pqca_erasure_close(core);
        pqca_provisioning_close(core);
        assert_eq!(core_call(core, "operations", "{}").0, PQCA_OK);
        // Closed, then used, then closed again: refused and ignored.
        pqca_core_close(core);
        let (rc, out) = core_call(core, "operations", "{}");
        assert_eq!(rc, PQCA_ERROR);
        assert!(out.contains("\"closed\""));
        pqca_core_close(core);
        // A number never issued, and an invented one.
        assert_eq!(
            core_call(core.wrapping_add(1_000_000), "operations", "{}").0,
            PQCA_ERROR
        );
        assert_eq!(core_call(u64::MAX, "operations", "{}").0, PQCA_ERROR);
        pqca_core_close(u64::MAX);
    }

    #[test]
    fn strings_are_freed_once_and_foreign_pointers_ignored() {
        let core = open_core();
        let op = CString::new("operations").unwrap();
        let req = CString::new("{}").unwrap();
        let mut resp: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated strings, valid output pointers.
        let rc = unsafe { pqca_core_call(core, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_OK);
        // SAFETY: test-only; `resp` came from this library.
        unsafe { pqca_string_free(resp) };
        // A double free is ignored.
        // SAFETY: test-only; the library ignores a pointer it has already freed.
        unsafe { pqca_string_free(resp) };
        // A pointer the library never returned is ignored and left intact.
        let mine = CString::new("host-owned").unwrap().into_raw();
        // SAFETY: test-only; the library ignores a pointer it did not return.
        unsafe { pqca_string_free(mine) };
        // SAFETY: test-only; `mine` is still ours, read and freed once.
        let back = unsafe { CString::from_raw(mine) };
        assert_eq!(back.to_str().unwrap(), "host-owned");
        pqca_core_close(core);
    }

    /// Counts drops, to prove which handles a child releases.
    #[derive(Debug)]
    struct Probe(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for Probe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_child_after_fork_starts_new_tables() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        // A lineage of its own, so the simulated fork does not touch other tests' handles.
        // Static, like the library's own: superseded generations stay reachable, never freed.
        static TEST_FORKS: AtomicU64 = AtomicU64::new(0);
        static LINEAGE: Lineage<Probe> = Lineage::new(&TEST_FORKS);
        let lineage = &LINEAGE;
        let (cores, engines) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let core = lineage.insert(Kind::Core, Probe(Arc::clone(&cores)));
        let engine = lineage.insert(Kind::Engine, Probe(Arc::clone(&engines)));
        let string = 0x1000;
        lineage.strings().record(string);
        assert!(lineage.get(core, Kind::Core).is_ok());

        TEST_FORKS.fetch_add(1, Ordering::AcqRel); // what the fork handler does in a child
        for (id, kind) in [(core, Kind::Core), (engine, Kind::Engine)] {
            assert_eq!(lineage.get(id, kind).unwrap_err().reason, "forked");
            lineage.remove(id, kind);
        }
        assert_eq!(
            cores.load(Ordering::SeqCst),
            1,
            "the child kept its copy of the core keys"
        );
        assert_eq!(
            engines.load(Ordering::SeqCst),
            0,
            "the child released the parent's engine"
        );
        assert!(
            !lineage.strings().redeem(string),
            "the child freed a parent's string"
        );
        // The child opens its own handles; numbers keep rising; a closed one is "closed".
        let mine = lineage.insert(Kind::Core, Probe(Arc::clone(&cores)));
        assert!(mine > engine);
        assert!(lineage.get(mine, Kind::Core).is_ok());
        lineage.remove(mine, Kind::Core);
        assert_eq!(lineage.get(mine, Kind::Core).unwrap_err().reason, "closed");
        assert_eq!(
            lineage.get(u64::MAX, Kind::Core).unwrap_err().reason,
            "closed"
        );
    }

    #[test]
    fn boundary_rejects_bad_arguments_without_panicking() {
        assert_eq!(pqca_abi_major(), PQCA_ABI_MAJOR);
        let mut err: *mut c_char = ptr::null_mut();
        let mut engine: PqcaEngine = 7;
        // SAFETY: test-only; null config and valid output pointers.
        let rc = unsafe { pqca_engine_open(ptr::null(), &mut engine, &mut err) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        assert_eq!(engine, 0);
        assert!(take(err).contains("invalid_argument"));

        let cfg = CString::new("{not json").unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated config and valid output pointers.
        let rc = unsafe { pqca_engine_open(cfg.as_ptr(), &mut engine, &mut err) };
        assert_eq!(rc, PQCA_ERROR);
        assert!(take(err).contains("invalid_config"));
        // SAFETY: test-only; a null output slot is refused.
        let rc = unsafe { pqca_engine_open(cfg.as_ptr(), ptr::null_mut(), ptr::null_mut()) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);

        let mut resp: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let op = CString::new("open_field").unwrap();
        // SAFETY: test-only; handle 0 is rejected before any lookup.
        let rc = unsafe { pqca_engine_call(0, op.as_ptr(), op.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        assert!(resp.is_null());
        take(err);
        pqca_engine_close(0);
        pqca_provisioning_close(0);
        pqca_erasure_close(0);
        pqca_core_close(0);
        // SAFETY: test-only; null is ignored.
        unsafe { pqca_string_free(ptr::null_mut()) };
        // SAFETY: test-only; the version is a static NUL-terminated string.
        let v = unsafe { CStr::from_ptr(pqca_version()) };
        assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }
}
