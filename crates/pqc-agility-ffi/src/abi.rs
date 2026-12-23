//! The C functions declared in `include/pqc_agility.h`.
//!
//! This is the only module of the crate that contains `unsafe` code (engineering standards,
//! Section 3.2). Rules followed here:
//! * every `unsafe` block holds one operation and carries a `// SAFETY:` comment;
//! * every pointer argument is checked for null; input strings must be NUL-terminated UTF-8;
//! * handles are created only by `*_open` (`Box::into_raw`) and released only by `*_close`;
//! * returned strings are created only by `out_string` (`CString::into_raw`) and released only
//!   by `pqca_string_free`, which wipes them first (they may hold plaintext);
//! * no panic crosses the boundary: each call runs inside `catch_unwind`.
//!
//! Status codes: [`PQCA_OK`], [`PQCA_ERROR`] (details in `*error_json`), [`PQCA_INVALID_ARGUMENT`]
//! (a null pointer or text that is not UTF-8; `*error_json` is set when it can be).
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use zeroize::Zeroize;

use crate::{CoreHandle, EngineHandle, ErasureHandle, FfiError, ProvisioningHandle, VERSION};

/// ABI major version (`PQCA_ABI_MAJOR`): rises when a function is removed or changed.
pub const PQCA_ABI_MAJOR: c_int = 1;
/// ABI minor version (`PQCA_ABI_MINOR`): rises when a function is added.
pub const PQCA_ABI_MINOR: c_int = 1;

/// Success.
pub const PQCA_OK: c_int = 0;
/// The operation failed; `*error_json` describes why.
pub const PQCA_ERROR: c_int = 1;
/// A pointer argument was null or a string was not UTF-8.
pub const PQCA_INVALID_ARGUMENT: c_int = 2;

/// Opaque engine handle (`pqca_engine` in C).
pub struct PqcaEngine(EngineHandle);

/// Opaque provisioning handle (`pqca_provisioning` in C).
pub struct PqcaProvisioning(ProvisioningHandle);

/// Opaque erasure handle (`pqca_erasure` in C).
pub struct PqcaErasure(ErasureHandle);

/// Opaque sans-I/O core handle (`pqca_core` in C).
pub struct PqcaCore(CoreHandle);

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
    // SAFETY: `out` is non-null (checked above) and, by the API contract, points to writable
    // storage for one `char *`.
    unsafe { *out = c.into_raw() };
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

/// The library version (static string; do not free).
#[unsafe(no_mangle)]
pub extern "C" fn pqca_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// Opens an engine from a JSON configuration. On success `*out` receives the handle.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_engine_open(
    config_json: *const c_char,
    out: *mut *mut PqcaEngine,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(error_json);
    guarded(error_json, || {
        if out.is_null() {
            return invalid_argument(error_json, "out");
        }
        // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
        unsafe { *out = ptr::null_mut() };
        let Some(config) = arg(config_json) else {
            return invalid_argument(error_json, "config_json");
        };
        match EngineHandle::open(config) {
            Ok(h) => {
                let raw = Box::into_raw(Box::new(PqcaEngine(h)));
                // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
                unsafe { *out = raw };
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Releases an engine (null is ignored). The handle must not be used afterwards.
///
/// # Safety
/// `engine` is null or a handle from `pqca_engine_open` that has not been closed, with no call running on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_engine_close(engine: *mut PqcaEngine) {
    if engine.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `engine` came from `pqca_engine_open` (`Box::into_raw`) and, by the API contract,
        // is closed once and not used afterwards.
        drop(unsafe { Box::from_raw(engine) });
    }));
}

/// Runs an engine operation (listed in `include/pqc_agility.h`). The handle may be used from
/// several threads at once. On success `*response_json` receives the response.
///
/// # Safety
/// `engine` is null or an open handle; string arguments are null or NUL-terminated; `response_json` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_engine_call(
    engine: *const PqcaEngine,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(response_json);
    clear(error_json);
    guarded(error_json, || {
        if engine.is_null() || response_json.is_null() {
            return invalid_argument(error_json, "engine or response_json");
        }
        let (Some(op), Some(req)) = (arg(operation), arg(request_json)) else {
            return invalid_argument(error_json, "operation or request_json");
        };
        // SAFETY: `engine` is non-null and came from `pqca_engine_open`; it is not closed while
        // calls are running (API contract), and the engine is safe to share between threads.
        let handle = unsafe { &*engine };
        match handle.0.call(op, req) {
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

/// Opens the provisioning service from a JSON configuration.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_provisioning_open(
    config_json: *const c_char,
    out: *mut *mut PqcaProvisioning,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(error_json);
    guarded(error_json, || {
        if out.is_null() {
            return invalid_argument(error_json, "out");
        }
        // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
        unsafe { *out = ptr::null_mut() };
        let Some(config) = arg(config_json) else {
            return invalid_argument(error_json, "config_json");
        };
        match ProvisioningHandle::open(config) {
            Ok(h) => {
                let raw = Box::into_raw(Box::new(PqcaProvisioning(h)));
                // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
                unsafe { *out = raw };
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Releases a provisioning handle (null is ignored).
///
/// # Safety
/// `handle` is null or a handle from `pqca_provisioning_open` that has not been closed, with no call running on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_provisioning_close(handle: *mut PqcaProvisioning) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` came from `pqca_provisioning_open` and is closed once (API contract).
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// Runs a provisioning operation (key versions, field policies, profiles, counterparties, the
/// CBOM, the audit chain, rotation jobs; listed in `include/pqc_agility.h`).
///
/// # Safety
/// `handle` is null or an open handle; string arguments are null or NUL-terminated; `response_json` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_provisioning_call(
    handle: *const PqcaProvisioning,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(response_json);
    clear(error_json);
    guarded(error_json, || {
        if handle.is_null() || response_json.is_null() {
            return invalid_argument(error_json, "handle or response_json");
        }
        let (Some(op), Some(req)) = (arg(operation), arg(request_json)) else {
            return invalid_argument(error_json, "operation or request_json");
        };
        // SAFETY: `handle` is non-null, came from `pqca_provisioning_open`, and is not closed
        // while calls are running (API contract).
        let h = unsafe { &*handle };
        match h.0.call(op, req) {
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

/// Opens the erasure service (erasure operator's database user) from a JSON configuration.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_erasure_open(
    config_json: *const c_char,
    out: *mut *mut PqcaErasure,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(error_json);
    guarded(error_json, || {
        if out.is_null() {
            return invalid_argument(error_json, "out");
        }
        // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
        unsafe { *out = ptr::null_mut() };
        let Some(config) = arg(config_json) else {
            return invalid_argument(error_json, "config_json");
        };
        match ErasureHandle::open(config) {
            Ok(h) => {
                let raw = Box::into_raw(Box::new(PqcaErasure(h)));
                // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
                unsafe { *out = raw };
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Releases an erasure handle (null is ignored).
///
/// # Safety
/// `handle` is null or a handle from `pqca_erasure_open` that has not been closed, with no call running on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_erasure_close(handle: *mut PqcaErasure) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` came from `pqca_erasure_open` and is closed once (API contract).
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// Runs an erasure operation (`set_retention`, `record_trigger`, `release_retention`,
/// `set_legal_hold`, `release_legal_hold`, `request_erasure`, `process_due`, `cancel_request`,
/// `reinstate`).
///
/// # Safety
/// `handle` is null or an open handle; string arguments are null or NUL-terminated; `response_json` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_erasure_call(
    handle: *const PqcaErasure,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(response_json);
    clear(error_json);
    guarded(error_json, || {
        if handle.is_null() || response_json.is_null() {
            return invalid_argument(error_json, "handle or response_json");
        }
        let (Some(op), Some(req)) = (arg(operation), arg(request_json)) else {
            return invalid_argument(error_json, "operation or request_json");
        };
        // SAFETY: `handle` is non-null, came from `pqca_erasure_open`, and is not closed
        // while calls are running (API contract).
        let h = unsafe { &*handle };
        match h.0.call(op, req) {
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

/// Opens the sans-I/O core (no database, network, file, or clock access) from a JSON
/// configuration. On success `*out` receives the handle.
///
/// # Safety
/// `config_json` is null or a NUL-terminated string; `out` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_core_open(
    config_json: *const c_char,
    out: *mut *mut PqcaCore,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(error_json);
    guarded(error_json, || {
        if out.is_null() {
            return invalid_argument(error_json, "out");
        }
        // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
        unsafe { *out = ptr::null_mut() };
        let Some(config) = arg(config_json) else {
            return invalid_argument(error_json, "config_json");
        };
        match CoreHandle::open(config) {
            Ok(h) => {
                let raw = Box::into_raw(Box::new(PqcaCore(h)));
                // SAFETY: `out` is non-null and points to writable storage for one handle pointer.
                unsafe { *out = raw };
                PQCA_OK
            }
            Err(e) => {
                out_error(error_json, &e);
                PQCA_ERROR
            }
        }
    })
}

/// Releases a core handle and wipes the key sets it holds (null is ignored).
///
/// # Safety
/// `core` is null or a handle from `pqca_core_open` that has not been closed, with no call running on it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_core_close(core: *mut PqcaCore) {
    if core.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `core` came from `pqca_core_open` (`Box::into_raw`) and, by the API contract, is
        // closed once and not used afterwards.
        drop(unsafe { Box::from_raw(core) });
    }));
}

/// Runs a core operation: sans-I/O (`import_field_keys`, `import_wire_keys`, `release_keys`,
/// `protect_field`, `open_field`, `blind_indexes`, `protect_log_field`, `open_log_field`,
/// `protect_subject_field`, `verify_subject_field`, `decrypt_subject_field`, `parse_wire`,
/// `seal_wire`, `open_wire`, and the file operations `seal_file_*`, `open_file_*`,
/// `verify_file_*`, `file_*`) or provider form
/// (`random_bytes`, `generate_key`, `digest`, `mac`, `mac_verify`, `encrypt`, `decrypt`,
/// `kem_encapsulate`, `kem_decapsulate`, `sign`, `verify`). The handle may be used from several
/// threads at once. On success `*response_json` receives the response.
///
/// # Safety
/// `core` is null or an open handle; string arguments are null or NUL-terminated; `response_json` and `error_json` are null or point to writable pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_core_call(
    core: *const PqcaCore,
    operation: *const c_char,
    request_json: *const c_char,
    response_json: *mut *mut c_char,
    error_json: *mut *mut c_char,
) -> c_int {
    clear(response_json);
    clear(error_json);
    guarded(error_json, || {
        if core.is_null() || response_json.is_null() {
            return invalid_argument(error_json, "core or response_json");
        }
        let (Some(op), Some(req)) = (arg(operation), arg(request_json)) else {
            return invalid_argument(error_json, "operation or request_json");
        };
        // SAFETY: `core` is non-null and came from `pqca_core_open`; it is not closed while calls
        // are running (API contract), and the core handle is safe to share between threads.
        let handle = unsafe { &*core };
        match handle.0.call(op, req) {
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

/// Wipes and frees a string returned by this library (null is ignored).
///
/// # Safety
/// `s` is null or a string returned by this library that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqca_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `s` came from `CString::into_raw` in this library and is freed once (API
        // contract).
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
        // SAFETY: test-only; `p` came from this library and is freed once.
        unsafe { pqca_string_free(p) };
        s
    }

    #[test]
    fn core_handle_through_the_c_functions() {
        let cfg = CString::new(r#"{"config_version": 1, "profile": "development"}"#).unwrap();
        let mut core: *mut PqcaCore = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated config and valid output pointers.
        let rc = unsafe { pqca_core_open(cfg.as_ptr(), &mut core, &mut err) };
        assert_eq!(rc, PQCA_OK);
        assert!(err.is_null() && !core.is_null());

        let op = CString::new("release_keys").unwrap();
        let req = CString::new(r#"{"keys_id": "0190f1a2-0000-7000-8000-000000000001"}"#).unwrap();
        let mut resp: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; open handle, NUL-terminated strings, valid output pointers.
        let rc = unsafe { pqca_core_call(core, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_OK);
        assert!(take(resp).contains("false"));

        let op = CString::new("open_field").unwrap();
        let req = CString::new(r#"{"keys_id": "x"}"#).unwrap();
        // SAFETY: test-only; open handle, NUL-terminated strings, valid output pointers.
        let rc = unsafe { pqca_core_call(core, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_ERROR);
        assert!(resp.is_null());
        assert!(take(err).contains("key_not_found"));

        // SAFETY: test-only; null handle is rejected before any dereference.
        let rc =
            unsafe { pqca_core_call(ptr::null(), op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        take(err);
        // SAFETY: test-only; the handle came from `pqca_core_open` and is closed once.
        unsafe { pqca_core_close(core) };
    }

    #[test]
    fn boundary_rejects_bad_arguments_without_panicking() {
        let mut err: *mut c_char = ptr::null_mut();
        let mut engine: *mut PqcaEngine = ptr::null_mut();
        // SAFETY: test-only; null config and valid output pointers.
        let rc = unsafe { pqca_engine_open(ptr::null(), &mut engine, &mut err) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        assert!(engine.is_null());
        assert!(take(err).contains("invalid_argument"));

        let cfg = CString::new("{not json").unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: test-only; NUL-terminated config and valid output pointers.
        let rc = unsafe { pqca_engine_open(cfg.as_ptr(), &mut engine, &mut err) };
        assert_eq!(rc, PQCA_ERROR);
        assert!(take(err).contains("invalid_config"));

        let mut resp: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let op = CString::new("open_field").unwrap();
        // SAFETY: test-only; null engine is rejected before any dereference.
        let rc =
            unsafe { pqca_engine_call(ptr::null(), op.as_ptr(), op.as_ptr(), &mut resp, &mut err) };
        assert_eq!(rc, PQCA_INVALID_ARGUMENT);
        assert!(resp.is_null());
        take(err);
        // SAFETY: test-only; null handles and strings are ignored.
        unsafe { pqca_engine_close(ptr::null_mut()) };
        // SAFETY: test-only; null is ignored.
        unsafe { pqca_provisioning_close(ptr::null_mut()) };
        // SAFETY: test-only; null is ignored.
        unsafe { pqca_core_close(ptr::null_mut()) };
        // SAFETY: test-only; null is ignored.
        unsafe { pqca_string_free(ptr::null_mut()) };
        // SAFETY: test-only; the version is a static NUL-terminated string.
        let v = unsafe { CStr::from_ptr(pqca_version()) };
        assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }
}
