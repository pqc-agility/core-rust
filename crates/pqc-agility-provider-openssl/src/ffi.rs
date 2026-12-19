//! Direct calls to OpenSSL 3.5 functions that the `openssl` crate does not yet expose safely.
//!
//! This is the only module in the workspace that contains `unsafe` code (engineering standards,
//! Section 3.2). Rules followed here:
//! * every `unsafe` block holds one operation and carries a `// SAFETY:` comment;
//! * every OpenSSL object is owned by a Rust value that frees it on drop, including on error paths;
//! * every return code and returned pointer is checked;
//! * buffer pointers and lengths come only from Rust slices and vectors of the stated length.
//!
//! Each function here should be replaced by a safe `openssl` crate API once one is released.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::error::ErrorStack;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl_sys as sys;
use zeroize::Zeroizing;

unsafe extern "C" {
    // Declared here because `openssl-sys` 0.9.118 does not declare it (OpenSSL 3.0+).
    fn OSSL_PROVIDER_available(libctx: *mut sys::OSSL_LIB_CTX, name: *const c_char) -> c_int;
}

/// Converts an OpenSSL return code (1 = success) to a result.
fn check(rc: c_int) -> Result<(), ErrorStack> {
    if rc == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

/// Whether the default library context enforces FIPS (`default_properties = fips=yes`) and the
/// FIPS provider is loaded.
pub(crate) fn fips_active() -> bool {
    openssl_sys::init();
    // SAFETY: a null library context selects the default context; the call only reads it.
    let enforced = unsafe { sys::EVP_default_properties_is_fips_enabled(ptr::null_mut()) } == 1;
    // SAFETY: null selects the default context; the name is a NUL-terminated static string.
    let loaded = unsafe { OSSL_PROVIDER_available(ptr::null_mut(), c"fips".as_ptr()) } == 1;
    enforced && loaded
}

/// Takes ownership of a newly created `EVP_PKEY_CTX`, freeing it on drop.
fn own_ctx<T>(raw: *mut sys::EVP_PKEY_CTX) -> Result<PkeyCtx<T>, ErrorStack> {
    if raw.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `raw` is a non-null context just returned by OpenSSL and owned by nobody else;
    // `PkeyCtx` frees it exactly once on drop.
    Ok(unsafe { PkeyCtx::from_ptr(raw) })
}

/// A context for `pkey` in the default library context.
fn ctx_for<T>(pkey: &PKeyRef<T>) -> Result<PkeyCtx<T>, ErrorStack> {
    // SAFETY: `pkey` is a valid key for the duration of the call; OpenSSL takes its own reference.
    let raw = unsafe { sys::EVP_PKEY_CTX_new(pkey.as_ptr(), ptr::null_mut()) };
    own_ctx(raw)
}

/// Whether a key-management implementation for `name` can be fetched under the current
/// configuration (for example, whether the FIPS provider offers it).
pub(crate) fn keymgmt_available(name: &CStr) -> bool {
    openssl_sys::init();
    // SAFETY: null library context and properties select the defaults; `name` is NUL-terminated.
    let raw =
        unsafe { sys::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    let available = own_ctx::<Private>(raw).is_ok();
    let _ = ErrorStack::get();
    available
}

/// Generates a key pair for an algorithm named as OpenSSL knows it (for example, `SLH-DSA-SHA2-128s`).
pub(crate) fn keygen_by_name(name: &CStr) -> Result<PKey<Private>, ErrorStack> {
    // SAFETY: null library context and properties select the defaults; `name` is NUL-terminated.
    let raw =
        unsafe { sys::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    let mut ctx = own_ctx::<Private>(raw)?;
    ctx.keygen_init()?;
    ctx.keygen()
}

/// Imports a raw private key for an algorithm named as OpenSSL knows it.
pub(crate) fn private_key_from_raw(name: &CStr, bytes: &[u8]) -> Result<PKey<Private>, ErrorStack> {
    openssl_sys::init();
    // SAFETY: `bytes` is a live slice of the given length; null context and properties select the
    // defaults; OpenSSL copies the bytes.
    let raw = unsafe {
        sys::EVP_PKEY_new_raw_private_key_ex(
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null(),
            bytes.as_ptr(),
            bytes.len(),
        )
    };
    if raw.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `raw` is a non-null key just returned by OpenSSL and owned by nobody else.
    Ok(unsafe { PKey::from_ptr(raw) })
}

/// Imports a raw public key for an algorithm named as OpenSSL knows it.
pub(crate) fn public_key_from_raw(name: &CStr, bytes: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    openssl_sys::init();
    // SAFETY: as for `private_key_from_raw`.
    let raw = unsafe {
        sys::EVP_PKEY_new_raw_public_key_ex(
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null(),
            bytes.as_ptr(),
            bytes.len(),
        )
    };
    if raw.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `raw` is a non-null key just returned by OpenSSL and owned by nobody else.
    Ok(unsafe { PKey::from_ptr(raw) })
}

/// KEM encapsulation to a public key: returns `(ciphertext, shared secret)`.
pub(crate) fn kem_encapsulate<T: HasPublic>(
    pkey: &PKeyRef<T>,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ErrorStack> {
    let ctx = ctx_for(pkey)?;
    // SAFETY: `ctx` is a live context; no parameters are passed.
    check(unsafe { sys::EVP_PKEY_encapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    let (mut ct_len, mut ss_len) = (0usize, 0usize);
    // SAFETY: null output buffers ask OpenSSL only for the required lengths.
    check(unsafe {
        sys::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut ct_len,
            ptr::null_mut(),
            &mut ss_len,
        )
    })?;
    let mut ct = vec![0u8; ct_len];
    let mut ss = Zeroizing::new(vec![0u8; ss_len]);
    // SAFETY: both buffers have exactly the lengths OpenSSL reported; OpenSSL writes at most
    // that many bytes and updates the lengths.
    check(unsafe {
        sys::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ct.as_mut_ptr(),
            &mut ct_len,
            ss.as_mut_ptr(),
            &mut ss_len,
        )
    })?;
    ct.truncate(ct_len);
    ss.truncate(ss_len);
    Ok((ct, ss))
}

/// KEM decapsulation with a private key.
pub(crate) fn kem_decapsulate(
    pkey: &PKeyRef<Private>,
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
    let ctx = ctx_for(pkey)?;
    // SAFETY: `ctx` is a live context; no parameters are passed.
    check(unsafe { sys::EVP_PKEY_decapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    let mut ss_len = 0usize;
    // SAFETY: a null output buffer asks for the required length; `ct` is a live slice.
    check(unsafe {
        sys::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut ss_len,
            ct.as_ptr(),
            ct.len(),
        )
    })?;
    let mut ss = Zeroizing::new(vec![0u8; ss_len]);
    // SAFETY: `ss` has the length OpenSSL reported; `ct` is a live slice.
    check(unsafe {
        sys::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ss.as_mut_ptr(),
            &mut ss_len,
            ct.as_ptr(),
            ct.len(),
        )
    })?;
    ss.truncate(ss_len);
    Ok(ss)
}

/// An `EVP_SIGNATURE` algorithm, freed on drop.
struct SignatureAlg(*mut sys::EVP_SIGNATURE);

impl SignatureAlg {
    fn fetch(name: &CStr) -> Result<Self, ErrorStack> {
        // SAFETY: null context and properties select the defaults; `name` is NUL-terminated.
        let raw = unsafe { sys::EVP_SIGNATURE_fetch(ptr::null_mut(), name.as_ptr(), ptr::null()) };
        if raw.is_null() {
            Err(ErrorStack::get())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for SignatureAlg {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `EVP_SIGNATURE_fetch` and is freed once.
        unsafe { sys::EVP_SIGNATURE_free(self.0) }
    }
}

/// The `OSSL_PARAM` array terminator.
fn end_marker() -> sys::OSSL_PARAM {
    // SAFETY: constructing an end marker touches no memory.
    unsafe { sys::OSSL_PARAM_construct_end() }
}

/// Parameters carrying a signature context string (an empty context sends no parameter).
struct ContextParams {
    params: [sys::OSSL_PARAM; 2],
}

impl ContextParams {
    /// `context` must outlive the returned value; the parameters point into it.
    fn new(context: &[u8]) -> Self {
        if context.is_empty() {
            return Self {
                params: [end_marker(), end_marker()],
            };
        }
        // SAFETY: the parameter records a pointer to `context` and its length; OpenSSL only reads
        // it while the parameters are in use, which is within the caller's borrow of `context`.
        let ctx_param = unsafe {
            sys::OSSL_PARAM_construct_octet_string(
                c"context-string".as_ptr(),
                context.as_ptr().cast_mut().cast::<c_void>(),
                context.len(),
            )
        };
        Self {
            params: [ctx_param, end_marker()],
        }
    }

    fn as_ptr(&self) -> *const sys::OSSL_PARAM {
        self.params.as_ptr()
    }
}

/// One-shot message signing (ML-DSA, SLH-DSA) with an optional context string.
pub(crate) fn sign_message(
    pkey: &PKeyRef<Private>,
    alg: &CStr,
    msg: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    let sig_alg = SignatureAlg::fetch(alg)?;
    let ctx = ctx_for(pkey)?;
    let params = ContextParams::new(context);
    // SAFETY: `ctx` and `sig_alg` are live; `params` and the `context` it points into outlive the call.
    check(unsafe { sys::EVP_PKEY_sign_message_init(ctx.as_ptr(), sig_alg.0, params.as_ptr()) })?;
    let mut sig_len = 0usize;
    // SAFETY: a null signature buffer asks for the maximum length; `msg` is a live slice.
    check(unsafe {
        sys::EVP_PKEY_sign(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut sig_len,
            msg.as_ptr(),
            msg.len(),
        )
    })?;
    let mut sig = vec![0u8; sig_len];
    // SAFETY: `sig` has the length OpenSSL reported; `msg` is a live slice.
    check(unsafe {
        sys::EVP_PKEY_sign(
            ctx.as_ptr(),
            sig.as_mut_ptr(),
            &mut sig_len,
            msg.as_ptr(),
            msg.len(),
        )
    })?;
    sig.truncate(sig_len);
    Ok(sig)
}

/// One-shot message verification (ML-DSA, SLH-DSA) with an optional context string.
pub(crate) fn verify_message<T: HasPublic>(
    pkey: &PKeyRef<T>,
    alg: &CStr,
    msg: &[u8],
    sig: &[u8],
    context: &[u8],
) -> Result<bool, ErrorStack> {
    let sig_alg = SignatureAlg::fetch(alg)?;
    let ctx = ctx_for(pkey)?;
    let params = ContextParams::new(context);
    // SAFETY: `ctx` and `sig_alg` are live; `params` and the `context` it points into outlive the call.
    check(unsafe { sys::EVP_PKEY_verify_message_init(ctx.as_ptr(), sig_alg.0, params.as_ptr()) })?;
    // SAFETY: `sig` and `msg` are live slices of the given lengths.
    let rc = unsafe {
        sys::EVP_PKEY_verify(
            ctx.as_ptr(),
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
        )
    };
    // 1 = valid; 0 or a negative value = invalid or malformed. Clear the error queue either way.
    let _ = ErrorStack::get();
    Ok(rc == 1)
}

/// An `EVP_MAC` and its context, freed on drop.
struct Mac {
    mac: *mut sys::EVP_MAC,
    ctx: *mut sys::EVP_MAC_CTX,
}

impl Drop for Mac {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            // SAFETY: the context came from `EVP_MAC_CTX_new` and is freed once.
            unsafe { sys::EVP_MAC_CTX_free(self.ctx) }
        }
        if !self.mac.is_null() {
            // SAFETY: the algorithm came from `EVP_MAC_fetch` and is freed once.
            unsafe { sys::EVP_MAC_free(self.mac) }
        }
    }
}

/// KMAC256 with the default 64-byte output and an empty customization string.
pub(crate) fn kmac256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    openssl_sys::init();
    let mut m = Mac {
        mac: ptr::null_mut(),
        ctx: ptr::null_mut(),
    };
    // SAFETY: null context and properties select the defaults; the name is NUL-terminated.
    m.mac = unsafe { sys::EVP_MAC_fetch(ptr::null_mut(), c"KMAC-256".as_ptr(), ptr::null()) };
    if m.mac.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `m.mac` is a live, non-null algorithm.
    m.ctx = unsafe { sys::EVP_MAC_CTX_new(m.mac) };
    if m.ctx.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `key` is a live slice; no parameters are passed (defaults: 64-byte output, empty customization).
    check(unsafe { sys::EVP_MAC_init(m.ctx, key.as_ptr(), key.len(), ptr::null()) })?;
    // SAFETY: `data` is a live slice.
    check(unsafe { sys::EVP_MAC_update(m.ctx, data.as_ptr(), data.len()) })?;
    let mut out = vec![0u8; 64];
    let mut out_len = 0usize;
    // SAFETY: `out` has room for 64 bytes, the size passed as the buffer limit.
    check(unsafe { sys::EVP_MAC_final(m.ctx, out.as_mut_ptr(), &mut out_len, out.len()) })?;
    out.truncate(out_len);
    Ok(out)
}
