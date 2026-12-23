//! Random sequences of C ABI calls, including misuse: handles closed twice, used after close,
//! passed to another kind's functions, or invented; strings freed twice; random addresses passed
//! to pqca_string_free. Every misuse must be refused or ignored, never reach memory (the run uses
//! AddressSanitizer), and nothing may leak.
#![no_main]

use std::ffi::{CString, c_char, c_int};
use std::ptr;

use libfuzzer_sys::fuzz_target;
use pqc_agility::abi::{
    PQCA_ERROR, PQCA_INVALID_ARGUMENT, PQCA_OK, pqca_core_call, pqca_core_close, pqca_core_open,
    pqca_engine_call, pqca_engine_close, pqca_erasure_call, pqca_provisioning_call,
    pqca_provisioning_close, pqca_string_free,
};

const OPS: [&str; 6] = [
    "operations",
    "release_keys",
    "random_bytes",
    "digest",
    "open_field",
    "x",
];
const CONFIG: &str = r#"{"config_version": 1, "profile": "development"}"#;

type Call = unsafe extern "C" fn(
    u64,
    *const c_char,
    *const c_char,
    *mut *mut c_char,
    *mut *mut c_char,
) -> c_int;

fuzz_target!(|data: &[u8]| {
    let mut open: Vec<u64> = Vec::new();
    let mut closed: Vec<u64> = Vec::new();
    let mut freed: Vec<*mut c_char> = Vec::new();
    let mut bytes = data.iter().copied();
    let mut next = move || bytes.next();
    let config = CString::new(CONFIG).unwrap();
    while let Some(step) = next() {
        let pick = usize::from(next().unwrap_or(0));
        match step % 8 {
            0 if open.len() < 4 => {
                let mut h = 0u64;
                let mut err: *mut c_char = ptr::null_mut();
                // SAFETY: NUL-terminated config; valid output slots.
                let rc = unsafe { pqca_core_open(config.as_ptr(), &mut h, &mut err) };
                assert_eq!(rc, PQCA_OK);
                assert!(h != 0 && err.is_null());
                open.push(h);
            }
            1 if !open.is_empty() => {
                let h = open.swap_remove(pick % open.len());
                pqca_core_close(h);
                closed.push(h);
            }
            2 => {
                // A handle that is open, closed, invented, or 0, given to any kind's functions.
                let h = match pick % 4 {
                    0 if !open.is_empty() => open[pick % open.len()],
                    1 if !closed.is_empty() => closed[pick % closed.len()],
                    2 => u64::from_le_bytes([pick as u8, 1, 2, 3, 4, 5, 6, next().unwrap_or(0)]),
                    _ => 0,
                };
                let calls: [Call; 4] = [
                    pqca_core_call,
                    pqca_engine_call,
                    pqca_provisioning_call,
                    pqca_erasure_call,
                ];
                let call = calls[usize::from(next().unwrap_or(0)) % 4];
                let op = CString::new(OPS[pick % OPS.len()]).unwrap();
                let len = usize::from(next().unwrap_or(0) % 64);
                let req: Vec<u8> = (0..len)
                    .filter_map(|_| next())
                    .filter(|b| *b != 0)
                    .collect();
                let req = CString::new(req).unwrap();
                let mut resp: *mut c_char = ptr::null_mut();
                let mut err: *mut c_char = ptr::null_mut();
                // SAFETY: NUL-terminated strings; valid output slots; any handle number.
                let rc = unsafe { call(h, op.as_ptr(), req.as_ptr(), &mut resp, &mut err) };
                assert!([PQCA_OK, PQCA_ERROR, PQCA_INVALID_ARGUMENT].contains(&rc));
                assert!(resp.is_null() != (rc == PQCA_OK));
                for s in [resp, err] {
                    if !s.is_null() {
                        // SAFETY: returned by the library; freed here once (then retried below).
                        unsafe { pqca_string_free(s) };
                        freed.push(s);
                    }
                }
            }
            3 if !freed.is_empty() => {
                // A double free: ignored.
                // SAFETY: any pointer may be passed; the library frees only its live strings.
                unsafe { pqca_string_free(freed[pick % freed.len()]) };
            }
            4 => {
                // A random address: ignored, never dereferenced.
                let a = usize::from_le_bytes([pick as u8, 0x10, 0, 0x7f, 0, 0, 0, 0]);
                // SAFETY: as above.
                unsafe { pqca_string_free(ptr::without_provenance_mut(a)) };
            }
            5 if !open.is_empty() => {
                // Closing an open core with another kind's function: ignored.
                let h = open[pick % open.len()];
                pqca_engine_close(h);
                pqca_provisioning_close(h);
            }
            _ => {}
        }
    }
    for h in open {
        pqca_core_close(h);
    }
});
