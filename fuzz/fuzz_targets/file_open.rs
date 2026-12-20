//! `FILE:v1` objects: prefix parsing and full verification and decryption in both modes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::engine::FileVerification;
use pqc_agility_core::files::parse_prefix;
use pqc_agility_fuzz::{LABEL_A, LABEL_KEM, engine};

fuzz_target!(|data: &[u8]| {
    let _ = parse_prefix(data);
    for label in [LABEL_A, LABEL_KEM] {
        for mode in [FileVerification::WholeFile, FileVerification::Progressive] {
            let mut out = Vec::new();
            let _ = engine().open_file(data, &mut out, label, mode);
        }
    }
});
