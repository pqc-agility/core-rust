//! `include/pqc_agility.h` declares exactly the functions `src/abi.rs` exports, and the status
//! codes match.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

fn read(rel: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
}

#[test]
fn header_matches_exports() {
    let header = read("include/pqc_agility.h");
    let abi = read("src/abi.rs");
    let declared: BTreeSet<String> = header
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.starts_with("pqca_") && header.contains(&format!("{w}(")))
        .map(str::to_owned)
        .collect();
    let exported: BTreeSet<String> = abi
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("pub unsafe extern \"C\" fn ")
                .or_else(|| l.trim().strip_prefix("pub extern \"C\" fn "))
        })
        .map(|rest| rest.split('(').next().unwrap().to_owned())
        .collect();
    assert_eq!(declared, exported);
    assert_eq!(exported.len(), 14);
    for (name, value) in [
        ("PQCA_OK", 0),
        ("PQCA_ERROR", 1),
        ("PQCA_INVALID_ARGUMENT", 2),
    ] {
        assert!(
            header.contains(&format!("#define {name} {value}")),
            "{name}"
        );
        assert!(
            abi.contains(&format!("pub const {name}: c_int = {value};")),
            "{name}"
        );
    }
}
