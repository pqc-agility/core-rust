//! `include/pqc_agility.h` declares exactly the functions `src/abi.rs` exports, both match the
//! reviewed list in `abi.txt` declaration by declaration, and the ABI version and status codes
//! agree. A function added, removed, renamed, or changed fails here until `abi.txt` (and, for a
//! removal or change, the major version) is updated on purpose.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

/// The file with `\n` line ends, whatever the checkout uses.
fn read(rel: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap()
        .replace("\r\n", "\n")
}

/// Removes `/* */` comments and preprocessor lines, and collapses whitespace.
fn normalize(c: &str) -> String {
    // Text before the first comment, then after each comment's end.
    let mut parts = c.split("/*");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for p in parts {
        out.push_str(p.split_once("*/").map_or("", |(_, after)| after));
    }
    out.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The function declarations of a C text: each `...pqca_name(...)` up to its `;`.
fn declarations(c: &str) -> BTreeSet<String> {
    normalize(c)
        .split(';')
        .map(str::trim)
        .filter(|d| d.contains("pqca_") && d.ends_with(')') && !d.starts_with("typedef"))
        .map(|d| d.rsplit(['{', '}']).next().unwrap().trim().to_owned())
        .collect()
}

fn name(declaration: &str) -> String {
    let before = declaration.split('(').next().unwrap();
    before
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn header_matches_exports_and_the_reviewed_list() {
    let header = read("include/pqc_agility.h");
    let abi = read("src/abi.rs");
    let list = read("abi.txt");

    let reviewed: BTreeSet<String> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("abi "))
        .map(str::to_owned)
        .collect();
    let declared = declarations(&header);
    assert_eq!(
        declared, reviewed,
        "the header differs from abi.txt: review the change, update abi.txt and the ABI version"
    );

    let exported: BTreeSet<String> = abi
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("pub unsafe extern \"C\" fn ")
                .or_else(|| l.trim().strip_prefix("pub extern \"C\" fn "))
        })
        .map(|rest| rest.split('(').next().unwrap().to_owned())
        .collect();
    let names: BTreeSet<String> = declared.iter().map(|d| name(d)).collect();
    assert_eq!(
        names, exported,
        "the header and src/abi.rs export different functions"
    );

    // The version: abi.txt, the header, and the Rust constants agree.
    let version = list
        .lines()
        .find_map(|l| l.strip_prefix("abi "))
        .unwrap()
        .trim();
    let (major, minor) = version.split_once('.').unwrap();
    for (name, value) in [
        ("PQCA_ABI_MAJOR", major),
        ("PQCA_ABI_MINOR", minor),
        ("PQCA_OK", "0"),
        ("PQCA_ERROR", "1"),
        ("PQCA_INVALID_ARGUMENT", "2"),
    ] {
        assert!(
            header.contains(&format!("#define {name} {value}\n")),
            "{name} in the header"
        );
        assert!(
            abi.contains(&format!("pub const {name}: c_int = {value};")),
            "{name} in src/abi.rs"
        );
    }
}

/// The header comment names each handle's operations exactly as the library lists them.
#[test]
fn header_names_each_handles_operations() {
    let header = read("include/pqc_agility.h");
    let comment = header.split("*/").next().unwrap();
    for kind in ["engine", "provisioning", "erasure", "core"] {
        let listed: BTreeSet<&str> = pqc_agility::operations_of(kind)
            .unwrap()
            .iter()
            .copied()
            .collect();
        // From " *   - {kind}" to the next handle or the end of the list (an empty " *" line).
        let start = comment.find(&format!(" *   - {kind}")).unwrap();
        let section = comment
            .get(start..)
            .unwrap()
            .split("\n *   - ")
            .next()
            .unwrap()
            .split("\n *\n")
            .next()
            .unwrap();
        let words: BTreeSet<&str> = section
            .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        let missing: Vec<_> = listed.difference(&words).collect();
        assert!(missing.is_empty(), "{kind}: the header lacks {missing:?}");
        let unknown: Vec<_> = words
            .iter()
            .filter(|w| w.contains('_') && !listed.contains(*w))
            .collect();
        assert!(
            unknown.is_empty(),
            "{kind}: the header names {unknown:?}, not listed"
        );
    }
}

#[test]
fn the_check_sees_a_changed_parameter() {
    let a = declarations("int pqca_x_open(const char *config_json, pqca_x **out); /* c */");
    let b = declarations("int pqca_x_open(const char *config, pqca_x **out);");
    assert_ne!(a, b);
    assert_eq!(name(a.iter().next().unwrap()), "pqca_x_open");
}
