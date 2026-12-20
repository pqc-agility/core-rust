//! Text decoders: stored-value encodings, sidecar record keys, provider-inventory JSON, UUIDs,
//! key labels, and blind-index normalization rules.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::chain::ProviderObservation;
use pqc_agility_core::engine::normalize;
use pqc_agility_core::ids::{normalize_uuid, validate_key_label};
use pqc_agility_core::storage::{TextEncoding, parse_record_pk, record_pk_string};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    for e in [TextEncoding::Base64, TextEncoding::Hex] {
        if let Some(bytes) = e.decode(s) {
            assert!(e.decode(&e.encode(&bytes)).as_deref() == Some(bytes.as_slice()));
        }
    }
    if let Some(parts) = parse_record_pk(s)
        && let Some(again) = record_pk_string(&parts)
    {
        assert_eq!(parse_record_pk(&again), Some(parts));
    }
    let _ = ProviderObservation::parse_algorithms_json(s);
    let _ = normalize_uuid(s);
    let _ = validate_key_label(s);
    for rule in ["exact", "nfc", "nfc_trim", "nfc_trim_lower", "other"] {
        let _ = normalize(rule, s);
    }
});
