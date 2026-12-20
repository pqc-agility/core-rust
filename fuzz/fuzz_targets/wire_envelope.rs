//! `WIRE:v1` envelope parsing (receiver step 1) and signed-input construction.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::wire::WireEnvelope;

fuzz_target!(|data: &[u8]| {
    if let Ok(json) = std::str::from_utf8(data)
        && let Ok(envelope) = WireEnvelope::parse(json)
    {
        let _ = envelope.signed_input();
        // A parsed envelope serializes and parses back to the same value.
        let again = WireEnvelope::parse(&envelope.to_json()).expect("round trip");
        assert_eq!(again, envelope);
    }
});
