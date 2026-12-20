//! Policy data pack loading, and policy resolution on whatever loads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::policy::PolicySnapshot;

fuzz_target!(|data: &[u8]| {
    if let Ok(json) = std::str::from_utf8(data)
        && let Ok(snapshot) = PolicySnapshot::from_pack_json(json)
    {
        for name in ["NIST_FIPS", "RBI", "EU_BSI_HYBRID"] {
            if let Some(profile) = snapshot.profile(name) {
                let _ = snapshot.resolve(profile, "ML-KEM-768", "2027-01-01");
                let _ = snapshot.check_new_key(&[profile], "ML-DSA-65", "2027-01-01");
            }
        }
    }
});
