//! Opening database and log fields from arbitrary stored bytes and stored text: verification
//! must fail cleanly (and come before decryption).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_agility_core::crypto_core::{Binding, ProtectedValue};
use pqc_agility_core::storage::StoredValue;
use pqc_agility_fuzz::{LABEL_A, LABEL_KEM, LABEL_SIG, ORG, engine, field, log, pieces};

fuzz_target!(|data: &[u8]| {
    let p = pieces(data, 4);
    let (ct, sig, bi) = (p[1], p[2], p[3]);
    let e = engine();
    for (column, label) in [("a", LABEL_A), ("sig", LABEL_SIG), ("kem", LABEL_KEM)] {
        let value = ProtectedValue {
            binding: Binding { org_id: Some(ORG.into()), key_label: label.into(), key_version: 1 },
            stored_ciphertext: ct.to_vec(),
            signature: sig.to_vec(),
            blind_index: (!bi.is_empty()).then(|| bi.to_vec()),
            row_version: p[0].first().map(|b| u32::from(*b)),
        };
        assert!(e.open_field(&field(column), &value).is_err());
        let _ = e.open_log_field(&log(), &value);
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let stored = StoredValue {
            binding: value.binding.clone(),
            ciphertext: text(ct),
            signature: text(sig),
            blind_index: (!bi.is_empty()).then(|| text(bi)),
            row_version: None,
        };
        if let Ok(decoded) = e.from_stored(&stored) {
            assert!(e.open_field(&field(column), &decoded).is_err());
        }
    }
    let subject = ProtectedValue {
        binding: Binding { org_id: Some(ORG.into()), key_label: LABEL_A.into(), key_version: 1 },
        stored_ciphertext: ct.to_vec(),
        signature: sig.to_vec(),
        blind_index: None,
        row_version: None,
    };
    let _ = e.open_subject_field(&field("subject"), &subject, "0190f1a2-8a00-7b11-9c22-00000000a11c");
});
