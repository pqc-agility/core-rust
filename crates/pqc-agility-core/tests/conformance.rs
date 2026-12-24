//! Conformance tests against the specification's vectors (spec/conformance/vectors).
//!
//! The vectors come from the `spec` git submodule (pinned commit) or from the directory named by
//! the `PQCA_SPEC_DIR` environment variable.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic_in_result_fn
)]

use std::path::PathBuf;

use hmac::{Hmac, Mac};
use pqc_agility_core::audit::{AuditEvent, GENESIS};
use pqc_agility_core::encoding::{Field, canonical};
use pqc_agility_core::file_format::{self, FileHeader};
use pqc_agility_core::ids::{
    PkColumn, normalize_uuid, record_pk_parts, sidecar_record_pk, validate_key_label,
};
use pqc_agility_core::kem_dek::{KemDekContext, derive_dek, derive_dek_with_info};
use pqc_agility_core::signed_inputs::{
    BlindIndex, BlindIndexCompound, Channel, DbField, DbSubjectField, KeyBinding, LogField,
    Payload, Wire,
};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

fn spec_dir() -> PathBuf {
    std::env::var_os("PQCA_SPEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"))
}

fn load(suite: &str) -> Value {
    let path = spec_dir().join("conformance/vectors").join(suite);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}. Run `git submodule update --init` or set PQCA_SPEC_DIR.",
            path.display()
        )
    });
    serde_json::from_str(&text).expect("valid JSON")
}

/// Owned form of a vector field, so that `Field` can borrow from it.
enum Owned {
    Utf8(String),
    Uuid(String),
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
    Absent,
}

impl Owned {
    fn from_json(f: &Value) -> Self {
        let v = &f["value"];
        match f["type"].as_str().unwrap() {
            "utf8" => Owned::Utf8(v.as_str().unwrap().to_owned()),
            "uuid" => Owned::Uuid(v.as_str().unwrap().to_owned()),
            "uint32" => Owned::U32(v.as_u64().unwrap().try_into().unwrap()),
            "uint64" => Owned::U64(
                v.as_str()
                    .map(|s| s.parse().unwrap())
                    .or_else(|| v.as_u64())
                    .unwrap(),
            ),
            "hex" => Owned::Bytes(hex::decode(v.as_str().unwrap()).unwrap()),
            "absent" => Owned::Absent,
            other => panic!("unknown field type {other}"),
        }
    }
    fn field(&self) -> Field<'_> {
        match self {
            Owned::Utf8(s) => Field::Utf8(s),
            Owned::Uuid(s) => Field::Uuid(s),
            Owned::U32(v) => Field::U32(*v),
            Owned::U64(v) => Field::U64(*v),
            Owned::Bytes(b) => Field::Bytes(b),
            Owned::Absent => Field::Absent,
        }
    }
}

fn owned(fields: &Value) -> Vec<Owned> {
    fields
        .as_array()
        .unwrap()
        .iter()
        .map(Owned::from_json)
        .collect()
}

fn encode(fields: &Value) -> Vec<u8> {
    let o = owned(fields);
    let f: Vec<Field<'_>> = o.iter().map(Owned::field).collect();
    canonical(&f).unwrap()
}

/// Looks up a named field's value in a vector's field list.
fn named<'a>(fields: &'a Value, name: &str) -> &'a Value {
    fields
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("field {name}"))
}
fn s<'a>(fields: &'a Value, name: &str) -> Option<&'a str> {
    let f = named(fields, name);
    if f["type"] == "absent" {
        None
    } else {
        f["value"].as_str()
    }
}
fn bytes(fields: &Value, name: &str) -> Option<Vec<u8>> {
    s(fields, name).map(|h| hex::decode(h).unwrap())
}
fn u32_of(fields: &Value, name: &str) -> Option<u32> {
    let f = named(fields, name);
    if f["type"] == "absent" {
        None
    } else {
        Some(f["value"].as_u64().unwrap() as u32)
    }
}
fn u64_of(fields: &Value, name: &str) -> Option<u64> {
    let f = named(fields, name);
    if f["type"] == "absent" {
        None
    } else {
        Some(f["value"].as_str().unwrap().parse().unwrap())
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn vector<'a>(doc: &'a Value, id: &str) -> &'a Value {
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("vector {id}"))
}

fn key(doc: &Value, name: &str) -> Vec<u8> {
    hex::decode(doc["keys"][name].as_str().unwrap()).unwrap()
}

// ----------------------------------------------------------------------------- generic runner

/// The generic encoding of the fields, and `AuditCheckpoint::signed_input`, give the expected bytes.
fn check_audit_checkpoint(v: &Value) {
    use pqc_agility_core::checkpoint::AuditCheckpoint;
    let id = v["id"].as_str().unwrap();
    let exp = &v["expected"];
    let c = encode(&v["fields"]);
    assert_eq!(
        hex::encode(&c),
        exp["canonical_hex"].as_str().unwrap(),
        "{id}"
    );
    assert_eq!(
        hex::encode(Sha256::digest(&c)),
        exp["canonical_sha256"].as_str().unwrap()
    );
    let field = |name: &str| {
        v["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .unwrap()["value"]
            .as_str()
            .map(str::to_owned)
    };
    let n = |name: &str| field(name).unwrap().parse::<u64>().unwrap();
    let cp = AuditCheckpoint {
        checkpoint_id: field("checkpoint_id").unwrap(),
        chain_name: field("chain_name").unwrap(),
        event_count: n("event_count"),
        last_row_hash: hex::decode(field("last_row_hash").unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        last_audit_event_id: field("last_audit_event_id"),
        created_epoch_ms: n("created_epoch_ms"),
        signature_algorithm: field("signature_algorithm").unwrap(),
        signer_key_id: field("signer_key_id").unwrap(),
        signature: Vec::new(),
    };
    assert_eq!(
        hex::encode(cp.signed_input().unwrap()),
        exp["canonical_hex"].as_str().unwrap(),
        "{id} signed_input"
    );
}

#[test]
fn canonical_suite_generic_runner() {
    let doc = load("canonical-v1.json");
    let mut ran = 0;
    for v in doc["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let exp = &v["expected"];
        match v["operation"].as_str().unwrap() {
            "canonical_mac" => {
                let c = encode(&v["fields"]);
                assert_eq!(
                    hex::encode(&c),
                    exp["canonical_hex"].as_str().unwrap(),
                    "{id} canonical"
                );
                assert_eq!(
                    c.len() as u64,
                    exp["canonical_length"].as_u64().unwrap(),
                    "{id} length"
                );
                let mac = hmac_sha512(&key(&doc, v["mac"]["key"].as_str().unwrap()), &c);
                assert_eq!(
                    hex::encode(mac),
                    exp["mac_hex"].as_str().unwrap(),
                    "{id} mac"
                );
            }
            "canonical_distinct" => {
                let (a, b) = (encode(&v["fields_a"]), encode(&v["fields_b"]));
                assert_ne!(a, b, "{id}");
                assert_eq!(hex::encode(&a), exp["canonical_hex_a"].as_str().unwrap());
                assert_eq!(hex::encode(&b), exp["canonical_hex_b"].as_str().unwrap());
            }
            "hkdf_sha256" => {
                let info = encode(&v["info_fields"]);
                assert_eq!(
                    hex::encode(Sha256::digest(&info)),
                    exp["info_sha256"].as_str().unwrap(),
                    "{id} info"
                );
                let ikm = hex::decode(v["ikm_hex"].as_str().unwrap()).unwrap();
                let (prk, _) = hkdf::Hkdf::<Sha256>::extract(None, &ikm);
                assert_eq!(
                    hex::encode(prk),
                    exp["prk_hex"].as_str().unwrap(),
                    "{id} prk"
                );
                let dek = derive_dek_with_info(&ikm, &info).unwrap();
                assert_eq!(
                    hex::encode(dek.as_ref()),
                    exp["okm_hex"].as_str().unwrap(),
                    "{id} okm"
                );
            }
            "subject_key_commitment_v1" => {
                // The nonce; the AES-256-CTR commitment is recomputed by the provider tests.
                let input = encode(&v["nonce_fields"]);
                assert_eq!(
                    hex::encode(&input),
                    exp["nonce_input_hex"].as_str().unwrap()
                );
                let digest = hex::encode(Sha256::digest(&input));
                assert_eq!(digest, exp["nonce_input_sha256"].as_str().unwrap());
                assert_eq!(
                    digest.get(..32).unwrap(),
                    exp["nonce_hex"].as_str().unwrap(),
                    "{id} nonce"
                );
            }
            "audit_checkpoint_v1" => check_audit_checkpoint(v),
            "file_object_v1" => check_file_object(&doc, v),
            "audit_chain_v1" => check_audit_chain(v),
            "jcs_details_v1" => check_jcs(v),
            other => panic!("{id}: unknown operation {other}"),
        }
        ran += 1;
    }
    assert_eq!(ran, doc["vectors"].as_array().unwrap().len());
}

fn check_file_object(doc: &Value, v: &Value) {
    let hf = &v["header_fields"];
    let exp = &v["expected"];
    let iv = bytes(hf, "base_iv").unwrap();
    let kem = bytes(hf, "kem_ciphertext");
    let header = FileHeader {
        file_id: s(hf, "file_id").unwrap(),
        org_id: s(hf, "org_id"),
        key_label: s(hf, "key_label").unwrap(),
        key_version: u32_of(hf, "key_version").unwrap(),
        encryption_algorithm: s(hf, "encryption_algorithm").unwrap(),
        ds_algorithm: s(hf, "ds_algorithm").unwrap(),
        chunk_size: u32_of(hf, "chunk_size").unwrap(),
        base_iv: &iv,
        kem_ciphertext: kem.as_deref(),
    };
    let header_bytes = header.encode().unwrap();
    assert_eq!(
        hex::encode(&header_bytes),
        exp["header_hex"].as_str().unwrap(),
        "file header"
    );

    let chunks: Vec<Vec<u8>> = v["chunk_ciphertexts_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| hex::decode(c.as_str().unwrap()).unwrap())
        .collect();
    let n = chunks.len();
    let hashes: Vec<[u8; 64]> = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| file_format::chunk_hash(header.file_id, i as u64, i == n - 1, c).unwrap())
        .collect();
    let expected_hashes: Vec<&str> = exp["chunk_hashes_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap())
        .collect();
    assert_eq!(
        hashes.iter().map(hex::encode).collect::<Vec<_>>(),
        expected_hashes,
        "chunk hashes"
    );

    let total = v["total_plaintext_length"].as_u64().unwrap();
    let signed = file_format::signed_input(header.file_id, &header_bytes, &hashes, total).unwrap();
    assert_eq!(
        hex::encode(Sha512::digest(&signed)),
        exp["signed_input_sha512"].as_str().unwrap(),
        "signed input"
    );
    let file_ds = hmac_sha512(&key(doc, v["mac"]["key"].as_str().unwrap()), &signed);
    assert_eq!(
        hex::encode(&file_ds),
        exp["file_ds_hex"].as_str().unwrap(),
        "file_ds"
    );

    let footer = file_format::footer(&hashes, total, &file_ds).unwrap();
    let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    let object = file_format::assemble(&header_bytes, &refs, &footer).unwrap();
    assert_eq!(footer.len() as u64, exp["footer_length"].as_u64().unwrap());
    assert_eq!(object.len() as u64, exp["object_length"].as_u64().unwrap());
    assert_eq!(
        hex::encode(Sha256::digest(&object)),
        exp["object_sha256"].as_str().unwrap(),
        "object"
    );
}

fn check_audit_chain(v: &Value) {
    let mut prev = GENESIS;
    for e in v["events"].as_array().unwrap() {
        let f = &e["fields"];
        assert_eq!(
            hex::encode(prev),
            e["expected"]["prev_row_hash"].as_str().unwrap()
        );
        let event = AuditEvent {
            audit_event_id: s(f, "audit_event_id").unwrap(),
            event_type: s(f, "event_type").unwrap(),
            org_id: s(f, "org_id"),
            key_label: s(f, "key_label"),
            key_version: u32_of(f, "key_version"),
            target_table: s(f, "target_table"),
            target_id: s(f, "target_id"),
            old_value: s(f, "old_value"),
            new_value: s(f, "new_value"),
            request_ref: s(f, "request_ref"),
            details_json: s(f, "details_json"),
            actor: s(f, "actor_sm_memb_id").unwrap(),
            event_datetime_epoch: u64_of(f, "event_datetime_epoch").unwrap(),
        };
        // The typed builder and the generic encoding must agree byte for byte.
        assert_eq!(event.canonical().unwrap(), encode(f));
        prev = event.row_hash(&prev).unwrap();
        assert_eq!(
            hex::encode(prev),
            e["expected"]["row_hash"].as_str().unwrap(),
            "row_hash"
        );
    }
}

// ----------------------------------------------------------------------------- typed builders

fn expected_canonical(doc: &Value, id: &str) -> String {
    vector(doc, id)["expected"]["canonical_hex"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn typed_db_field_builders() {
    let doc = load("canonical-v1.json");
    for id in ["db-field-001", "db-field-002", "db-field-003"] {
        let f = &vector(&doc, id)["fields"];
        let pk: Vec<String> = f
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["name"].as_str().unwrap().starts_with("record_pk"))
            .map(|x| x["value"].as_str().unwrap().to_owned())
            .collect();
        let (iv, ct) = (bytes(f, "iv").unwrap(), bytes(f, "ciphertext").unwrap());
        let input = DbField {
            key: KeyBinding {
                org_id: s(f, "org_id"),
                key_label: s(f, "key_label").unwrap(),
                key_version: u32_of(f, "key_version").unwrap(),
            },
            table: s(f, "table").unwrap(),
            column: s(f, "column").unwrap(),
            record_pk: &pk,
            row_version: u32_of(f, "row_version"),
            payload: Payload {
                kem_ciphertext: None,
                iv: &iv,
                ciphertext: &ct,
            },
        };
        assert_eq!(
            hex::encode(input.signed_input().unwrap()),
            expected_canonical(&doc, id),
            "{id}"
        );
    }
}

#[test]
fn typed_db_subject_field_builder() {
    let doc = load("canonical-v1.json");
    let f = &vector(&doc, "db-field-subject-001")["fields"];
    let pk = vec![s(f, "record_pk").unwrap().to_owned()];
    let (iv, ct) = (bytes(f, "iv").unwrap(), bytes(f, "ciphertext").unwrap());
    let field = DbField {
        key: KeyBinding {
            org_id: s(f, "org_id"),
            key_label: s(f, "key_label").unwrap(),
            key_version: u32_of(f, "key_version").unwrap(),
        },
        table: s(f, "table").unwrap(),
        column: s(f, "column").unwrap(),
        record_pk: &pk,
        row_version: u32_of(f, "row_version"),
        payload: Payload {
            kem_ciphertext: None,
            iv: &iv,
            ciphertext: &ct,
        },
    };
    let input = DbSubjectField {
        field: field.clone(),
        data_subject_id: s(f, "data_subject_id").unwrap(),
        subject_key_id: s(f, "subject_key_id").unwrap(),
        commitment: None,
    };
    assert_eq!(
        hex::encode(input.signed_input().unwrap()),
        expected_canonical(&doc, "db-field-subject-001")
    );
    // v2: the same field with the subject key commitment after subject_key_id.
    let f2 = &vector(&doc, "db-field-subject-002")["fields"];
    let commitment = bytes(f2, "key_commitment").unwrap();
    let v2 = DbSubjectField {
        commitment: Some(&commitment),
        ..input.clone()
    };
    assert_eq!(
        hex::encode(v2.signed_input().unwrap()),
        expected_canonical(&doc, "db-field-subject-002")
    );
    assert_ne!(v2.signed_input().unwrap(), input.signed_input().unwrap());
    // Distinct from the DB_FIELD:v1 input of the same field, and the identifier must be canonical.
    assert_ne!(input.signed_input().unwrap(), field.signed_input().unwrap());
    let upper = "0190F1A2-8A00-7B11-9C22-0123456789AB";
    assert!(
        DbSubjectField {
            data_subject_id: upper,
            ..input
        }
        .signed_input()
        .is_err()
    );
    let _ = field;

    let id = pqc_agility_core::ids::uuid_v7(0x0190_f1a2_7b3c, &[0xff; 10]);
    assert_eq!(id, "0190f1a2-7b3c-7fff-bfff-ffffffffffff");
    assert!(pqc_agility_core::ids::is_canonical_uuid(&id));
}

#[test]
fn typed_blind_index_builder() {
    let doc = load("canonical-v1.json");
    let f = &vector(&doc, "blind-index-001")["fields"];
    let input = BlindIndex {
        key: KeyBinding {
            org_id: s(f, "org_id"),
            key_label: s(f, "key_label").unwrap(),
            key_version: u32_of(f, "key_version").unwrap(),
        },
        table: s(f, "table").unwrap(),
        column: s(f, "column").unwrap(),
        normalized_plaintext: s(f, "normalized_plaintext").unwrap(),
    };
    assert_eq!(
        hex::encode(input.input().unwrap()),
        expected_canonical(&doc, "blind-index-001")
    );
}

#[test]
fn typed_compound_blind_index_builder() {
    let doc = load("canonical-v1.json");
    let f = &vector(&doc, "blind-index-compound-001")["fields"];
    let parts = [
        (s(f, "column_1").unwrap(), s(f, "value_1").unwrap()),
        (s(f, "column_2").unwrap(), s(f, "value_2").unwrap()),
    ];
    let input = BlindIndexCompound {
        key: KeyBinding {
            org_id: s(f, "org_id"),
            key_label: s(f, "key_label").unwrap(),
            key_version: u32_of(f, "key_version").unwrap(),
        },
        table: s(f, "table").unwrap(),
        parts: &parts,
    };
    assert_eq!(
        hex::encode(input.input().unwrap()),
        expected_canonical(&doc, "blind-index-compound-001")
    );
    // A single column is not a compound index.
    assert!(
        BlindIndexCompound {
            parts: &parts[..1],
            ..input
        }
        .input()
        .is_err()
    );
}

#[test]
fn typed_wire_builder() {
    let doc = load("canonical-v1.json");
    for id in ["wire-001", "wire-002"] {
        let f = &vector(&doc, id)["fields"];
        let (iv, ct) = (bytes(f, "iv").unwrap(), bytes(f, "ciphertext").unwrap());
        let channel = match s(f, "channel").unwrap() {
            "b2b" => Channel::B2b,
            "ws" => Channel::Ws,
            "wt" => Channel::Wt,
            "webhook" => Channel::Webhook,
            other => panic!("{other}"),
        };
        let input = Wire {
            channel,
            sender_org_id: s(f, "sender_org_id").unwrap(),
            receiver_org_id: s(f, "receiver_org_id").unwrap(),
            signer_key_label: s(f, "signer_key_label").unwrap(),
            signer_key_version: u32_of(f, "signer_key_version").unwrap(),
            recipient_key_label: s(f, "recipient_key_label").unwrap(),
            recipient_key_version: u32_of(f, "recipient_key_version").unwrap(),
            message_id: s(f, "message_id"),
            endpoint: s(f, "endpoint"),
            session_id: s(f, "session_id"),
            stream_id: u64_of(f, "stream_id"),
            sequence: u64_of(f, "sequence"),
            timestamp_epoch_ms: u64_of(f, "timestamp_epoch_ms").unwrap(),
            payload: Payload {
                kem_ciphertext: None,
                iv: &iv,
                ciphertext: &ct,
            },
        };
        assert_eq!(
            hex::encode(input.signed_input().unwrap()),
            expected_canonical(&doc, id),
            "{id}"
        );
    }
}

#[test]
fn typed_log_field_builder() {
    let doc = load("canonical-v1.json");
    let f = &vector(&doc, "log-field-001")["fields"];
    let (iv, ct) = (bytes(f, "iv").unwrap(), bytes(f, "ciphertext").unwrap());
    let input = LogField {
        key: KeyBinding {
            org_id: s(f, "org_id"),
            key_label: s(f, "key_label").unwrap(),
            key_version: u32_of(f, "key_version").unwrap(),
        },
        log_stream: s(f, "log_stream").unwrap(),
        field_name: s(f, "field_name").unwrap(),
        log_event_id: s(f, "log_event_id").unwrap(),
        payload: Payload {
            kem_ciphertext: None,
            iv: &iv,
            ciphertext: &ct,
        },
    };
    assert_eq!(
        hex::encode(input.signed_input().unwrap()),
        expected_canonical(&doc, "log-field-001")
    );
}

#[test]
fn typed_kem_dek_derivation() {
    let doc = load("canonical-v1.json");
    let v = vector(&doc, "kem-dek-001");
    let f = &v["info_fields"];
    // The vector's recipient public key is 1,184 bytes of 0x11 (Appendix B.4).
    let pk = vec![0x11u8; 1184];
    assert_eq!(
        hex::encode(Sha256::digest(&pk)),
        s(f, "recipient_public_key_sha256").unwrap()
    );
    let kem_ct = bytes(f, "kem_ciphertext").unwrap();
    let ctx = KemDekContext {
        org_id: s(f, "org_id"),
        key_label: s(f, "key_label").unwrap(),
        key_version: u32_of(f, "key_version").unwrap(),
        kem_algorithm: s(f, "kem_algorithm").unwrap(),
        recipient_public_key: &pk,
        kem_ciphertext: &kem_ct,
    };
    let dek = derive_dek(&hex::decode(v["ikm_hex"].as_str().unwrap()).unwrap(), &ctx).unwrap();
    assert_eq!(
        hex::encode(dek.as_ref()),
        v["expected"]["okm_hex"].as_str().unwrap()
    );
}

// ----------------------------------------------------------------------------- identifiers

#[test]
fn uuid_v7_counter_layout_suite() {
    let doc = load("identifiers-v1.json");
    let cases = doc["uuid_v7_layout"]["cases"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for c in cases {
        let random: [u8; 6] = hex::decode(c["random_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let got = pqc_agility_core::ids::uuid_v7_with_counter(
            c["unix_ms"].as_u64().unwrap(),
            u32::try_from(c["counter"].as_u64().unwrap()).unwrap(),
            &random,
        );
        assert_eq!(
            got.as_deref(),
            c["expected"].as_str(),
            "uuid_v7_layout: {}",
            c["description"]
        );
    }
}

#[test]
fn identifiers_suite() {
    let doc = load("identifiers-v1.json");
    for c in doc["uuid_normalization"]["cases"].as_array().unwrap() {
        let got = normalize_uuid(c["input"].as_str().unwrap()).ok();
        assert_eq!(
            got.as_deref(),
            c["expected"].as_str(),
            "uuid: {}",
            c["description"]
        );
    }
    for c in doc["record_pk"]["cases"].as_array().unwrap() {
        let cols: Vec<PkColumn<'_>> = c["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|col| {
                let v = col["value"].as_str().unwrap();
                match col["type"].as_str().unwrap() {
                    "uuid" => PkColumn::Uuid(v),
                    "integer" => PkColumn::Integer(v),
                    _ => PkColumn::Text(v),
                }
            })
            .collect();
        let parts = record_pk_parts(&cols).unwrap();
        let expected_parts: Vec<&str> = c["expected"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        assert_eq!(parts, expected_parts, "record_pk: {}", c["description"]);
        assert_eq!(
            sidecar_record_pk(&parts),
            c["expected"]["sidecar_record_pk"].as_str().unwrap(),
            "sidecar: {}",
            c["description"]
        );
    }
    for c in doc["key_label"]["cases"].as_array().unwrap() {
        assert_eq!(
            validate_key_label(c["input"].as_str().unwrap()).is_ok(),
            c["valid"].as_bool().unwrap(),
            "key_label {}",
            c["input"]
        );
    }
}

#[test]
fn wire_envelope_suite() {
    use pqc_agility_core::wire::WireEnvelope;
    let suite = load("wire-envelope-v1.json");
    let canonical_doc = load("canonical-v1.json");
    let cases = suite["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let json = c["envelope"].to_string();
        let parsed = WireEnvelope::parse(&json);
        if c["valid"].as_bool().unwrap() {
            let env = parsed.unwrap_or_else(|e| panic!("{}: {e:?}", c["description"]));
            // The signed input is rebuilt from the decoded fields, independent of the JSON text.
            let id = c["signed_input_vector"].as_str().unwrap();
            assert_eq!(
                hex::encode(env.signed_input().unwrap()),
                expected_canonical(&canonical_doc, id)
            );
            // Serialization round-trips.
            assert_eq!(WireEnvelope::parse(&env.to_json()).unwrap(), env);
        } else {
            assert!(
                parsed.is_err(),
                "accepted invalid envelope: {}",
                c["description"]
            );
        }
    }
}

#[test]
fn audit_details_canonical_form() {
    let doc = load("canonical-v1.json");
    check_jcs(vector(&doc, "audit-details-jcs-001"));
}

fn check_jcs(v: &Value) {
    for case in v["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let canonical = case["canonical"].as_str().unwrap();
        assert_eq!(
            pqc_agility_core::audit::canonical_details_from_str(input).unwrap(),
            canonical,
            "{input}"
        );
        // Canonicalizing the canonical form is a fixed point.
        assert_eq!(
            pqc_agility_core::audit::canonical_details_from_str(canonical).unwrap(),
            canonical
        );
    }
    for bad in v["invalid"].as_array().unwrap() {
        assert!(
            pqc_agility_core::audit::canonical_details_from_str(bad.as_str().unwrap()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn policy_resolution_suite() {
    use pqc_agility_core::policy::PolicySnapshot;
    let doc = load("policy-resolution-v1.json");
    let pack_path = spec_dir().join(doc["pack"]["path"].as_str().unwrap());
    let snapshot =
        PolicySnapshot::from_pack_json(&std::fs::read_to_string(pack_path).unwrap()).unwrap();
    let cases = doc["algorithm_cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let (profile, algorithm, date) = (
            c["profile"].as_str().unwrap(),
            c["algorithm"].as_str().unwrap(),
            c["date"].as_str().unwrap(),
        );
        let r = snapshot.resolve(snapshot.profile(profile).unwrap(), algorithm, date);
        let exp = &c["expected"];
        let rules: std::collections::BTreeMap<String, (String, String)> = r
            .publication_rules
            .iter()
            .map(|(p, rule)| {
                (
                    p.clone(),
                    (rule.status.as_str().to_owned(), rule.recommendation.clone()),
                )
            })
            .collect();
        let expected_rules: std::collections::BTreeMap<String, (String, String)> =
            exp["publication_rules"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(p, v)| {
                    (
                        p.clone(),
                        (
                            v["status"].as_str().unwrap().to_owned(),
                            v["recommendation"].as_str().unwrap().to_owned(),
                        ),
                    )
                })
                .collect();
        let id = format!("{profile} {algorithm} {date}");
        assert_eq!(rules, expected_rules, "{id}");
        assert_eq!(
            r.effective_status.map(|s| s.as_str()),
            exp["effective_status"].as_str(),
            "{id}"
        );
        assert_eq!(
            r.enabled_for_new_keys,
            exp["enabled_for_new_keys"].as_bool().unwrap(),
            "{id}"
        );
        let mut purposes = r.default_for_purposes.clone();
        purposes.sort();
        let mut expected: Vec<String> = exp["default_for_purposes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        expected.sort();
        assert_eq!(purposes, expected, "{id}");
    }
    for c in doc["milestone_cases"].as_array().unwrap() {
        let profile = snapshot.profile(c["profile"].as_str().unwrap()).unwrap();
        let got = snapshot.earliest_milestone(profile, c["milestone_type"].as_str().unwrap());
        let exp = &c["expected_earliest"];
        match got {
            None => assert!(exp.is_null()),
            Some(m) => assert_eq!(
                (m.key.as_str(), m.publication.as_str(), m.due_date.as_str()),
                (
                    exp["key"].as_str().unwrap(),
                    exp["publication"].as_str().unwrap(),
                    exp["due_date"].as_str().unwrap()
                )
            ),
        }
    }
}

#[test]
fn policy_checks_and_findings() {
    use pqc_agility_core::policy::{
        FindingType, KeyVersionUse, PolicyError, PolicySnapshot, RuleStatus, Severity,
    };
    let doc = load("policy-resolution-v1.json");
    let pack_path = spec_dir().join(doc["pack"]["path"].as_str().unwrap());
    let snap =
        PolicySnapshot::from_pack_json(&std::fs::read_to_string(pack_path).unwrap()).unwrap();
    let nist = snap.profile("NIST_FIPS").unwrap();
    let eu = snap.profile("EU_BSI_HYBRID").unwrap();
    let today = "2026-12-19";

    // New key versions: enabled by every assigned profile and permitted by its publications.
    for alg in [
        "AES-256-CTR",
        "ML-KEM-768",
        "ML-DSA-65",
        "HMAC-SHA512",
        "AES-256-KW",
    ] {
        snap.check_new_key(&[nist], alg, today).unwrap();
    }
    assert!(matches!(
        snap.check_new_key(&[nist], "Ed25519", today),
        Err(PolicyError::NotEnabled { .. })
    ));
    assert!(
        matches!(snap.check_new_key(&[nist, eu], "ML-KEM-768", today), Err(PolicyError::NotEnabled { profile, .. }) if profile == "EU_BSI_HYBRID")
    );
    snap.check_new_key(&[nist, eu], "X25519MLKEM768", today)
        .unwrap();
    assert!(
        snap.check_new_key(&[], "ML-KEM-768", today).is_err(),
        "no profile assigned"
    );

    let ed = KeyVersionUse {
        org_id: None,
        key_label: "legacy-sig".into(),
        key_version: 2,
        algorithms: vec!["Ed25519".into()],
    };
    let ok = KeyVersionUse {
        org_id: None,
        key_label: "customer-pii".into(),
        key_version: 4,
        algorithms: vec!["ML-DSA-65".into(), "AES-256-CTR".into()],
    };
    // Today: Ed25519 is no longer enabled, and its deprecation on 2031-01-01 is scheduled (internal
    // due date 18 months earlier); the post-quantum key set raises nothing.
    let f = snap.evaluate(&[nist], today, &[ed.clone(), ok.clone()]);
    let key_findings: Vec<_> = f.iter().filter(|x| x.key_label.is_some()).collect();
    assert!(
        key_findings
            .iter()
            .all(|x| x.key_label.as_deref() == Some("legacy-sig")),
        "{key_findings:#?}"
    );
    assert!(
        key_findings
            .iter()
            .any(|x| x.finding_type == FindingType::Other)
    );
    let due = key_findings
        .iter()
        .find(|x| x.finding_type == FindingType::MilestoneDue)
        .unwrap();
    assert_eq!(
        (
            due.external_due_date.as_deref(),
            due.internal_due_date.as_deref()
        ),
        (Some("2031-01-01"), Some("2029-07-01"))
    );
    // In 2031 the same key is not permitted; severity follows NIST IR 8547's legal force.
    let later = snap.evaluate(&[nist], "2031-06-01", &[ed]);
    let np = later
        .iter()
        .find(|x| x.finding_type == FindingType::AlgorithmNotPermitted)
        .unwrap();
    let pubn = snap
        .publications
        .iter()
        .find(|p| p.short_ref == "NIST IR 8547")
        .unwrap();
    assert_eq!(
        (np.publication.as_deref(), np.severity),
        (Some("NIST IR 8547"), Severity::of(pubn))
    );
    assert!(np.description.contains(RuleStatus::Deprecated.as_str()));
    // Profile-level findings: milestones still ahead and requirements.
    assert!(
        f.iter()
            .any(|x| x.finding_type == FindingType::MilestoneDue && x.milestone.is_some())
    );
    assert!(
        snap.evaluate(&[snap.profile("RBI").unwrap()], today, &[])
            .iter()
            .any(|x| x.finding_type == FindingType::RequirementDue)
    );
    // The preloaded profiles enable only permitted algorithms.
    for p in &snap.profiles {
        assert!(
            !snap
                .evaluate(&[p], today, &[])
                .iter()
                .any(|x| x.finding_type == FindingType::NonEndorsedAlgorithmEnabled),
            "{}",
            p.name
        );
    }
}

#[test]
fn security_categories_and_profile_minimums() {
    use pqc_agility_core::policy::{
        FindingType, KeyVersionUse, PolicyError, PolicySnapshot, nist_security_category,
        registry_algorithm_type,
    };
    let doc = load("policy-resolution-v1.json");
    let pack_path = spec_dir().join(doc["pack"]["path"].as_str().unwrap());
    let snap =
        PolicySnapshot::from_pack_json(&std::fs::read_to_string(pack_path).unwrap()).unwrap();
    let today = "2026-12-20";

    // The core's table matches the registry (as published in the vectors).
    let cases = doc["security_category_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 29);
    for c in cases {
        let alg = c["algorithm"].as_str().unwrap();
        let expected = c["nist_security_category"]
            .as_u64()
            .map(|v| u8::try_from(v).unwrap());
        assert_eq!(nist_security_category(alg), expected, "{alg}");
        assert_eq!(
            registry_algorithm_type(alg),
            Some(c["algorithm_type"].as_str().unwrap()),
            "{alg}"
        );
    }
    for (name, minimum) in doc["profile_minimums"].as_object().unwrap() {
        assert_eq!(
            u64::from(snap.profile(name).unwrap().minimum_security_category),
            minimum.as_u64().unwrap(),
            "{name}"
        );
    }

    // The floor: for each minimum, an algorithm is refused for its category exactly when the
    // vectors say it does not meet the minimum (other refusals, e.g. not enabled, are separate).
    let mut probe = snap.profile("NIST_FIPS").unwrap().clone();
    for c in cases {
        probe
            .enabled
            .insert(c["algorithm"].as_str().unwrap().to_owned());
    }
    probe.minimum_security_category = 1;
    let otherwise_permitted: Vec<&str> = cases
        .iter()
        .map(|c| c["algorithm"].as_str().unwrap())
        .filter(|alg| snap.check_new_key(&[&probe], alg, today).is_ok())
        .collect();
    assert!(otherwise_permitted.contains(&"SLH-DSA-SHA2-128s"));
    for minimum in [1u8, 3, 5] {
        probe.minimum_security_category = minimum;
        for c in cases {
            let alg = c["algorithm"].as_str().unwrap();
            if !otherwise_permitted.contains(&alg) {
                continue;
            }
            let meets = c["meets_minimum"][minimum.to_string()].as_bool().unwrap();
            let below = matches!(
                snap.check_new_key(&[&probe], alg, today),
                Err(PolicyError::BelowMinimumCategory { .. })
            );
            assert_eq!(below, !meets, "{alg} at minimum {minimum}");
        }
    }

    // Preloaded profiles: Category 1 SLH-DSA is disabled; a profile that enables it while
    // keeping the minimum gets the category refusal.
    let nist = snap.profile("NIST_FIPS").unwrap();
    assert!(!nist.enabled.contains("SLH-DSA-SHA2-128s"));
    let mut enabled_128s = nist.clone();
    enabled_128s.enabled.insert("SLH-DSA-SHA2-128s".into());
    assert!(matches!(
        snap.check_new_key(&[&enabled_128s], "SLH-DSA-SHA2-128s", today),
        Err(PolicyError::BelowMinimumCategory {
            category: 1,
            minimum: 3,
            ..
        })
    ));
    enabled_128s.minimum_security_category = 1;
    snap.check_new_key(&[&enabled_128s], "SLH-DSA-SHA2-128s", today)
        .unwrap();

    // With several profiles, the highest minimum applies.
    let mut cat5 = nist.clone();
    cat5.name = "CAT5".into();
    cat5.minimum_security_category = 5;
    snap.check_new_key(&[nist], "ML-KEM-768", today).unwrap();
    assert!(
        matches!(snap.check_new_key(&[nist, &cat5], "ML-KEM-768", today), Err(PolicyError::BelowMinimumCategory { profile, .. }) if profile == "CAT5")
    );
    snap.check_new_key(&[nist, &cat5], "ML-KEM-1024", today)
        .unwrap();
    snap.check_new_key(&[&cat5], "HMAC-SHA512", today).unwrap();

    // Findings: a key version below the minimum, and enabled algorithms below it.
    let keys = [KeyVersionUse {
        org_id: None,
        key_label: "customer-pii".into(),
        key_version: 2,
        algorithms: vec![
            "AES-256-CTR".into(),
            "ML-DSA-65".into(),
            "HMAC-SHA512".into(),
        ],
    }];
    let findings = snap.evaluate(&[&cat5], today, &keys);
    let below: Vec<_> = findings
        .iter()
        .filter(|f| f.finding_type == FindingType::BelowMinimumSecurityCategory)
        .collect();
    assert!(
        below
            .iter()
            .any(|f| f.key_label.as_deref() == Some("customer-pii")
                && f.algorithm.as_deref() == Some("ML-DSA-65"))
    );
    assert!(!below.iter().any(|f| f.key_label.is_some()
        && matches!(f.algorithm.as_deref(), Some("AES-256-CTR" | "HMAC-SHA512"))));
    assert!(
        below
            .iter()
            .any(|f| f.key_label.is_none() && f.algorithm.as_deref() == Some("ML-KEM-768"))
    );
    assert_eq!(
        FindingType::BelowMinimumSecurityCategory.as_str(),
        "below_minimum_security_category"
    );
    assert!(
        snap.evaluate(&[nist], today, &keys)
            .iter()
            .all(|f| f.finding_type != FindingType::BelowMinimumSecurityCategory)
    );
}
