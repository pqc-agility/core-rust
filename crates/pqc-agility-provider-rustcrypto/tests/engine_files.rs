//! Files through the engine: streaming protection, whole-file and progressive opening, ranged
//! reads, tampering, rotation, Mode B, and I/O failures.

// Tests may panic: a failed assertion or unwrap is a test failure. Library code may not
// (workspace lints in Cargo.toml).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic_in_result_fn,
    clippy::cast_possible_truncation
)]

use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use pqc_agility_core::chain::ProviderChain;
use pqc_agility_core::crypto_core::{Binding, CryptoError, KeyStatus, Reason};
use pqc_agility_core::engine::{
    Clock, DEFAULT_CHUNK_SIZE, Engine, FileVerification, RangeReader, SeekableReader,
};
use pqc_agility_core::memory::{KeySetSpec, MemoryStore};
use pqc_agility_provider_aws_lc::AwsLcProvider;
use pqc_agility_provider_rustcrypto::RustCryptoProvider;

const ORG: &str = "0190f1a2-7b3c-7d4e-8f50-123456789abc";
const DOCS: &str = "documents";

struct ManualClock(AtomicU64);
impl Clock for ManualClock {
    fn now_epoch_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Setup {
    engine: Engine,
    store: Arc<MemoryStore>,
    chain: Arc<ProviderChain>,
}

fn setup(ds: &str, kem: Option<&str>) -> Setup {
    let chain = Arc::new(ProviderChain::new(
        vec![
            Arc::new(AwsLcProvider::new().unwrap()),
            Arc::new(RustCryptoProvider::new()),
        ],
        false,
    ));
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(ManualClock(AtomicU64::new(1_765_000_000_000)));
    let engine = Engine::new(
        "docs",
        chain.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        clock,
        300,
    );
    let s = Setup {
        engine,
        store,
        chain,
    };
    s.provision(1, ds, kem);
    s
}

impl Setup {
    fn provision(&self, version: u32, ds: &str, kem: Option<&str>) {
        let spec = KeySetSpec {
            cipher: "AES-256-CTR".into(),
            kem: kem.map(Into::into),
            ds_algorithm: ds.into(),
            blind_index: None,
            subject_kek: false,
        };
        self.store
            .provision(&self.chain, &b(version), &spec)
            .unwrap();
    }

    fn protect(&self, data: &[u8], chunk: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let r = self
            .engine
            .protect_file(data, &mut out, DOCS, Some(ORG), Some(chunk))
            .unwrap();
        assert_eq!(r.object_length, out.len() as u64);
        assert_eq!(r.plaintext_length, data.len() as u64);
        out
    }

    fn open(&self, object: &[u8], mode: FileVerification) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        self.engine
            .open_file(object, &mut out, DOCS, mode)
            .map(|_| out)
    }
}

fn b(version: u32) -> Binding {
    Binding {
        org_id: Some(ORG.into()),
        key_label: DOCS.into(),
        key_version: version,
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8)
        .collect()
}

fn reason<T: std::fmt::Debug>(r: Result<T, CryptoError>) -> Reason {
    r.expect_err("operation must fail").reason()
}

/// Returns a few bytes per read, to exercise buffering.
struct Trickle<'a>(&'a [u8]);
impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(7).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn round_trips_at_chunk_boundaries() {
    let s = setup("HMAC-SHA512", None);
    for len in [0, 1, 63, 64, 65, 128, 3 * 64 + 5] {
        let input = data(len);
        let object = s.protect(&input, 64);
        let expected_chunks = if len == 0 { 1 } else { len.div_ceil(64) } as u64;
        let mut out = Vec::new();
        let opened = s
            .engine
            .open_file(&object[..], &mut out, DOCS, FileVerification::WholeFile)
            .unwrap();
        assert_eq!(out, input, "whole file, {len} bytes");
        assert_eq!(
            (opened.plaintext_length, opened.bytes_written),
            (len as u64, len as u64)
        );
        assert_eq!(
            s.open(&object, FileVerification::Progressive).unwrap(),
            input,
            "progressive, {len} bytes"
        );
        let r = s
            .engine
            .protect_file(&input[..], Vec::new(), DOCS, Some(ORG), Some(64))
            .unwrap();
        assert_eq!(r.chunk_count, expected_chunks);
    }
}

#[test]
fn large_stream_with_default_chunks_and_seekable_source() {
    let s = setup("ML-DSA-65", None);
    let input = data(3 * DEFAULT_CHUNK_SIZE as usize + 12_345);
    let mut object = Vec::new();
    let r = s
        .engine
        .protect_file(Trickle(&input), &mut object, DOCS, Some(ORG), None)
        .unwrap();
    assert_eq!(r.chunk_count, 4);
    assert_eq!(r.binding, b(1));
    assert!(
        pqc_agility_core::ids::is_canonical_uuid(&r.file_id) && r.file_id.as_bytes()[14] == b'7'
    );
    let reader = SeekableReader::new(Cursor::new(object));
    let mut out = Vec::new();
    let opened = s
        .engine
        .open_file(&reader, &mut out, DOCS, FileVerification::WholeFile)
        .unwrap();
    assert_eq!(opened.file_id, r.file_id);
    assert!(out == input);
}

/// Records every ranged read.
struct Counting<'a>(&'a [u8], Mutex<Vec<(u64, u64)>>);
impl RangeReader for Counting<'_> {
    fn size(&self) -> std::io::Result<u64> {
        self.0.size()
    }
    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        self.1.lock().unwrap().push((offset, length));
        self.0.read_at(offset, length)
    }
}

#[test]
fn ranged_reads_fetch_only_covered_chunks() {
    let s = setup("HMAC-SHA512", None);
    let input = data(10 * 64 + 17);
    let object = s.protect(&input, 64);
    for (offset, length) in [
        (0, 1),
        (63, 2),
        (64, 64),
        (100, 300),
        (640, 17),
        (0, 657),
        (656, 1),
    ] {
        let reader = Counting(&object, Mutex::new(Vec::new()));
        let mut out = Vec::new();
        let r = s
            .engine
            .open_file_range(&reader, offset, length, &mut out, DOCS)
            .unwrap();
        assert_eq!(
            out,
            input[offset as usize..(offset + length) as usize],
            "{offset}+{length}"
        );
        assert_eq!(r.bytes_written, length);
        // Prefix (2 reads), footer (2 reads), and one read per covered chunk.
        let chunks = (offset + length - 1) / 64 - offset / 64 + 1;
        assert_eq!(
            reader.1.lock().unwrap().len() as u64,
            4 + chunks,
            "{offset}+{length}"
        );
    }
    let mut out = Vec::new();
    assert_eq!(
        reason(
            s.engine
                .open_file_range(&object[..], 650, 8, &mut out, DOCS)
        ),
        Reason::InvalidInput
    );
    assert_eq!(
        reason(s.engine.open_file_range(&object[..], 0, 0, &mut out, DOCS)),
        Reason::InvalidInput
    );
}

#[test]
fn tampering_and_malformed_objects() {
    let s = setup("HMAC-SHA512", None);
    let input = data(4 * 64);
    let object = s.protect(&input, 64);
    let prefix_len = pqc_agility_core::files::prefix_len(&object[..8]).unwrap();

    // A modified third chunk: whole-file mode writes nothing; progressive mode writes only the two
    // verified chunks before it; a range that avoids the chunk still opens.
    let mut bad = object.clone();
    bad[prefix_len + 2 * 64 + 5] ^= 1;
    let mut out = Vec::new();
    assert_eq!(
        reason(
            s.engine
                .open_file(&bad[..], &mut out, DOCS, FileVerification::WholeFile)
        ),
        Reason::SignatureInvalid
    );
    assert!(out.is_empty());
    assert_eq!(
        reason(
            s.engine
                .open_file(&bad[..], &mut out, DOCS, FileVerification::Progressive)
        ),
        Reason::SignatureInvalid
    );
    assert_eq!(out, input[..128]);
    let mut part = Vec::new();
    s.engine
        .open_file_range(&bad[..], 0, 128, &mut part, DOCS)
        .unwrap();
    assert_eq!(part, input[..128]);

    // A modified signature fails before any chunk is read.
    let mut sig = object.clone();
    let n = sig.len();
    sig[n - 9] ^= 1;
    let mut out = Vec::new();
    assert!(
        s.engine
            .open_file(&sig[..], &mut out, DOCS, FileVerification::Progressive)
            .is_err()
    );
    assert!(out.is_empty());

    // Appended bytes, truncation, a wrong label, and a huge declared footer are rejected.
    // Bytes smuggled in between the last chunk and the footer: everything else still parses and
    // verifies, so only the exact object-length check catches them.
    let footer_len = u64::from_be_bytes(object[object.len() - 8..].try_into().unwrap()) as usize;
    let footer_at = object.len() - 8 - footer_len;
    let mut smuggled = object[..footer_at].to_vec();
    smuggled.extend_from_slice(b"hidden");
    smuggled.extend_from_slice(&object[footer_at..]);
    assert_eq!(
        reason(s.open(&smuggled, FileVerification::WholeFile)),
        Reason::ValueMalformed
    );
    let mut appended = object.clone();
    appended.extend_from_slice(b"x");
    assert!(s.open(&appended, FileVerification::WholeFile).is_err());
    assert!(
        s.open(&object[..object.len() - 1], FileVerification::WholeFile)
            .is_err()
    );
    let mut out = Vec::new();
    assert_eq!(
        reason(s.engine.open_file(
            &object[..],
            &mut out,
            "other-label",
            FileVerification::WholeFile
        )),
        Reason::BindingMismatch
    );
    let mut huge = object.clone();
    let n = huge.len();
    huge[n - 8..].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        reason(s.open(&huge, FileVerification::WholeFile)),
        Reason::ValueMalformed
    );
    assert_eq!(
        reason(s.open(b"PQCF", FileVerification::WholeFile)),
        Reason::ValueMalformed
    );
}

#[test]
fn rotation_and_revocation() {
    let s = setup("HMAC-SHA512", None);
    let old = s.protect(&data(100), 64);
    s.provision(2, "HMAC-SHA512", None);
    s.store.set_status(&b(1), KeyStatus::VerifyDecryptOnly);
    s.engine.resolver().invalidate(&b(1));
    let new = s
        .engine
        .protect_file(&data(100)[..], Vec::new(), DOCS, Some(ORG), Some(64))
        .unwrap();
    assert_eq!(new.binding.key_version, 2);
    assert_eq!(
        s.open(&old, FileVerification::WholeFile).unwrap(),
        data(100)
    );
    s.store.set_status(&b(1), KeyStatus::CompromisedRevoked);
    s.engine.resolver().invalidate(&b(1));
    assert_eq!(
        reason(s.open(&old, FileVerification::WholeFile)),
        Reason::KeyStatusNotUsable
    );
}

#[test]
fn mode_b_files() {
    let s = setup("ML-DSA-65", Some("ML-KEM-768"));
    let input = data(1000);
    let object = s.protect(&input, 256);
    assert_eq!(
        s.open(&object, FileVerification::Progressive).unwrap(),
        input
    );
}

struct Broken;
impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct Failing;
impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::ConnectionReset.into())
    }
}

#[test]
fn io_failures_and_invalid_options() {
    let s = setup("HMAC-SHA512", None);
    assert_eq!(
        reason(
            s.engine
                .protect_file(&b"abc"[..], Broken, DOCS, Some(ORG), Some(64))
        ),
        Reason::IoFailed
    );
    assert_eq!(
        reason(
            s.engine
                .protect_file(Failing, Vec::new(), DOCS, Some(ORG), Some(64))
        ),
        Reason::IoFailed
    );
    let object = s.protect(&data(10), 64);
    assert_eq!(
        reason(
            s.engine
                .open_file(&object[..], Broken, DOCS, FileVerification::WholeFile)
        ),
        Reason::IoFailed
    );
    for bad in [0, 15, 65 * 1024 * 1024] {
        assert!(
            s.engine
                .protect_file(&b"abc"[..], Vec::new(), DOCS, Some(ORG), Some(bad))
                .is_err(),
            "{bad}"
        );
    }
    assert_eq!(
        reason(
            s.engine
                .protect_file(&b"abc"[..], Vec::new(), "unknown", Some(ORG), None)
        ),
        Reason::KeyNotFound
    );
}
