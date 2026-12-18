//! `FILE:v1` object layout (Blueprint Section 9.4).
//!
//! ```text
//! "PQCF" || uint32_be(header_length) || header || E_0 || … || E_n || footer || uint64_be(footer_length)
//! ```
//!
//! Chunks are encrypted by the caller; this module builds the header, per-chunk hashes, the
//! signed input, the footer, and the object framing.

use sha2::{Digest, Sha512};

use crate::encoding::{Field, canonical};
use crate::error::Error;
use crate::ids::validate_key_label;

/// Format marker at the start of every `FILE:v1` object.
pub const MAGIC: &[u8; 4] = b"PQCF";

/// `FILE_HEADER:v1` fields.
#[derive(Debug, Clone, Copy)]
pub struct FileHeader<'a> {
    /// File identifier (UUIDv7 or UUIDv8).
    pub file_id: &'a str,
    /// Tenant identifier; `None` for application-scope keys.
    pub org_id: Option<&'a str>,
    /// Key label.
    pub key_label: &'a str,
    /// Key version.
    pub key_version: u32,
    /// Registry `algorithm_name` of the cipher (a cross-check only; the metadata store is authoritative).
    pub encryption_algorithm: &'a str,
    /// Registry `algorithm_name` of the signature or MAC (a cross-check only).
    pub ds_algorithm: &'a str,
    /// Ciphertext bytes per chunk (the last chunk may be shorter).
    pub chunk_size: u32,
    /// Random base IV or nonce.
    pub base_iv: &'a [u8],
    /// KEM ciphertext (Mode B only).
    pub kem_ciphertext: Option<&'a [u8]>,
}

impl FileHeader<'_> {
    /// Encodes the header bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_key_label(self.key_label)?;
        if self.chunk_size == 0 {
            return Err(Error::OutOfRange("chunk_size"));
        }
        canonical(&[
            Field::Utf8("FILE_HEADER:v1"),
            Field::Uuid(self.file_id),
            Field::opt_uuid(self.org_id),
            Field::Utf8(self.key_label),
            Field::U32(self.key_version),
            Field::Utf8(self.encryption_algorithm),
            Field::Utf8(self.ds_algorithm),
            Field::U32(self.chunk_size),
            Field::Bytes(self.base_iv),
            Field::opt_bytes(self.kem_ciphertext),
        ])
    }
}

/// `h_i = SHA-512(FILE_CHUNK:v1, file_id, chunk_index, is_final_chunk, E_i)`.
pub fn chunk_hash(
    file_id: &str,
    chunk_index: u64,
    is_final: bool,
    chunk_ciphertext: &[u8],
) -> Result<[u8; 64], Error> {
    let input = canonical(&[
        Field::Utf8("FILE_CHUNK:v1"),
        Field::Uuid(file_id),
        Field::U64(chunk_index),
        Field::Bytes(&[u8::from(is_final)]),
        Field::Bytes(chunk_ciphertext),
    ])?;
    Ok(Sha512::digest(input).into())
}

/// The `FILE:v1` input signed or MACed into `file_ds`.
pub fn signed_input(
    file_id: &str,
    header_bytes: &[u8],
    chunk_hashes: &[[u8; 64]],
    total_plaintext_length: u64,
) -> Result<Vec<u8>, Error> {
    let header_hash = Sha512::digest(header_bytes);
    let mut all = Sha512::new();
    for h in chunk_hashes {
        all.update(h);
    }
    canonical(&[
        Field::Utf8("FILE:v1"),
        Field::Uuid(file_id),
        Field::Bytes(&header_hash),
        Field::U64(chunk_hashes.len() as u64),
        Field::U64(total_plaintext_length),
        Field::Bytes(&all.finalize()),
    ])
}

/// Encodes the footer: `FILE_FOOTER:v1`, chunk count, total plaintext length, chunk hashes, `file_ds`.
pub fn footer(
    chunk_hashes: &[[u8; 64]],
    total_plaintext_length: u64,
    file_ds: &[u8],
) -> Result<Vec<u8>, Error> {
    let count = chunk_hashes.len() as u64;
    let mut fields = vec![
        Field::Utf8("FILE_FOOTER:v1"),
        Field::U64(count),
        Field::U64(total_plaintext_length),
    ];
    fields.extend(chunk_hashes.iter().map(|h| Field::Bytes(h)));
    fields.push(Field::Bytes(file_ds));
    canonical(&fields)
}

/// Frames a complete object from its header, encrypted chunks, and footer.
pub fn assemble(
    header_bytes: &[u8],
    chunks: &[&[u8]],
    footer_bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let header_len =
        u32::try_from(header_bytes.len()).map_err(|_| Error::FieldTooLong(header_bytes.len()))?;
    let body: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(4 + 4 + header_bytes.len() + body + footer_bytes.len() + 8);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(header_bytes);
    for c in chunks {
        out.extend_from_slice(c);
    }
    out.extend_from_slice(footer_bytes);
    out.extend_from_slice(&(footer_bytes.len() as u64).to_be_bytes());
    Ok(out)
}
