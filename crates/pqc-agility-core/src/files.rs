//! `FILE:v1` objects in the sans-I/O core (Blueprint Section 9.4): constant-memory sealing, and
//! opening with verification before any plaintext is released.
//!
//! Object layout: `"PQCF" || uint32_be(header_length) || header || E_0 || … || E_n || footer ||
//! uint64_be(footer_length)`. The caller moves bytes; the core never performs I/O.
//!
//! * **Sealing** ([`FileSealer`]): write [`FileSealer::prefix`], then each chunk returned by
//!   [`FileSealer::seal_chunk`] (every chunk but the last exactly `chunk_size` bytes), then the
//!   suffix from [`FileSealer::finish`]. Memory use is constant apart from 64 bytes per chunk hash.
//! * **Progressive opening** ([`FileOpener`]): read the prefix and the footer first; the file
//!   signature is verified over the chunk-hash list before anything else—including Mode B
//!   decapsulation—and each chunk's plaintext is released only after its own hash matches. Ranged
//!   reads fetch and verify only the chunks they cover ([`FileOpener::chunks_for_range`],
//!   [`FileOpener::chunk_location`]).
//! * **Whole-file verification** ([`FileStreamVerifier`]): for sources that can only be read
//!   front to back, one pass recomputes every chunk hash and verifies the signature at the end,
//!   releasing no plaintext; decryption is a second pass through [`FileOpener`].
//!
//! Chunk `i` is encrypted with `AES-256-CTR` at its own counter offset (base IV plus the chunk's
//! 16-byte block offset), so chunks can be processed in parallel and the concatenated chunks equal
//! the one-shot encryption of the whole file. `XCHACHA20` files need a block-counter parameter the
//! provider port does not yet offer and are rejected.

use std::borrow::Borrow;

use zeroize::Zeroizing;

use crate::provider::KeyHandle;

use crate::crypto_core::{
    Binding, CoreResult, CryptoCore, CryptoError, DataKey, EncryptionMode, Reason,
    ResolvedFieldKeys, fail, kem_ciphertext_len,
};
use crate::file_format::{self, FileHeader, MAGIC};
use crate::ids::is_canonical_uuid;

/// Largest accepted `chunk_size` (64 MiB), bounding the memory of a single chunk.
pub const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;
const BLOCK: u32 = 16;

fn malformed() -> CryptoError {
    CryptoError::new(Reason::ValueMalformed)
}

fn check_chunk_size(chunk_size: u32) -> CoreResult<()> {
    if chunk_size == 0 || !chunk_size.is_multiple_of(BLOCK) || chunk_size > MAX_CHUNK_SIZE {
        return fail(Reason::InvalidInput);
    }
    Ok(())
}

/// The IV of chunk `index`: the base IV plus the chunk's block offset, as a 128-bit big-endian counter.
fn chunk_iv(base_iv: &[u8], index: u64, chunk_size: u32) -> CoreResult<Vec<u8>> {
    let base: [u8; 16] = base_iv.try_into().map_err(|_| malformed())?;
    let blocks = index
        .checked_mul(u64::from(chunk_size / BLOCK))
        .ok_or_else(malformed)?;
    Ok(u128::from_be_bytes(base)
        .wrapping_add(u128::from(blocks))
        .to_be_bytes()
        .to_vec())
}

/// Splits a canonical encoding into its fields.
fn decode_fields(mut bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (len, rest) = bytes.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        let (field, rest) = rest.split_at_checked(len)?;
        out.push(field);
        bytes = rest;
    }
    Some(out)
}

fn utf8(b: &[u8]) -> CoreResult<String> {
    String::from_utf8(b.to_vec()).map_err(|_| malformed())
}

fn be_u32(b: &[u8]) -> CoreResult<u32> {
    Ok(u32::from_be_bytes(b.try_into().map_err(|_| malformed())?))
}

fn be_u64(b: &[u8]) -> CoreResult<u64> {
    Ok(u64::from_be_bytes(b.try_into().map_err(|_| malformed())?))
}

/// The decoded `FILE_HEADER:v1`. Its algorithm names are a cross-check only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFileHeader {
    /// File identifier.
    pub file_id: String,
    /// Key binding (`org_id`, `key_label`, `key_version`).
    pub binding: Binding,
    /// Encryption algorithm named in the header.
    pub encryption_algorithm: String,
    /// Signature or MAC algorithm named in the header.
    pub ds_algorithm: String,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Base IV.
    pub base_iv: Vec<u8>,
    /// KEM ciphertext (Mode B).
    pub kem_ciphertext: Option<Vec<u8>>,
    header_bytes: Vec<u8>,
}

/// Number of bytes of the object prefix (`"PQCF" || uint32_be(header_length) || header`), from
/// its first 8 bytes.
pub fn prefix_len(first_8_bytes: &[u8]) -> CoreResult<usize> {
    let (magic, rest) = first_8_bytes
        .split_first_chunk::<4>()
        .ok_or_else(malformed)?;
    if magic != MAGIC {
        return fail(Reason::ValueMalformed);
    }
    let len =
        usize::try_from(be_u32(rest.get(..4).ok_or_else(malformed)?)?).map_err(|_| malformed())?;
    len.checked_add(8).ok_or_else(malformed)
}

/// Number of footer bytes (without the trailing length), from the object's last 8 bytes.
pub fn footer_len(last_8_bytes: &[u8]) -> CoreResult<u64> {
    be_u64(last_8_bytes)
}

/// Decodes the object prefix (`"PQCF" || uint32_be(header_length) || header`).
pub fn parse_prefix(prefix: &[u8]) -> CoreResult<ParsedFileHeader> {
    if prefix.len() != prefix_len(prefix.get(..8).ok_or_else(malformed)?)? {
        return fail(Reason::ValueMalformed);
    }
    let header_bytes = prefix.get(8..).ok_or_else(malformed)?;
    let f = decode_fields(header_bytes).ok_or_else(malformed)?;
    let [
        tag,
        file_id,
        org_id,
        label,
        version,
        enc,
        ds,
        chunk_size,
        base_iv,
        kem,
    ] = f.as_slice()
    else {
        return fail(Reason::ValueMalformed);
    };
    if *tag != b"FILE_HEADER:v1" {
        return fail(Reason::ValueMalformed);
    }
    let file_id = utf8(file_id)?;
    let org_id = if org_id.is_empty() {
        None
    } else {
        Some(utf8(org_id)?)
    };
    if !is_canonical_uuid(&file_id) || org_id.as_deref().is_some_and(|o| !is_canonical_uuid(o)) {
        return fail(Reason::ValueMalformed);
    }
    let chunk_size = be_u32(chunk_size)?;
    check_chunk_size(chunk_size)?;
    Ok(ParsedFileHeader {
        file_id,
        binding: Binding {
            org_id,
            key_label: utf8(label)?,
            key_version: be_u32(version)?,
        },
        encryption_algorithm: utf8(enc)?,
        ds_algorithm: utf8(ds)?,
        chunk_size,
        base_iv: base_iv.to_vec(),
        kem_ciphertext: if kem.is_empty() {
            None
        } else {
            Some(kem.to_vec())
        },
        header_bytes: header_bytes.to_vec(),
    })
}

struct ParsedFooter {
    chunk_hashes: Vec<[u8; 64]>,
    plaintext_length: u64,
    signature: Vec<u8>,
}

fn parse_footer(footer: &[u8]) -> CoreResult<ParsedFooter> {
    let f = decode_fields(footer).ok_or_else(malformed)?;
    let [tag, count, total, rest @ ..] = f.as_slice() else {
        return fail(Reason::ValueMalformed);
    };
    let (signature, hashes) = rest.split_last().ok_or_else(malformed)?;
    if *tag != b"FILE_FOOTER:v1" || u64::try_from(hashes.len()).ok() != Some(be_u64(count)?) {
        return fail(Reason::ValueMalformed);
    }
    let chunk_hashes = hashes
        .iter()
        .map(|h| <[u8; 64]>::try_from(*h).map_err(|_| malformed()))
        .collect::<CoreResult<Vec<_>>>()?;
    Ok(ParsedFooter {
        chunk_hashes,
        plaintext_length: be_u64(total)?,
        signature: signature.to_vec(),
    })
}

/// Length of the final chunk implied by the counts, or an error if they are inconsistent.
fn final_chunk_len(chunk_count: u64, chunk_size: u32, total: u64) -> CoreResult<u64> {
    let full = chunk_count.checked_sub(1).ok_or_else(malformed)?;
    let before_final = full
        .checked_mul(u64::from(chunk_size))
        .ok_or_else(malformed)?;
    let last = total.checked_sub(before_final).ok_or_else(malformed)?;
    // A final chunk is non-empty unless it is the only one (the empty file).
    if last > u64::from(chunk_size) || (last == 0 && chunk_count > 1) {
        return fail(Reason::ValueMalformed);
    }
    Ok(last)
}

/// The sealed object's trailing bytes and identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFile {
    /// `footer || uint64_be(footer_length)`: write after the last chunk.
    pub suffix: Vec<u8>,
    /// File identifier.
    pub file_id: String,
    /// Key binding.
    pub binding: Binding,
    /// `file_ds`, which may also be stored in a database column.
    pub file_signature: Vec<u8>,
    /// Number of chunks.
    pub chunk_count: u64,
    /// Plaintext length.
    pub plaintext_length: u64,
}

/// The data key of a file: the key set's symmetric key (Modes A and C), or a key derived for this
/// file from a KEM (Mode B). Held this way so the sealer and opener borrow nothing and can be
/// kept between calls (the C ABI's sans-I/O form).
enum FileKey {
    Keys,
    Derived(KeyHandle),
}

impl FileKey {
    fn from_data_key(d: DataKey<'_>) -> Self {
        match d {
            DataKey::Borrowed(_) => FileKey::Keys,
            DataKey::Owned(h) => FileKey::Derived(h),
        }
    }

    fn get<'s>(&'s self, keys: &'s ResolvedFieldKeys) -> CoreResult<DataKey<'s>> {
        match (self, &keys.encryption.mode) {
            (FileKey::Derived(h), _) => Ok(DataKey::Borrowed(h)),
            (FileKey::Keys, EncryptionMode::Symmetric(h)) => Ok(DataKey::Borrowed(h)),
            (FileKey::Keys, EncryptionMode::Kem { .. }) => fail(Reason::AlgorithmMismatch),
        }
    }
}

/// Constant-memory sealing of one file. `K` is how the key set is held: a reference, or an
/// `Arc` when the sealer outlives the call that created it.
pub struct FileSealer<K: Borrow<ResolvedFieldKeys>> {
    core: CryptoCore,
    keys: K,
    data_key: FileKey,
    file_id: String,
    header_bytes: Vec<u8>,
    chunk_size: u32,
    base_iv: Vec<u8>,
    hashes: Vec<[u8; 64]>,
    total: u64,
    sealed_final: bool,
}

impl<K: Borrow<ResolvedFieldKeys>> FileSealer<K> {
    /// `"PQCF" || uint32_be(header_length) || header`: the first bytes of the object.
    pub fn prefix(&self) -> CoreResult<Vec<u8>> {
        let len = u32::try_from(self.header_bytes.len()).map_err(|_| malformed())?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.header_bytes);
        Ok(out)
    }

    /// The chunk size this file uses.
    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Encrypts the next chunk. Every chunk except the final one must be exactly `chunk_size`
    /// bytes; the final one holds the remainder (and is empty only for an empty file).
    pub fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> CoreResult<Vec<u8>> {
        let len = u64::try_from(plaintext.len()).map_err(|_| malformed())?;
        let size = u64::from(self.chunk_size);
        let index = u64::try_from(self.hashes.len()).map_err(|_| malformed())?;
        let valid = if is_final {
            len <= size && (len > 0 || index == 0)
        } else {
            len == size
        };
        if self.sealed_final || !valid {
            return fail(Reason::InvalidInput);
        }
        let iv = chunk_iv(&self.base_iv, index, self.chunk_size)?;
        let keys = self.keys.borrow();
        let ciphertext = self.core.encrypt_with(
            &keys.encryption.cipher,
            &self.data_key.get(keys)?,
            &iv,
            plaintext,
        )?;
        self.hashes.push(file_format::chunk_hash(
            &self.file_id,
            index,
            is_final,
            &ciphertext,
        )?);
        self.total = self.total.checked_add(len).ok_or_else(malformed)?;
        self.sealed_final = is_final;
        Ok(ciphertext)
    }

    /// Signs or MACs the file and returns the object's trailing bytes. An empty file needs no
    /// call to [`FileSealer::seal_chunk`].
    pub fn finish(mut self) -> CoreResult<SealedFile> {
        if self.hashes.is_empty() {
            self.seal_chunk(&[], true)?;
        }
        if !self.sealed_final {
            return fail(Reason::InvalidInput);
        }
        let input =
            file_format::signed_input(&self.file_id, &self.header_bytes, &self.hashes, self.total)?;
        let signature = self
            .core
            .authenticate(&self.keys.borrow().authentication, &input)?;
        let footer = file_format::footer(&self.hashes, self.total, &signature)?;
        let mut suffix = footer.clone();
        suffix.extend_from_slice(
            &u64::try_from(footer.len())
                .map_err(|_| malformed())?
                .to_be_bytes(),
        );
        Ok(SealedFile {
            suffix,
            file_id: self.file_id,
            binding: self.keys.borrow().encryption.binding.clone(),
            file_signature: signature,
            chunk_count: u64::try_from(self.hashes.len()).map_err(|_| malformed())?,
            plaintext_length: self.total,
        })
    }
}

/// A verified file, ready to release chunk plaintext (progressive and ranged reads).
pub struct FileOpener<K: Borrow<ResolvedFieldKeys>> {
    core: CryptoCore,
    keys: K,
    data_key: FileKey,
    header: ParsedFileHeader,
    hashes: Vec<[u8; 64]>,
    total: u64,
    final_len: u64,
}

impl<K: Borrow<ResolvedFieldKeys>> FileOpener<K> {
    /// File identifier.
    pub fn file_id(&self) -> &str {
        &self.header.file_id
    }

    /// Key binding.
    pub fn binding(&self) -> &Binding {
        &self.header.binding
    }

    /// Number of chunks.
    pub fn chunk_count(&self) -> u64 {
        u64::try_from(self.hashes.len()).unwrap_or(u64::MAX)
    }

    /// Plaintext bytes per chunk.
    pub fn chunk_size(&self) -> u32 {
        self.header.chunk_size
    }

    /// Plaintext (and ciphertext) length of the file.
    pub fn plaintext_length(&self) -> u64 {
        self.total
    }

    fn chunk_len(&self, index: u64) -> CoreResult<u64> {
        let last = self.chunk_count().checked_sub(1).ok_or_else(malformed)?;
        match index.cmp(&last) {
            std::cmp::Ordering::Less => Ok(u64::from(self.header.chunk_size)),
            std::cmp::Ordering::Equal => Ok(self.final_len),
            std::cmp::Ordering::Greater => fail(Reason::InvalidInput),
        }
    }

    /// Byte offset and length of chunk `index` within the object, for a ranged read.
    pub fn chunk_location(&self, index: u64) -> CoreResult<(u64, u64)> {
        let len = self.chunk_len(index)?;
        let prefix = u64::try_from(self.header.header_bytes.len())
            .ok()
            .and_then(|h| h.checked_add(8))
            .ok_or_else(malformed)?;
        let offset = index
            .checked_mul(u64::from(self.header.chunk_size))
            .and_then(|o| o.checked_add(prefix))
            .ok_or_else(malformed)?;
        Ok((offset, len))
    }

    /// The first and last chunk (inclusive) covering `length` plaintext bytes from `offset`.
    pub fn chunks_for_range(&self, offset: u64, length: u64) -> CoreResult<(u64, u64)> {
        let end = offset.checked_add(length).ok_or_else(malformed)?;
        if length == 0 || end > self.total {
            return fail(Reason::InvalidInput);
        }
        let size = u64::from(self.header.chunk_size);
        let last_byte = end.checked_sub(1).ok_or_else(malformed)?;
        let first = offset.checked_div(size).ok_or_else(malformed)?;
        let last = last_byte.checked_div(size).ok_or_else(malformed)?;
        Ok((first, last))
    }

    /// Verifies chunk `index` against its hash in the signed footer, releasing nothing.
    pub fn verify_chunk(&self, index: u64, ciphertext: &[u8]) -> CoreResult<()> {
        if u64::try_from(ciphertext.len()).ok() != Some(self.chunk_len(index)?) {
            return fail(Reason::ValueMalformed);
        }
        let is_final = index.checked_add(1) == Some(self.chunk_count());
        let expected = self
            .hashes
            .get(usize::try_from(index).map_err(|_| malformed())?)
            .ok_or_else(malformed)?;
        if file_format::chunk_hash(&self.header.file_id, index, is_final, ciphertext)? != *expected
        {
            return fail(Reason::SignatureInvalid);
        }
        Ok(())
    }

    /// Verifies chunk `index` against its hash in the signed footer, then decrypts it.
    pub fn open_chunk(&self, index: u64, ciphertext: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        self.verify_chunk(index, ciphertext)?;
        let iv = chunk_iv(&self.header.base_iv, index, self.header.chunk_size)?;
        let keys = self.keys.borrow();
        self.core.decrypt_with(
            &keys.encryption.cipher,
            &self.data_key.get(keys)?,
            &iv,
            ciphertext,
        )
    }
}

/// Whole-file verification in one front-to-back pass, releasing no plaintext.
pub struct FileStreamVerifier<K: Borrow<ResolvedFieldKeys>> {
    core: CryptoCore,
    keys: K,
    header: ParsedFileHeader,
    hashes: Vec<[u8; 64]>,
    total: u64,
    saw_final: bool,
}

impl<K: Borrow<ResolvedFieldKeys>> FileStreamVerifier<K> {
    /// Plaintext bytes per chunk (the caller splits the body accordingly).
    pub fn chunk_size(&self) -> u32 {
        self.header.chunk_size
    }

    /// Absorbs the next chunk's ciphertext.
    pub fn update(&mut self, ciphertext: &[u8], is_final: bool) -> CoreResult<()> {
        let len = u64::try_from(ciphertext.len()).map_err(|_| malformed())?;
        let size = u64::from(self.header.chunk_size);
        if self.saw_final || (!is_final && len != size) || len > size {
            return fail(Reason::ValueMalformed);
        }
        let index = u64::try_from(self.hashes.len()).map_err(|_| malformed())?;
        self.hashes.push(file_format::chunk_hash(
            &self.header.file_id,
            index,
            is_final,
            ciphertext,
        )?);
        self.total = self.total.checked_add(len).ok_or_else(malformed)?;
        self.saw_final = is_final;
        Ok(())
    }

    /// Compares the recomputed hashes with the footer and verifies the file signature.
    pub fn finish(self, footer: &[u8]) -> CoreResult<()> {
        let parsed = parse_footer(footer)?;
        if !self.saw_final
            || parsed.chunk_hashes != self.hashes
            || parsed.plaintext_length != self.total
        {
            return fail(Reason::SignatureInvalid);
        }
        let input = file_format::signed_input(
            &self.header.file_id,
            &self.header.header_bytes,
            &self.hashes,
            self.total,
        )?;
        self.core.verify(
            &self.keys.borrow().authentication,
            &input,
            &parsed.signature,
        )
    }
}

// Debug output shows identifiers and counts only, never key material.
impl<K: Borrow<ResolvedFieldKeys>> std::fmt::Debug for FileSealer<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSealer")
            .field("file_id", &self.file_id)
            .field("chunks", &self.hashes.len())
            .finish_non_exhaustive()
    }
}

impl<K: Borrow<ResolvedFieldKeys>> std::fmt::Debug for FileOpener<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileOpener")
            .field("file_id", &self.header.file_id)
            .field("chunks", &self.hashes.len())
            .finish_non_exhaustive()
    }
}

impl<K: Borrow<ResolvedFieldKeys>> std::fmt::Debug for FileStreamVerifier<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStreamVerifier")
            .field("file_id", &self.header.file_id)
            .finish_non_exhaustive()
    }
}

impl CryptoCore {
    /// Starts sealing a file under the given keys (`AES-256-CTR`).
    pub fn seal_file<K: Borrow<ResolvedFieldKeys>>(
        &self,
        holder: K,
        file_id: &str,
        chunk_size: u32,
    ) -> CoreResult<FileSealer<K>> {
        let keys = holder.borrow();
        check_keys(keys, true)?;
        check_chunk_size(chunk_size)?;
        if keys.encryption.cipher != "AES-256-CTR" {
            return fail(Reason::AlgorithmMismatch);
        }
        let (kem_ciphertext, data_key) = self.data_key_for_write(&keys.encryption)?;
        let base_iv = self.random(&data_key, 16)?;
        let b = &keys.encryption.binding;
        let header_bytes = FileHeader {
            file_id,
            org_id: b.org_id.as_deref(),
            key_label: &b.key_label,
            key_version: b.key_version,
            encryption_algorithm: &keys.encryption.cipher,
            ds_algorithm: &keys.authentication.algorithm,
            chunk_size,
            base_iv: &base_iv,
            kem_ciphertext: kem_ciphertext.as_deref(),
        }
        .encode()?;
        let data_key = FileKey::from_data_key(data_key);
        Ok(FileSealer {
            core: self.clone(),
            keys: holder,
            data_key,
            file_id: file_id.to_owned(),
            header_bytes,
            chunk_size,
            base_iv,
            hashes: Vec::new(),
            total: 0,
            sealed_final: false,
        })
    }

    /// Opens a file progressively: verifies the file signature over the footer's chunk-hash list
    /// before anything else (including Mode B decapsulation). `footer` excludes the trailing length.
    pub fn open_file<K: Borrow<ResolvedFieldKeys>>(
        &self,
        holder: K,
        prefix: &[u8],
        footer: &[u8],
    ) -> CoreResult<FileOpener<K>> {
        let keys = holder.borrow();
        let header = parse_prefix(prefix)?;
        check_header(keys, &header)?;
        let parsed = parse_footer(footer)?;
        let chunk_count = u64::try_from(parsed.chunk_hashes.len()).map_err(|_| malformed())?;
        let final_len = final_chunk_len(chunk_count, header.chunk_size, parsed.plaintext_length)?;
        let input = file_format::signed_input(
            &header.file_id,
            &header.header_bytes,
            &parsed.chunk_hashes,
            parsed.plaintext_length,
        )?;
        self.verify(&keys.authentication, &input, &parsed.signature)?;
        let data_key = FileKey::from_data_key(
            self.data_key_for_read(&keys.encryption, header.kem_ciphertext.as_deref())?,
        );
        Ok(FileOpener {
            core: self.clone(),
            keys: holder,
            data_key,
            header,
            hashes: parsed.chunk_hashes,
            total: parsed.plaintext_length,
            final_len,
        })
    }

    /// Starts whole-file verification of a front-to-back stream.
    pub fn verify_file_stream<K: Borrow<ResolvedFieldKeys>>(
        &self,
        holder: K,
        prefix: &[u8],
    ) -> CoreResult<FileStreamVerifier<K>> {
        let header = parse_prefix(prefix)?;
        check_header(holder.borrow(), &header)?;
        Ok(FileStreamVerifier {
            core: self.clone(),
            keys: holder,
            header,
            hashes: Vec::new(),
            total: 0,
            saw_final: false,
        })
    }
}

fn check_keys(keys: &ResolvedFieldKeys, write: bool) -> CoreResult<()> {
    if keys.encryption.binding != keys.authentication.binding {
        return fail(Reason::BindingMismatch);
    }
    let usable = |s: crate::crypto_core::KeyStatus| {
        use crate::crypto_core::KeyStatus::{Active, VerifyDecryptOnly};
        if write {
            s == Active
        } else {
            matches!(s, Active | VerifyDecryptOnly)
        }
    };
    if !usable(keys.encryption.status) || !usable(keys.authentication.status) {
        return fail(Reason::KeyStatusNotUsable);
    }
    Ok(())
}

/// The header's binding and algorithms must match the resolved keys (the header is a cross-check).
fn check_header(keys: &ResolvedFieldKeys, header: &ParsedFileHeader) -> CoreResult<()> {
    check_keys(keys, false)?;
    if header.binding != keys.encryption.binding {
        return fail(Reason::BindingMismatch);
    }
    if header.encryption_algorithm != keys.encryption.cipher
        || header.ds_algorithm != keys.authentication.algorithm
        || header.encryption_algorithm != "AES-256-CTR"
        || header.base_iv.len() != 16
    {
        return fail(Reason::AlgorithmMismatch);
    }
    let expected_kem = match &keys.encryption.mode {
        EncryptionMode::Symmetric(_) => None,
        EncryptionMode::Kem { algorithm, .. } => Some(kem_ciphertext_len(algorithm)?),
    };
    if header.kem_ciphertext.as_ref().map(Vec::len) != expected_kem {
        return fail(Reason::ValueMalformed);
    }
    Ok(())
}
