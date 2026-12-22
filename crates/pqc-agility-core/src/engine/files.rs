//! Engine file operations (Blueprint Section 9.4): blocking streams in and out, constant memory.
//!
//! * [`Engine::protect_file`] reads a plaintext stream and writes a `FILE:v1` object, holding at
//!   most two chunks in memory.
//! * [`Engine::open_file`] reads an object through a [`RangeReader`], verifies the file signature
//!   over the footer's chunk-hash list before anything else, and writes plaintext:
//!   [`FileVerification::WholeFile`] verifies every chunk before writing any plaintext;
//!   [`FileVerification::Progressive`] writes each chunk once its own hash verifies (playback,
//!   large downloads), so a failure part-way leaves only verified chunks written and the caller
//!   discards the output.
//! * [`Engine::open_file_range`] fetches and verifies only the chunks a plaintext range covers.
//!
//! Objects are immutable (a new `file_id` per write), so the two passes of whole-file mode read the
//! same bytes; every chunk is checked again against the signed hash list in the second pass.

use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::Engine;
use crate::async_ports::block_on;
use crate::crypto_core::{Binding, CoreResult, CryptoError, Reason, ResolvedFieldKeys, fail};
use crate::files::{FileOpener, MAX_CHUNK_SIZE, footer_len, parse_prefix, prefix_len};

/// Default plaintext bytes per chunk (1 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
/// Largest accepted object prefix (`"PQCF"`, length, header).
const MAX_PREFIX_BYTES: u64 = 64 * 1024;
/// Largest accepted footer (64 bytes per chunk plus the signature): about 500,000 chunks.
pub const MAX_FOOTER_BYTES: u64 = 32 * 1024 * 1024;

/// Random access to a stored object (object storage ranged `GET`, a file, memory).
pub trait RangeReader {
    /// Object size in bytes.
    fn size(&self) -> std::io::Result<u64>;
    /// Reads exactly `length` bytes at `offset`.
    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>>;
}

impl RangeReader for [u8] {
    fn size(&self) -> std::io::Result<u64> {
        u64::try_from(self.len()).map_err(|_| ErrorKind::InvalidInput.into())
    }

    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        let start =
            usize::try_from(offset).map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
        let len =
            usize::try_from(length).map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
        let end = start.checked_add(len).ok_or(ErrorKind::InvalidInput)?;
        self.get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| ErrorKind::UnexpectedEof.into())
    }
}

/// A [`RangeReader`] over any seekable stream (a local file, a `Cursor`).
#[derive(Debug)]
pub struct SeekableReader<R>(Mutex<R>);

impl<R: Read + Seek> SeekableReader<R> {
    /// Wraps a seekable stream.
    pub fn new(inner: R) -> Self {
        Self(Mutex::new(inner))
    }
}

impl<R: Read + Seek> RangeReader for SeekableReader<R> {
    fn size(&self) -> std::io::Result<u64> {
        let mut r = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        r.seek(SeekFrom::End(0))
    }

    fn read_at(&self, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        let len =
            usize::try_from(length).map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
        let mut r = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        r.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// How [`Engine::open_file`] releases plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVerification {
    /// Verify every chunk first; write plaintext only if the whole file verifies.
    WholeFile,
    /// Write each chunk as soon as it verifies.
    Progressive,
}

/// Result of [`Engine::protect_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProtection {
    /// File identifier (UUIDv7).
    pub file_id: String,
    /// Key binding.
    pub binding: Binding,
    /// `file_ds` (may also be stored in a database column).
    pub file_signature: Vec<u8>,
    /// Number of chunks.
    pub chunk_count: u64,
    /// Plaintext bytes read.
    pub plaintext_length: u64,
    /// Object bytes written.
    pub object_length: u64,
}

/// Result of [`Engine::open_file`] and [`Engine::open_file_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOpened {
    /// File identifier.
    pub file_id: String,
    /// Key binding.
    pub binding: Binding,
    /// Plaintext length of the whole file.
    pub plaintext_length: u64,
    /// Plaintext bytes written.
    pub bytes_written: u64,
}

fn io(_: std::io::Error) -> CryptoError {
    CryptoError::new(Reason::IoFailed)
}

/// Reads until `buf` is full or the stream ends; returns the bytes read.
fn fill(input: &mut impl Read, buf: &mut [u8]) -> CoreResult<usize> {
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..) {
        if rest.is_empty() {
            break;
        }
        match input.read(rest) {
            Ok(0) => break,
            Ok(k) => n = n.checked_add(k).ok_or(CryptoError::new(Reason::IoFailed))?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
    Ok(n)
}

/// A located, not yet verified object.
struct Located {
    keys: Arc<ResolvedFieldKeys>,
    prefix: Vec<u8>,
    footer: Vec<u8>,
    size: u64,
}

impl Engine {
    fn new_file_id(&self) -> CoreResult<String> {
        self.inner.new_uuid_v7()
    }

    /// Encrypts and signs a stream into a `FILE:v1` object under the current version of
    /// `key_label`. `chunk_size` defaults to [`DEFAULT_CHUNK_SIZE`] (a multiple of 16, at most
    /// 64 MiB).
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use std::fs::File;
    /// # use std::io::{BufReader, BufWriter};
    /// # fn example(engine: &Engine, org_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let protection = engine.protect_file(
    ///     BufReader::new(File::open("contract.pdf")?),
    ///     BufWriter::new(File::create("contract.pdf.pqca")?),
    ///     "documents", // key label
    ///     Some(org_id),
    ///     None, // 1 MiB chunks
    /// )?;
    /// println!("{} chunks, file {}", protection.chunk_count, protection.file_id);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Files](https://pqcagility.dev/docs/guides/files/).
    pub fn protect_file<R: Read, W: Write>(
        &self,
        mut input: R,
        mut output: W,
        key_label: &str,
        org_id: Option<&str>,
        chunk_size: Option<u32>,
    ) -> CoreResult<FileProtection> {
        let result = (|| {
            let size = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
            if size == 0 || size > MAX_CHUNK_SIZE {
                return fail(Reason::InvalidInput);
            }
            let binding = block_on(self.inner.current(org_id, key_label))?;
            let keys = block_on(self.inner.resolver.resolve(&binding))?;
            let file_id = self.new_file_id()?;
            let mut sealer = self.inner.core.seal_file(&*keys, &file_id, size)?;
            let mut written: u64 = 0;
            let mut emit = |bytes: &[u8]| -> CoreResult<()> {
                output.write_all(bytes).map_err(io)?;
                written = written
                    .checked_add(
                        u64::try_from(bytes.len())
                            .map_err(|_| CryptoError::new(Reason::IoFailed))?,
                    )
                    .ok_or(CryptoError::new(Reason::IoFailed))?;
                Ok(())
            };
            emit(&sealer.prefix()?)?;
            let len = usize::try_from(size).map_err(|_| CryptoError::new(Reason::InvalidInput))?;
            let (mut cur, mut next) = (
                Zeroizing::new(vec![0u8; len]),
                Zeroizing::new(vec![0u8; len]),
            );
            let mut n = fill(&mut input, &mut cur)?;
            loop {
                if n < len {
                    let last = cur.get(..n).ok_or(CryptoError::new(Reason::InvalidInput))?;
                    emit(&sealer.seal_chunk(last, true)?)?;
                    break;
                }
                // One chunk of lookahead tells whether the current chunk is the final one.
                let m = fill(&mut input, &mut next)?;
                if m == 0 {
                    emit(&sealer.seal_chunk(&cur, true)?)?;
                    break;
                }
                emit(&sealer.seal_chunk(&cur, false)?)?;
                std::mem::swap(&mut cur, &mut next);
                n = m;
            }
            let sealed = sealer.finish()?;
            emit(&sealed.suffix)?;
            output.flush().map_err(io)?;
            Ok(FileProtection {
                file_id: sealed.file_id,
                binding: sealed.binding,
                file_signature: sealed.file_signature,
                chunk_count: sealed.chunk_count,
                plaintext_length: sealed.plaintext_length,
                object_length: written,
            })
        })();
        self.inner.note("protect_file", result)
    }

    /// Reads the prefix and footer (bounded sizes) and resolves the keys the header names. The
    /// header's key label must equal `key_label`.
    fn locate<R: RangeReader + ?Sized>(&self, reader: &R, key_label: &str) -> CoreResult<Located> {
        let malformed = || CryptoError::new(Reason::ValueMalformed);
        let size = reader.size().map_err(io)?;
        if size < 16 {
            return fail(Reason::ValueMalformed);
        }
        let plen = u64::try_from(prefix_len(&reader.read_at(0, 8).map_err(io)?)?)
            .map_err(|_| malformed())?;
        let tail = size.checked_sub(8).ok_or_else(malformed)?;
        if plen > MAX_PREFIX_BYTES || plen > tail {
            return fail(Reason::ValueMalformed);
        }
        let prefix = reader.read_at(0, plen).map_err(io)?;
        let header = parse_prefix(&prefix)?;
        if header.binding.key_label != key_label {
            return fail(Reason::BindingMismatch);
        }
        let flen = footer_len(&reader.read_at(tail, 8).map_err(io)?)?;
        let footer_at = tail.checked_sub(flen).ok_or_else(malformed)?;
        if flen > MAX_FOOTER_BYTES || footer_at < plen {
            return fail(Reason::ValueMalformed);
        }
        let footer = reader.read_at(footer_at, flen).map_err(io)?;
        let keys = block_on(self.inner.resolver.resolve_for_open(&header.binding))?;
        Ok(Located {
            keys,
            prefix,
            footer,
            size,
        })
    }

    /// The object must consist of exactly the prefix, the chunks, and the footer.
    fn check_object_length<K: std::borrow::Borrow<crate::crypto_core::ResolvedFieldKeys>>(
        opener: &FileOpener<K>,
        loc: &Located,
    ) -> CoreResult<()> {
        let expected = u64::try_from(loc.prefix.len())
            .ok()
            .and_then(|p| p.checked_add(opener.plaintext_length()))
            .and_then(|x| x.checked_add(u64::try_from(loc.footer.len()).ok()?))
            .and_then(|x| x.checked_add(8));
        if expected != Some(loc.size) {
            return fail(Reason::ValueMalformed);
        }
        Ok(())
    }

    /// Verifies and decrypts a `FILE:v1` object protected under `key_label`.
    ///
    /// # Example
    ///
    /// ```
    /// # use pqc_agility_core::engine::Engine;
    /// # use pqc_agility_core::engine::{FileVerification, SeekableReader};
    /// # use std::fs::File;
    /// # use std::io::BufReader;
    /// # fn example(engine: &Engine) -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = SeekableReader::new(BufReader::new(File::open("contract.pdf.pqca")?));
    /// // Every chunk verifies before any plaintext is written.
    /// let mut document = Vec::new();
    /// engine.open_file(&reader, &mut document, "documents", FileVerification::WholeFile)?;
    /// // Or read 100 bytes from offset 1,500,000: only the chunks that hold them are read.
    /// let mut part = Vec::new();
    /// engine.open_file_range(&reader, 1_500_000, 100, &mut part, "documents")?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The complete program: [Files](https://pqcagility.dev/docs/guides/files/).
    pub fn open_file<R: RangeReader + ?Sized, W: Write>(
        &self,
        reader: &R,
        mut output: W,
        key_label: &str,
        mode: FileVerification,
    ) -> CoreResult<FileOpened> {
        let result = (|| {
            let loc = self.locate(reader, key_label)?;
            let opener = self
                .inner
                .core
                .open_file(&*loc.keys, &loc.prefix, &loc.footer)?;
            Self::check_object_length(&opener, &loc)?;
            let chunk = |i: u64| -> CoreResult<Vec<u8>> {
                let (offset, len) = opener.chunk_location(i)?;
                reader.read_at(offset, len).map_err(io)
            };
            if mode == FileVerification::WholeFile {
                for i in 0..opener.chunk_count() {
                    opener.verify_chunk(i, &chunk(i)?)?;
                }
            }
            let mut written: u64 = 0;
            for i in 0..opener.chunk_count() {
                let plaintext = opener.open_chunk(i, &chunk(i)?)?;
                output.write_all(&plaintext).map_err(io)?;
                written =
                    written.saturating_add(u64::try_from(plaintext.len()).unwrap_or(u64::MAX));
            }
            output.flush().map_err(io)?;
            Ok(FileOpened {
                file_id: opener.file_id().to_owned(),
                binding: opener.binding().clone(),
                plaintext_length: opener.plaintext_length(),
                bytes_written: written,
            })
        })();
        self.inner.note("open_file", result)
    }

    /// Verifies and decrypts `length` plaintext bytes from `offset`, reading only the chunks that
    /// cover them (plus the prefix and footer).
    pub fn open_file_range<R: RangeReader + ?Sized, W: Write>(
        &self,
        reader: &R,
        offset: u64,
        length: u64,
        mut output: W,
        key_label: &str,
    ) -> CoreResult<FileOpened> {
        let result = (|| {
            let loc = self.locate(reader, key_label)?;
            let opener = self
                .inner
                .core
                .open_file(&*loc.keys, &loc.prefix, &loc.footer)?;
            Self::check_object_length(&opener, &loc)?;
            let (first, last) = opener.chunks_for_range(offset, length)?;
            let size = u64::from(opener.chunk_size());
            let end = offset
                .checked_add(length)
                .ok_or(CryptoError::new(Reason::InvalidInput))?;
            let mut written: u64 = 0;
            for i in first..=last {
                let (at, len) = opener.chunk_location(i)?;
                let plaintext = opener.open_chunk(i, &reader.read_at(at, len).map_err(io)?)?;
                let chunk_start = i
                    .checked_mul(size)
                    .ok_or(CryptoError::new(Reason::InvalidInput))?;
                let from = offset.saturating_sub(chunk_start);
                let to = end
                    .saturating_sub(chunk_start)
                    .min(u64::try_from(plaintext.len()).unwrap_or(0));
                let (from, to) = (
                    usize::try_from(from).map_err(|_| CryptoError::new(Reason::InvalidInput))?,
                    usize::try_from(to).map_err(|_| CryptoError::new(Reason::InvalidInput))?,
                );
                let part = plaintext
                    .get(from..to)
                    .ok_or(CryptoError::new(Reason::InvalidInput))?;
                output.write_all(part).map_err(io)?;
                written = written.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
            }
            output.flush().map_err(io)?;
            Ok(FileOpened {
                file_id: opener.file_id().to_owned(),
                binding: opener.binding().clone(),
                plaintext_length: opener.plaintext_length(),
                bytes_written: written,
            })
        })();
        self.inner.note("open_file_range", result)
    }
}
