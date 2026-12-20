//! Identifier rules (Blueprint Sections 8.1 and 9.1).
//!
//! * UUIDs are accepted in the 36-character hyphenated form in either case and emitted in
//!   lowercase (RFC 9562); every other textual form is rejected.
//! * `key_label` values are lowercase ASCII identifiers, because they enter signed inputs.
//! * `record_pk` values have one canonical string form per key column.

use crate::error::Error;

const HYPHENS: [usize; 4] = [8, 13, 18, 23];

fn is_uuid_shape(s: &str, lowercase_only: bool) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if HYPHENS.contains(&i) {
                *c == b'-'
            } else if lowercase_only {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Returns `true` if `s` is a UUID in canonical lowercase 36-character form.
pub fn is_canonical_uuid(s: &str) -> bool {
    is_uuid_shape(s, true)
}

/// Formats a UUIDv7 (RFC 9562) from a Unix millisecond timestamp and 10 random bytes, without a
/// counter (test vectors). Identifiers are generated with [`process_generator`].
pub fn uuid_v7(unix_ms: u64, random: &[u8; 10]) -> String {
    let [_, _, m0, m1, m2, m3, m4, m5] = unix_ms.to_be_bytes();
    let [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9] = *random;
    format_uuid(&[
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        0x70 | (r0 & 0x0f),
        r1,
        0x80 | (r2 & 0x3f),
        r3,
        r4,
        r5,
        r6,
        r7,
        r8,
        r9,
    ])
}

/// Normalizes a UUID received at an input boundary: accepts either case, returns lowercase.
pub fn normalize_uuid(input: &str) -> Result<String, Error> {
    if is_uuid_shape(input, false) {
        Ok(input.to_ascii_lowercase())
    } else {
        Err(Error::InvalidUuid(input.to_owned()))
    }
}

/// Validates a `key_label` against `^[a-z0-9][a-z0-9._:-]*$`, at most 200 bytes.
pub fn validate_key_label(label: &str) -> Result<(), Error> {
    let mut chars = label.bytes();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_digit() || c.is_ascii_lowercase());
    let rest_ok = chars.all(|c| {
        c.is_ascii_digit() || c.is_ascii_lowercase() || matches!(c, b'.' | b'_' | b':' | b'-')
    });
    if first_ok && rest_ok && label.len() <= crate::limits::MAX_KEY_LABEL {
        Ok(())
    } else {
        Err(Error::InvalidKeyLabel(label.chars().take(64).collect()))
    }
}

/// One primary-key column value, before canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkColumn<'a> {
    /// A UUID key column (either case accepted).
    Uuid(&'a str),
    /// An integer key column, given as its decimal text (leading zeros allowed on input).
    Integer(&'a str),
    /// Any other key column, used as-is.
    Text(&'a str),
}

/// Returns the canonical string of each key column, in declared key-column order.
pub fn record_pk_parts(columns: &[PkColumn<'_>]) -> Result<Vec<String>, Error> {
    columns
        .iter()
        .map(|c| match c {
            PkColumn::Uuid(v) => normalize_uuid(v),
            PkColumn::Integer(v) => v
                .parse::<i128>()
                .map(|n| n.to_string())
                .map_err(|_| Error::InvalidRecordPk((*v).to_owned())),
            PkColumn::Text(v) => Ok((*v).to_owned()),
        })
        .collect()
}

/// Returns the value stored in `crypto_envelopes.record_pk` (Section 10): the single part for a
/// one-column key, or a JSON array of the parts without whitespace for a composite key.
pub fn sidecar_record_pk(parts: &[String]) -> String {
    if let [single] = parts {
        return single.clone();
    }
    let mut out = String::from("[");
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for ch in p.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

// ----------------------------------------------------------------------------- UUIDv7 generator

/// Bits of the monotonic counter of [`UuidV7Generator`]: the 12-bit `rand_a` field followed by
/// the leading 14 bits of `rand_b` (RFC 9562 Section 6.2, Method 1).
pub const COUNTER_BITS: u32 = 26;
/// Counter values are below 2^26.
const COUNTER_LIMIT: u32 = 0x0400_0000;
/// A new millisecond starts the counter at a random value below 2^25, which leaves at least
/// 2^25 (about 33 million) increments before overflow.
const COUNTER_START_MASK: u32 = 0x01FF_FFFF;
/// The largest 48-bit Unix millisecond timestamp.
const MAX_UNIX_MS: u64 = 0xFFFF_FFFF_FFFF;
/// Random bytes drawn from the provider at a time.
const RANDOM_BUFFER: usize = 4096;

fn format_uuid(b: &[u8; 16]) -> String {
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or_default();
    format!(
        "{}-{}-{}-{}-{}",
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32)
    )
}

/// Formats a UUIDv7 with the counter layout of [`UuidV7Generator`]: 48-bit Unix milliseconds,
/// version 7, the counter's upper 12 bits (`rand_a`), the variant, the counter's lower 14 bits,
/// and 48 random bits (conformance suite `identifiers-v1.json`, `uuid_v7_layout`). `None` if the
/// timestamp exceeds 48 bits or the counter 26 bits.
pub fn uuid_v7_with_counter(unix_ms: u64, counter: u32, random: &[u8; 6]) -> Option<String> {
    if unix_ms > MAX_UNIX_MS || counter >= COUNTER_LIMIT {
        return None;
    }
    let [_, _, m0, m1, m2, m3, m4, m5] = unix_ms.to_be_bytes();
    let [_, _, a0, a1] = counter.checked_shr(14)?.to_be_bytes();
    let [_, _, l0, l1] = (counter & 0x3fff).to_be_bytes();
    let [r0, r1, r2, r3, r4, r5] = *random;
    Some(format_uuid(&[
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        0x70 | (a0 & 0x0f),
        a1,
        0x80 | (l0 & 0x3f),
        l1,
        r0,
        r1,
        r2,
        r3,
        r4,
        r5,
    ]))
}

#[derive(Debug)]
struct GeneratorState {
    last_ms: u64,
    counter: u32,
    random: Vec<u8>,
    position: usize,
}

impl GeneratorState {
    /// Takes `N` random bytes, refilling the buffer from `fill` when it runs out.
    fn take<const N: usize>(&mut self, fill: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<[u8; N]> {
        let end = self.position.checked_add(N)?;
        if end > self.random.len() {
            self.random.resize(RANDOM_BUFFER, 0);
            if !fill(&mut self.random) {
                self.random.clear();
                self.position = 0;
                return None;
            }
            self.position = 0;
        }
        let end = self.position.checked_add(N)?;
        let out: [u8; N] = self.random.get(self.position..end)?.try_into().ok()?;
        self.position = end;
        Some(out)
    }

    fn random_start(&mut self, fill: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<u32> {
        Some(u32::from_be_bytes(self.take::<4>(fill)?) & COUNTER_START_MASK)
    }
}

/// Monotonic UUIDv7 generator (Blueprint Section 8.1; RFC 9562 Section 6.2, Method 1, with a
/// 26-bit counter). Every identifier is greater than the previous one from the same generator:
/// a new millisecond restarts the counter at a random value below 2^25; within a millisecond the
/// counter increments; on overflow the timestamp advances one millisecond ahead of the clock; a
/// clock that moves backwards keeps the last timestamp. The 48 random bits of every identifier
/// come from a CSPRNG, drawn in batches. Use [`process_generator`] so that all callers in a
/// process share one state.
#[derive(Debug)]
pub struct UuidV7Generator {
    state: std::sync::Mutex<GeneratorState>,
}

impl Default for UuidV7Generator {
    fn default() -> Self {
        Self::new()
    }
}

impl UuidV7Generator {
    /// A generator with empty state.
    pub const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(GeneratorState {
                last_ms: 0,
                counter: 0,
                random: Vec::new(),
                position: 0,
            }),
        }
    }

    /// The next identifier for the clock reading `now_ms`. `fill` writes CSPRNG output into the
    /// buffer it is given and returns `false` on failure. `None` if randomness is unavailable or
    /// the timestamp would exceed 48 bits.
    pub fn next(&self, now_ms: u64, fill: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<String> {
        // A poisoned lock only means another thread panicked while holding it; the state is
        // still a valid timestamp and counter.
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The state changes only once an identifier has been formed, so a failure (randomness
        // unavailable, timestamp beyond 48 bits) leaves it untouched.
        let (ms, counter) = if now_ms > st.last_ms {
            (now_ms, st.random_start(fill)?)
        } else {
            match st.counter.checked_add(1).filter(|c| *c < COUNTER_LIMIT) {
                Some(c) => (st.last_ms, c),
                None => (st.last_ms.checked_add(1)?, st.random_start(fill)?),
            }
        };
        let random = st.take::<6>(fill)?;
        let id = uuid_v7_with_counter(ms, counter, &random)?;
        st.last_ms = ms;
        st.counter = counter;
        Some(id)
    }
}

static PROCESS_GENERATOR: UuidV7Generator = UuidV7Generator::new();

/// The process-wide generator shared by the library's components.
pub fn process_generator() -> &'static UuidV7Generator {
    &PROCESS_GENERATOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_normalization() {
        assert_eq!(
            normalize_uuid("0190F1A2-7B3C-7D4E-8F50-123456789ABC").unwrap(),
            "0190f1a2-7b3c-7d4e-8f50-123456789abc"
        );
        assert!(normalize_uuid("{0190f1a2-7b3c-7d4e-8f50-123456789abc}").is_err());
    }

    #[test]
    fn composite_sidecar_form_escapes_json() {
        let parts = vec!["1001".to_owned(), "a\"b".to_owned()];
        assert_eq!(sidecar_record_pk(&parts), r#"["1001","a\"b"]"#);
    }

    #[test]
    fn uuid_v7_counter_layout() {
        let ms = 0x0190_f1a2_7b3c;
        let z = [0u8; 6];
        let id = |c: u32| uuid_v7_with_counter(ms, c, &z).unwrap();
        assert_eq!(id(0), "0190f1a2-7b3c-7000-8000-000000000000");
        assert_eq!(id(1), "0190f1a2-7b3c-7000-8001-000000000000");
        assert_eq!(id(0x3fff), "0190f1a2-7b3c-7000-bfff-000000000000");
        assert_eq!(id(0x4000), "0190f1a2-7b3c-7001-8000-000000000000");
        assert_eq!(id(0x3ff_ffff), "0190f1a2-7b3c-7fff-bfff-000000000000");
        assert!(uuid_v7_with_counter(ms, 0x400_0000, &z).is_none());
        assert!(uuid_v7_with_counter(0x1_0000_0000_0000, 0, &z).is_none());
        assert_eq!(
            uuid_v7_with_counter(ms, 0, &[0xff; 6]).unwrap(),
            "0190f1a2-7b3c-7000-8000-ffffffffffff"
        );
        assert!(is_canonical_uuid(&id(0x123_4567)));
    }

    /// Deterministic "randomness" for the generator tests.
    fn counting_fill() -> impl FnMut(&mut [u8]) -> bool {
        let mut n: u8 = 0;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                *b = n;
                n = n.wrapping_add(37);
            }
            true
        }
    }

    #[test]
    fn generator_is_monotonic() {
        let g = UuidV7Generator::new();
        let mut fill = counting_fill();
        let mut last = String::new();
        // Many identifiers in one millisecond, a clock that moves backwards, then a later one.
        for now in std::iter::repeat_n(1_000u64, 10_000)
            .chain(std::iter::repeat_n(900, 100))
            .chain(std::iter::once(2_000))
        {
            let id = g.next(now, &mut fill).unwrap();
            assert!(id > last, "{id} after {last}");
            assert!(is_canonical_uuid(&id));
            last = id;
        }
        assert!(last.starts_with("00000000-07d0-7"), "{last}");
    }

    #[test]
    fn generator_overflow_and_failures() {
        let g = UuidV7Generator::new();
        let mut fill = counting_fill();
        let first = g.next(5_000, &mut fill).unwrap();
        g.state.lock().unwrap().counter = COUNTER_LIMIT - 1;
        let next = g.next(5_000, &mut fill).unwrap();
        // The counter overflowed: the timestamp moved one millisecond ahead of the clock.
        assert!(next > first);
        assert!(next.starts_with("00000000-1389-7"), "{next}");
        assert_eq!(g.state.lock().unwrap().last_ms, 5_001);
        // Randomness unavailable: no identifier.
        let fresh = UuidV7Generator::new();
        assert!(fresh.next(1, &mut |_: &mut [u8]| false).is_none());
        // A timestamp beyond 48 bits.
        assert!(fresh.next(MAX_UNIX_MS + 1, &mut counting_fill()).is_none());
        // The random part comes from the buffer, refilled as needed.
        let mut calls = 0;
        let mut counted = |buf: &mut [u8]| {
            calls += 1;
            buf.fill(0xab);
            true
        };
        for i in 0..2_000u64 {
            fresh.next(10 + i, &mut counted).unwrap();
        }
        assert!((2..10).contains(&calls), "{calls} refills");
    }
}
