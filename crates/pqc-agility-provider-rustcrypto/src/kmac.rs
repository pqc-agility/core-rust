//! KMAC256 (NIST SP 800-185, Section 4) on top of cSHAKE256.
//!
//! `KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)`

use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

const RATE: usize = 136;

/// The minimal big-endian bytes of `x` (at least one byte).
fn minimal_be(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    bytes.iter().skip(first).copied().collect()
}

/// `left_encode(x)`: the minimal big-endian bytes of `x`, preceded by their count.
fn left_encode(x: u64) -> Vec<u8> {
    let body = minimal_be(x);
    let mut out = vec![u8::try_from(body.len()).unwrap_or(8)];
    out.extend_from_slice(&body);
    out
}

/// `right_encode(x)`: the minimal big-endian bytes of `x`, followed by their count.
fn right_encode(x: u64) -> Vec<u8> {
    let mut out = minimal_be(x);
    out.push(u8::try_from(out.len()).unwrap_or(8));
    out
}

/// Length of `n` bytes in bits, or `None` if it does not fit in 64 bits.
fn bits(n: usize) -> Option<u64> {
    u64::try_from(n).ok()?.checked_mul(8)
}

/// Computes KMAC256 with an output of `out_len` bytes and customization string `s`.
/// Returns `None` only for inputs whose bit length does not fit in 64 bits.
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, s: &[u8]) -> Option<Vec<u8>> {
    let mut h = CShake256::new_with_function_name(b"KMAC", s);

    // bytepad(encode_string(K), 136)
    let mut padded = Zeroizing::new(left_encode(RATE as u64));
    padded.extend_from_slice(&left_encode(bits(key.len())?));
    padded.extend_from_slice(key);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    h.update(&padded);
    h.update(data);
    h.update(&right_encode(bits(out_len)?));

    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    Some(out)
}

/// SHAKE256 with an output of `out_len` bytes (cSHAKE256 with empty name and customization).
pub fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = CShake256::new_with_function_name(b"", b"");
    h.update(data);
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings_match_sp800_185() {
        assert_eq!(left_encode(0), [1, 0]);
        assert_eq!(left_encode(136), [1, 136]);
        assert_eq!(left_encode(256), [2, 1, 0]);
        assert_eq!(right_encode(512), [2, 0, 2]);
        assert_eq!(right_encode(0), [0, 1]);
    }
}
