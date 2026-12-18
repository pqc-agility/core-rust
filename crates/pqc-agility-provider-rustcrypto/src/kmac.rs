//! KMAC256 (NIST SP 800-185, Section 4) on top of cSHAKE256.
//!
//! `KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)`

use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

const RATE: usize = 136;

/// `left_encode(x)`: the minimal big-endian bytes of `x`, preceded by their count.
fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = vec![u8::try_from(8 - skip).unwrap_or(8)];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// `right_encode(x)`: the minimal big-endian bytes of `x`, followed by their count.
fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = bytes[skip..].to_vec();
    out.push(u8::try_from(8 - skip).unwrap_or(8));
    out
}

/// Computes KMAC256 with an output of `out_len` bytes and customization string `s`.
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, s: &[u8]) -> Vec<u8> {
    let mut h = CShake256::new_with_function_name(b"KMAC", s);

    // bytepad(encode_string(K), 136)
    let mut padded = Zeroizing::new(left_encode(RATE as u64));
    padded.extend_from_slice(&left_encode((key.len() as u64) * 8));
    padded.extend_from_slice(key);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    h.update(&padded);
    h.update(data);
    h.update(&right_encode((out_len as u64) * 8));

    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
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
    }
}
