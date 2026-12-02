//! Shared primitives for in-process deterministic byte encoders (`mmx`, `chainxor`):
//! O(1) badchar filtering, common trait, checked decoding errors, and static
//! analysis metrics (Shannon entropy, unique byte count, overhead) for lab study.

use serde::Serialize;
use thiserror::Error;

/// O(1) lookup table for forbidden output bytes (badchars).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BadCharSet {
    table: [bool; 256],
    count: usize,
}

impl BadCharSet {
    pub fn from_slice(badchars: &[u8]) -> Self {
        let mut table = [false; 256];
        let mut count = 0;
        for &byte in badchars {
            let slot = &mut table[usize::from(byte)];
            if !*slot {
                *slot = true;
                count += 1;
            }
        }
        Self { table, count }
    }

    #[inline]
    pub const fn contains(&self, byte: u8) -> bool {
        self.table[byte as usize]
    }

    #[inline]
    pub fn is_clean(&self, data: &[u8]) -> bool {
        data.iter().all(|&byte| !self.contains(byte))
    }

    pub fn occurrences(&self, data: &[u8]) -> usize {
        data.iter().filter(|&&byte| self.contains(byte)).count()
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Errors returned when validating or decoding an encoded byte buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum DecodeError {
    #[error("encoded buffer is shorter than the {expected}-byte header (got {actual} bytes)")]
    TruncatedHeader { expected: usize, actual: usize },
    #[error("header declares seed 0, which is invalid for xorshift64*")]
    ZeroSeed,
    #[error("unsupported chainxor format version {found} (this build reads v2)")]
    UnsupportedVersion { found: u64 },
    #[error("encoded payload length {len} is not a multiple of block size {block_len}")]
    UnalignedPayload { len: usize, block_len: usize },
    #[error(
        "inconsistent lengths: real_len={real_len}, padded_len={padded_len}, payload_len={payload_len}"
    )]
    InvalidLength {
        real_len: u64,
        padded_len: u64,
        payload_len: usize,
    },
}

/// Common interface implemented by the deterministic in-process byte encoders.
pub trait ByteEncoder {
    fn name(&self) -> &'static str;
    fn key_bytes(&self) -> [u8; 8];
    fn encode(&self, input: &[u8]) -> Vec<u8>;
    fn decode_with_len(&self, encoded: &[u8], real_len: usize) -> Result<Vec<u8>, DecodeError>;
}

/// Rounds `real_len` up to the nearest multiple of `block_len` without overflow.
#[inline]
pub const fn padded_len(real_len: usize, block_len: usize) -> Option<usize> {
    real_len.checked_next_multiple_of(block_len)
}

/// Shannon entropy in bits per byte (`0.0..=8.0`). Returns `0.0` for empty input.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &byte in data {
        freq[usize::from(byte)] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for count in freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    // Avoid `-0.0` when all bytes are identical.
    if entropy == 0.0 {
        0.0
    } else {
        entropy
    }
}

/// Static analysis summary comparing a raw input buffer and its encoded output.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EncodingMetrics {
    pub encoder: &'static str,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub overhead_bytes: usize,
    pub input_entropy: f64,
    pub output_entropy: f64,
    pub unique_bytes_in: usize,
    pub unique_bytes_out: usize,
    pub badchar_count: usize,
}

pub fn measure(
    encoder: &'static str,
    input: &[u8],
    output: &[u8],
    badchars: &BadCharSet,
) -> EncodingMetrics {
    EncodingMetrics {
        encoder,
        input_bytes: input.len(),
        output_bytes: output.len(),
        overhead_bytes: output.len().saturating_sub(input.len()),
        input_entropy: round4(shannon_entropy(input)),
        output_entropy: round4(shannon_entropy(output)),
        unique_bytes_in: unique_bytes(input),
        unique_bytes_out: unique_bytes(output),
        badchar_count: badchars.occurrences(output),
    }
}

fn unique_bytes(data: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut count = 0;
    for &byte in data {
        let slot = &mut seen[usize::from(byte)];
        if !*slot {
            *slot = true;
            count += 1;
        }
    }
    count
}

pub fn round4(value: f64) -> f64 {
    (value * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badchar_set_deduplicates_and_checks_in_constant_time() {
        let set = BadCharSet::from_slice(&[0x00, 0x0a, 0x00, 0xff]);
        assert_eq!(set.len(), 3);
        assert!(!set.is_empty());
        assert!(set.contains(0x00) && set.contains(0x0a) && set.contains(0xff));
        assert!(!set.contains(0x41));
        assert!(set.is_clean(b"ABC"));
        assert!(!set.is_clean(b"A\x00C"));
        assert_eq!(set.occurrences(b"\x00A\x0aB\x00"), 3);
        assert!(BadCharSet::from_slice(&[]).is_empty());
    }

    #[test]
    fn shannon_entropy_matches_known_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 64]), 0.0);
        let two_symbols: Vec<u8> = (0..128).map(|i| (i % 2) as u8).collect();
        assert!((shannon_entropy(&two_symbols) - 1.0).abs() < 1e-12);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn padded_len_guards_against_overflow() {
        assert_eq!(padded_len(0, 8), Some(0));
        assert_eq!(padded_len(1, 8), Some(8));
        assert_eq!(padded_len(8, 8), Some(8));
        assert_eq!(padded_len(9, 8), Some(16));
        assert_eq!(padded_len(usize::MAX, 8), None);
    }

    #[test]
    fn measure_reports_overhead_entropy_and_badchars() {
        let input = [0x00u8; 16];
        let output: Vec<u8> = (1..=24).collect();
        let bad = BadCharSet::from_slice(&[0x00]);
        let m = measure("test", &input, &output, &bad);
        assert_eq!(m.input_bytes, 16);
        assert_eq!(m.output_bytes, 24);
        assert_eq!(m.overhead_bytes, 8);
        assert_eq!(m.input_entropy, 0.0);
        assert!(m.output_entropy > 4.5);
        assert_eq!(m.unique_bytes_in, 1);
        assert_eq!(m.unique_bytes_out, 24);
        assert_eq!(m.badchar_count, 0);
    }
}
