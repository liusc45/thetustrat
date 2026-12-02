// ChainXor v2: one seed per chunk, so the badchar search cost no longer depends on the
// payload length. v1 searched a single seed for the whole payload, whose success chance
// ((256-k)/256)^n collapses with n; that cap is gone.
//
// Format (all little-endian):
//   bytes 0..8   : real_len XOR master_seed (u64)
//   bytes 8..16  : FORMAT_VERSION XOR master_seed (u64)
//   bytes 16..24 : master_seed (u64, never 0)
//   then, per chunk of CHUNK_LEN bytes of the padded payload:
//     chunk_seed (u32, never 0) followed by the encoded chunk bytes
//   padded_len = real_len rounded up to BLOCK_LEN with 0x90 padding; the chunk count is
//   ceil(padded_len / CHUNK_LEN). Every seed is chosen so that its own bytes and the whole
//   serialized blob stay free of badchars, header and seed table included.
//
// Per chunk: xorshift64* seeded with chunk_seed, eight keystream bytes per PRNG output,
// and one byte of ciphertext feedback: c_i = p_i ^ key[i % 8] ^ c_{i-1}, with
// c_-1 = chunk_seed as u8. Corrupting one ciphertext byte changes exactly two plaintext
// bytes of that chunk; the other chunks are independent. This is obfuscation for the lab,
// not confidentiality: the seeds travel inside the blob by design.

use std::num::{NonZeroU32, NonZeroU64};

use thiserror::Error;

use crate::encoder::{self, BadCharSet, ByteEncoder, DecodeError};

pub const BLOCK_LEN: usize = 8;
pub const CHUNK_LEN: usize = 256;
pub const HEADER_LEN: usize = 24;
pub const PADDING_BYTE: u8 = 0x90;
pub const FORMAT_VERSION: u64 = 2;
const MAX_SEED_SEARCH: u64 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ChainXorError {
    #[error("empty input")]
    EmptyInput,
    #[error("seed must be non-zero (xorshift64* has a fixed point at 0)")]
    ZeroSeed,
    #[error("the master seed cannot produce a badchar-free header; choose another seed")]
    HeaderBadChars,
    #[error("no seed avoids all badchars within {MAX_SEED_SEARCH} attempts")]
    NoSeedFound,
    #[error("chunk {chunk} needs more than {MAX_SEED_SEARCH} seeds to avoid the badchars")]
    UnsatisfiableChunk { chunk: usize },
}

/// An encoder already planned for one input: the seed search happened at construction,
/// so `encode` is infallible and deterministic. Encoding a different input is a bug the
/// decoder rejects loudly (its declared `real_len` would not match).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainXorEncoder {
    master_seed: NonZeroU64,
    real_len: usize,
    chunk_seeds: Vec<NonZeroU32>,
}

impl ChainXorEncoder {
    pub fn for_badchars(shellcode: &[u8], badchars: &[u8]) -> Result<Self, ChainXorError> {
        if shellcode.is_empty() {
            return Err(ChainXorError::EmptyInput);
        }
        let bad = BadCharSet::from_slice(badchars);
        let mut candidates = XorShift64Star::new(1);
        for _ in 0..MAX_SEED_SEARCH {
            let Some(master) = NonZeroU64::new(candidates.next()) else {
                continue;
            };
            match Self::plan(shellcode, &bad, master) {
                Ok(encoder) => return Ok(encoder),
                Err(ChainXorError::HeaderBadChars) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ChainXorError::NoSeedFound)
    }

    /// `--seed`: an exact master seed. Chunk seeds are still searched (that is what keeps
    /// the blob clean), but an impossible header is reported instead of silently changed.
    pub fn with_master_seed(
        shellcode: &[u8],
        badchars: &[u8],
        master_seed: u64,
    ) -> Result<Self, ChainXorError> {
        if shellcode.is_empty() {
            return Err(ChainXorError::EmptyInput);
        }
        let master = NonZeroU64::new(master_seed).ok_or(ChainXorError::ZeroSeed)?;
        Self::plan(shellcode, &BadCharSet::from_slice(badchars), master)
    }

    pub const fn master_seed(&self) -> NonZeroU64 {
        self.master_seed
    }

    fn plan(
        shellcode: &[u8],
        bad: &BadCharSet,
        master_seed: NonZeroU64,
    ) -> Result<Self, ChainXorError> {
        let seed = master_seed.get();
        let real_len = shellcode.len() as u64;
        for value in [seed, real_len ^ seed, FORMAT_VERSION ^ seed] {
            if !bad.is_clean(&value.to_le_bytes()) {
                return Err(ChainXorError::HeaderBadChars);
            }
        }
        let padded = pad(shellcode);
        let mut candidates = XorShift64Star::new(seed);
        let mut chunk_seeds = Vec::with_capacity(padded.len().div_ceil(CHUNK_LEN));
        for (index, chunk) in padded.chunks(CHUNK_LEN).enumerate() {
            let mut found = None;
            for _ in 0..MAX_SEED_SEARCH {
                let Some(candidate) = NonZeroU32::new(candidates.next() as u32) else {
                    continue;
                };
                if !bad.is_clean(&candidate.get().to_le_bytes()) {
                    continue;
                }
                if chunk_bytes(chunk, candidate.get(), |cipher| !bad.contains(cipher)) {
                    found = Some(candidate);
                    break;
                }
            }
            chunk_seeds.push(found.ok_or(ChainXorError::UnsatisfiableChunk { chunk: index })?);
        }
        Ok(Self {
            master_seed,
            real_len: shellcode.len(),
            chunk_seeds,
        })
    }

    pub fn encode(&self, shellcode: &[u8]) -> Vec<u8> {
        // A hard contract, not a debug_assert: in release a different length would produce
        // a blob that decodes to silently truncated data. Reusing the encoder with other
        // bytes of the same length is fine (the seeds stay valid), and the build re-checks
        // the badchars of whatever it emits.
        assert_eq!(
            shellcode.len(),
            self.real_len,
            "ChainXorEncoder is planned for one input length; plan a new one with \
             for_badchars/with_master_seed instead of reusing it"
        );
        let seed = self.master_seed.get();
        let padded = pad(shellcode);
        let mut out = Vec::with_capacity(HEADER_LEN + self.chunk_seeds.len() * 4 + padded.len());
        out.extend_from_slice(&(self.real_len as u64 ^ seed).to_le_bytes());
        out.extend_from_slice(&(FORMAT_VERSION ^ seed).to_le_bytes());
        out.extend_from_slice(&seed.to_le_bytes());
        for (chunk, chunk_seed) in padded.chunks(CHUNK_LEN).zip(&self.chunk_seeds) {
            out.extend_from_slice(&chunk_seed.get().to_le_bytes());
            chunk_bytes(chunk, chunk_seed.get(), |cipher| {
                out.push(cipher);
                true
            });
        }
        out
    }

    pub fn decode(output: &[u8]) -> Result<Vec<u8>, DecodeError> {
        if output.len() < HEADER_LEN {
            return Err(DecodeError::TruncatedHeader {
                expected: HEADER_LEN,
                actual: output.len(),
            });
        }
        let seed = read_u64(output, 16);
        if seed == 0 {
            return Err(DecodeError::ZeroSeed);
        }
        let version = read_u64(output, 8) ^ seed;
        if version != FORMAT_VERSION {
            return Err(DecodeError::UnsupportedVersion { found: version });
        }
        let real_len = read_u64(output, 0) ^ seed;
        // An empty payload is not an artifact: the encoders refuse it, so does decode.
        if real_len == 0 {
            return Err(DecodeError::InvalidLength {
                real_len,
                padded_len: 0,
                payload_len: output.len(),
            });
        }
        let real = usize::try_from(real_len).unwrap_or(usize::MAX);
        let padded = encoder::padded_len(real, BLOCK_LEN);
        let chunks = padded.map(|p| p.div_ceil(CHUNK_LEN));
        let expected = chunks
            .and_then(|c| c.checked_mul(4))
            .and_then(|table| padded.and_then(|p| p.checked_add(table)))
            .and_then(|body| body.checked_add(HEADER_LEN));
        if expected != Some(output.len()) || real > output.len() {
            return Err(DecodeError::InvalidLength {
                real_len,
                padded_len: padded.unwrap_or(0) as u64,
                payload_len: output.len(),
            });
        }
        let padded = padded.expect("length checked above");
        let mut decoded = Vec::with_capacity(padded);
        let mut at = HEADER_LEN;
        for index in 0..chunks.expect("length checked above") {
            let chunk_seed = read_u32(output, at);
            at += 4;
            if chunk_seed == 0 {
                return Err(DecodeError::ZeroSeed);
            }
            let len = (padded - index * CHUNK_LEN).min(CHUNK_LEN);
            let chunk = &output[at..at + len];
            at += len;
            let mut prng = XorShift64Star::new(u64::from(chunk_seed));
            let mut prev = chunk_seed as u8;
            let mut key = 0_u64;
            for (i, &cipher) in chunk.iter().enumerate() {
                if i % BLOCK_LEN == 0 {
                    key = prng.next();
                }
                decoded.push(cipher ^ (key >> (8 * (i % BLOCK_LEN))) as u8 ^ prev);
                prev = cipher;
            }
        }
        decoded.truncate(real);
        Ok(decoded)
    }
}

impl ByteEncoder for ChainXorEncoder {
    fn name(&self) -> &'static str {
        "chainxor"
    }

    fn key_bytes(&self) -> [u8; 8] {
        self.master_seed.get().to_le_bytes()
    }

    fn encode(&self, input: &[u8]) -> Vec<u8> {
        ChainXorEncoder::encode(self, input)
    }

    fn decode_with_len(&self, encoded: &[u8], real_len: usize) -> Result<Vec<u8>, DecodeError> {
        let decoded = ChainXorEncoder::decode(encoded)?;
        if decoded.len() != real_len {
            return Err(DecodeError::InvalidLength {
                real_len: real_len as u64,
                padded_len: encoded.len().saturating_sub(HEADER_LEN) as u64,
                payload_len: encoded.len(),
            });
        }
        Ok(decoded)
    }
}

/// Drives the per-chunk recurrence; `sink` returns false to stop early (badchar found).
/// One place for the format: encoding and the seed search share it.
fn chunk_bytes(chunk: &[u8], seed: u32, mut sink: impl FnMut(u8) -> bool) -> bool {
    let mut prng = XorShift64Star::new(u64::from(seed));
    let mut prev = seed as u8;
    let mut key = 0_u64;
    for (index, &plain) in chunk.iter().enumerate() {
        if index % BLOCK_LEN == 0 {
            key = prng.next();
        }
        let cipher = plain ^ (key >> (8 * (index % BLOCK_LEN))) as u8 ^ prev;
        prev = cipher;
        if !sink(cipher) {
            return false;
        }
    }
    true
}

fn pad(shellcode: &[u8]) -> Vec<u8> {
    let mut padded = shellcode.to_vec();
    padded.resize(padded_len(shellcode.len()), PADDING_BYTE);
    padded
}

const fn padded_len(real_len: usize) -> usize {
    match encoder::padded_len(real_len, BLOCK_LEN) {
        Some(len) => len,
        None => panic!("input length overflows block alignment"),
    }
}

fn read_u64(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("8-byte slice"))
}

fn read_u32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("4-byte slice"))
}

struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_MASTER: u64 = 0x0101_0101_0101_0101;
    // Produced by an independent Python model of the format spec, not by this Rust code,
    // and reproduced by templates/cpp/chainxor_decoder.cpp in the differential test.
    const GOLDEN_BLOB_HEX: &str =
        "0201010101010101030101010101010101010101010101017b43de29d3854924a22c5f90";

    fn varied(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 37 + 11) % 256) as u8).collect()
    }

    #[test]
    fn golden_vector_matches_the_independent_model() {
        let encoder =
            ChainXorEncoder::with_master_seed(&[0x41, 0x42, 0x43], &[0x00], GOLDEN_MASTER).unwrap();
        let blob = encoder.encode(&[0x41, 0x42, 0x43]);
        assert_eq!(hex(&blob), GOLDEN_BLOB_HEX);
        assert_eq!(
            ChainXorEncoder::decode(&blob).unwrap(),
            vec![0x41, 0x42, 0x43]
        );
        assert!(!blob.contains(&0x00));
    }

    #[test]
    fn round_trip_across_chunk_boundaries() {
        for len in (1..=40).chain([255, 256, 257, 511, 512, 1024, 4096]) {
            let input = varied(len);
            let blob = ChainXorEncoder::for_badchars(&input, &[0x00])
                .unwrap()
                .encode(&input);
            assert_eq!(ChainXorEncoder::decode(&blob).unwrap(), input, "len {len}");
            assert!(!blob.contains(&0x00), "len {len}");
        }
    }

    #[test]
    fn large_inputs_with_several_badchars_are_now_feasible() {
        let input = varied(4096);
        let badchars = [0x00, 0x0a, 0x0d, 0xff];
        let blob = ChainXorEncoder::for_badchars(&input, &badchars)
            .unwrap()
            .encode(&input);
        assert_eq!(ChainXorEncoder::decode(&blob).unwrap(), input);
        assert!(blob.iter().all(|b| !badchars.contains(b)));
        // 16 chunks: 24-byte header + 4 bytes of seed per chunk.
        assert_eq!(blob.len(), 4096 + HEADER_LEN + 16 * 4);
    }

    #[test]
    fn same_seed_reproduces_and_another_seed_changes_the_blob() {
        let input = varied(600);
        let a = ChainXorEncoder::with_master_seed(&input, &[0x00], GOLDEN_MASTER).unwrap();
        let b = ChainXorEncoder::with_master_seed(&input, &[0x00], GOLDEN_MASTER).unwrap();
        assert_eq!(a.encode(&input), b.encode(&input));
        let c = ChainXorEncoder::with_master_seed(&input, &[0x00], 0x0303_0303_0303_0303).unwrap();
        assert_ne!(a.encode(&input), c.encode(&input));
    }

    #[test]
    fn constructors_reject_empty_and_zero_seed() {
        assert_eq!(
            ChainXorEncoder::for_badchars(&[], &[0x00]),
            Err(ChainXorError::EmptyInput)
        );
        assert_eq!(
            ChainXorEncoder::with_master_seed(&[1], &[0x00], 0),
            Err(ChainXorError::ZeroSeed)
        );
    }

    #[test]
    fn a_master_seed_with_badchar_bytes_is_reported() {
        // Seed 1 serializes with zero bytes, so no header can be 0x00-free.
        assert_eq!(
            ChainXorEncoder::with_master_seed(&[0x41], &[0x00], 1),
            Err(ChainXorError::HeaderBadChars)
        );
    }

    #[test]
    fn an_unsatisfiable_badchar_set_is_a_typed_error() {
        let all: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(
            ChainXorEncoder::for_badchars(&[0x42], &all),
            Err(ChainXorError::NoSeedFound)
        );
    }

    #[test]
    fn decode_rejects_malformed_blobs() {
        // An empty payload is not an artifact: encode refuses it, so must decode.
        let mut empty =
            ChainXorEncoder::with_master_seed(&[0x41, 0x42, 0x43], &[0x00], GOLDEN_MASTER)
                .unwrap()
                .encode(&[0x41, 0x42, 0x43]);
        // real_len ^ seed == seed means real_len == 0.
        empty[0..8].copy_from_slice(&GOLDEN_MASTER.to_le_bytes());
        empty.truncate(HEADER_LEN);
        assert!(matches!(
            ChainXorEncoder::decode(&empty),
            Err(DecodeError::InvalidLength { .. })
        ));
        assert_eq!(
            ChainXorEncoder::decode(&[0u8; 10]),
            Err(DecodeError::TruncatedHeader {
                expected: HEADER_LEN,
                actual: 10
            })
        );
        assert_eq!(
            ChainXorEncoder::decode(&[0u8; HEADER_LEN]),
            Err(DecodeError::ZeroSeed)
        );
        let blob = ChainXorEncoder::with_master_seed(&[0x41, 0x42, 0x43], &[0x00], GOLDEN_MASTER)
            .unwrap()
            .encode(&[0x41, 0x42, 0x43]);
        let mut wrong_version = blob.clone();
        wrong_version[8..16].copy_from_slice(&(3_u64 ^ GOLDEN_MASTER).to_le_bytes());
        assert_eq!(
            ChainXorEncoder::decode(&wrong_version),
            Err(DecodeError::UnsupportedVersion { found: 3 })
        );
        let mut trailing = blob.clone();
        trailing.push(0xaa);
        assert!(matches!(
            ChainXorEncoder::decode(&trailing),
            Err(DecodeError::InvalidLength { .. })
        ));
        let mut zero_chunk = blob.clone();
        zero_chunk[24..28].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(
            ChainXorEncoder::decode(&zero_chunk),
            Err(DecodeError::ZeroSeed)
        );
        let mut bad_len = blob;
        bad_len[0..8].copy_from_slice(&(999_u64 ^ GOLDEN_MASTER).to_le_bytes());
        assert!(matches!(
            ChainXorEncoder::decode(&bad_len),
            Err(DecodeError::InvalidLength { .. })
        ));
    }

    #[test]
    fn one_corrupt_ciphertext_byte_changes_two_plaintext_bytes() {
        let blob = ChainXorEncoder::with_master_seed(&[0x41, 0x42, 0x43], &[0x00], GOLDEN_MASTER)
            .unwrap()
            .encode(&[0x41, 0x42, 0x43]);
        let mut corrupt = blob.clone();
        corrupt[HEADER_LEN + 4] ^= 0x01;
        let decoded = ChainXorEncoder::decode(&corrupt).unwrap();
        assert_ne!(decoded[0], 0x41);
        assert_ne!(decoded[1], 0x42);
        assert_eq!(decoded[2], 0x43, "the corruption stops after one byte");

        let input = varied(600);
        let blob = ChainXorEncoder::for_badchars(&input, &[0x00])
            .unwrap()
            .encode(&input);
        let mut corrupt = blob.clone();
        corrupt[HEADER_LEN + 4] ^= 0x01;
        let decoded = ChainXorEncoder::decode(&corrupt).unwrap();
        assert_eq!(
            &decoded[256..],
            &input[256..],
            "other chunks are independent"
        );
    }

    #[test]
    #[should_panic(expected = "planned for one input length")]
    fn encoding_another_length_is_a_contract_violation_not_silent_truncation() {
        let encoder =
            ChainXorEncoder::with_master_seed(&[0x41, 0x42, 0x43], &[0x00], GOLDEN_MASTER).unwrap();
        // 8 bytes pad to the same block as 3: without the assert the blob would decode to
        // a silently truncated payload in release builds.
        let _ = encoder.encode(&[0x41; 8]);
    }

    #[test]
    fn byte_encoder_trait_round_trips() {
        let encoder = ChainXorEncoder::for_badchars(b"trait check", &[0x00]).unwrap();
        let enc: &dyn ByteEncoder = &encoder;
        let out = enc.encode(b"trait check");
        assert_eq!(enc.name(), "chainxor");
        assert_eq!(enc.key_bytes(), encoder.master_seed().get().to_le_bytes());
        assert_eq!(enc.decode_with_len(&out, 11).unwrap(), b"trait check");
        assert!(enc.decode_with_len(&out, 10).is_err());
    }

    #[test]
    fn varied_inputs_round_trip_without_external_crates() {
        let mut rng = XorShift64Star::new(0x4d59_5df4_d0f3_3173);
        for case in 0..64 {
            let len = 1 + (rng.next() % 699) as usize;
            let input: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let blob = ChainXorEncoder::for_badchars(&input, &[0x00])
                .unwrap()
                .encode(&input);
            assert_eq!(
                ChainXorEncoder::decode(&blob).unwrap(),
                input,
                "case {case}"
            );
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
