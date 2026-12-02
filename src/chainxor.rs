// ChainXor encoder: XOR encadenado con difusión real entre bloques de 8 bytes.
//
// Contrato de formato de salida (decoder stub de Fase 3 debe implementarlo):
//   - Todo little-endian.
//   - bytes 0..8   : real_len_enc   (u64)  - real_len XOR seed.
//   - bytes 8..16  : padded_len_enc (u64)  - padded_len XOR seed.
//   - bytes 16..24 : seed           (u64)  - semilla no nula del PRNG xorshift64*.
//   - bytes 24..   : datos codificados     - exactamente padded_len bytes.
//
// El decoder recupera:
//   real_len   = real_len_enc   XOR seed
//   padded_len = padded_len_enc XOR seed
//
// La XOR con la semilla evita bytes de relleno (p.ej. 0x00) en la cabecera,
// garantizando que la búsqueda de semilla puede hacerlos desaparecer de toda
// la salida, metadatos incluidos.
//
// Padding: el shellcode original se rellena al final con 0x90 hasta un múltiplo
// de 8 antes de codificar. real_len guarda la longitud sin padding.
//
// Algoritmo de codificación/decodificación (por bytes, agrupados en bloques
// de 8):
//   1. Inicializar PRNG xorshift64* con `seed` (siempre != 0).
//   2. Inicializar registro `chain` de 64 bits con `seed`.
//      `chain` siempre contiene los últimos 8 bytes cifrados producidos; al
//      comenzar un bloque nuevo contiene el bloque cifrado anterior, con el
//      byte más reciente en los 8 bits menos significativos.
//   3. Para cada byte, incluidos los de padding:
//        key_byte = (prng.next() como u8) XOR (chain como u8)
//        cipher   = plain XOR key_byte
//        chain    = (chain << 8) | cipher
//   4. Al decodificar se aplica el mismo avance de PRNG y `chain`, usando el
//      byte cifrado `c` en lugar de `plain`, y se trunca a real_len.

use std::num::NonZeroU64;

use thiserror::Error;

use crate::encoder::{self, BadCharSet, ByteEncoder, DecodeError};

pub const BLOCK_LEN: usize = 8;
pub const HEADER_LEN: usize = 24;
pub const PADDING_BYTE: u8 = 0x90;
const MAX_SEED_SEARCH: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ChainXorError {
    #[error("empty input")]
    EmptyInput,
    #[error("seed must be non-zero (xorshift64* has a fixed point at 0)")]
    ZeroSeed,
    #[error("no seed avoids all badchars within {MAX_SEED_SEARCH} attempts")]
    NoSeedFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainXorEncoder {
    seed: NonZeroU64,
}

impl ChainXorEncoder {
    pub const fn new(seed: NonZeroU64) -> Self {
        Self { seed }
    }

    pub fn try_new(seed: u64) -> Result<Self, ChainXorError> {
        NonZeroU64::new(seed)
            .map(Self::new)
            .ok_or(ChainXorError::ZeroSeed)
    }

    pub const fn seed(&self) -> u64 {
        self.seed.get()
    }

    pub fn encode(&self, shellcode: &[u8]) -> Vec<u8> {
        let seed = self.seed.get();
        let real_len = shellcode.len() as u64;
        let padded_len = padded_len(shellcode.len()) as u64;

        let mut output = Vec::with_capacity(HEADER_LEN + padded_len as usize);
        output.extend_from_slice(&(real_len ^ seed).to_le_bytes());
        output.extend_from_slice(&(padded_len ^ seed).to_le_bytes());
        output.extend_from_slice(&seed.to_le_bytes());

        let mut prng = XorShift64Star::new(seed);
        let mut chain = seed;

        for block in shellcode.chunks(BLOCK_LEN) {
            for &byte in block {
                output.push(encode_byte(&mut prng, &mut chain, byte));
            }
            for _ in block.len()..BLOCK_LEN {
                output.push(encode_byte(&mut prng, &mut chain, PADDING_BYTE));
            }
        }

        output
    }

    /// Validates the 24-byte self-describing header and decodes a ChainXor blob.
    pub fn decode(output: &[u8]) -> Result<Vec<u8>, DecodeError> {
        if output.len() < HEADER_LEN {
            return Err(DecodeError::TruncatedHeader {
                expected: HEADER_LEN,
                actual: output.len(),
            });
        }
        let real_len_enc = u64::from_le_bytes(output[0..8].try_into().expect("8-byte slice"));
        let padded_len_enc = u64::from_le_bytes(output[8..16].try_into().expect("8-byte slice"));
        let seed = u64::from_le_bytes(output[16..24].try_into().expect("8-byte slice"));
        if seed == 0 {
            return Err(DecodeError::ZeroSeed);
        }

        let real_len = real_len_enc ^ seed;
        let padded_len = padded_len_enc ^ seed;
        let data = &output[HEADER_LEN..];

        if !data.len().is_multiple_of(BLOCK_LEN) {
            return Err(DecodeError::UnalignedPayload {
                len: data.len(),
                block_len: BLOCK_LEN,
            });
        }
        let real_usize = usize::try_from(real_len).ok();
        let expected_padded = real_usize.and_then(|r| encoder::padded_len(r, BLOCK_LEN));
        let valid_lengths = matches!(
            (real_usize, expected_padded),
            (Some(r), Some(expected))
                if r <= data.len() && padded_len == data.len() as u64 && expected == data.len()
        );
        if !valid_lengths {
            return Err(DecodeError::InvalidLength {
                real_len,
                padded_len,
                payload_len: data.len(),
            });
        }

        let mut prng = XorShift64Star::new(seed);
        let mut chain = seed;
        let mut decoded = Vec::with_capacity(real_len as usize);

        for &cipher in data {
            let key_byte = (prng.next() as u8) ^ (chain as u8);
            decoded.push(cipher ^ key_byte);
            chain = (chain << 8) | u64::from(cipher);
        }

        decoded.truncate(real_len as usize);
        Ok(decoded)
    }

    pub fn for_badchars(shellcode: &[u8], badchars: &[u8]) -> Result<Self, ChainXorError> {
        Self::for_badchars_from(shellcode, badchars, NonZeroU64::MIN)
    }

    /// Deterministic seed search starting from `start_seed` so experiments can
    /// explore distinct reproducible seed spaces without global randomness.
    pub fn for_badchars_from(
        shellcode: &[u8],
        badchars: &[u8],
        start_seed: NonZeroU64,
    ) -> Result<Self, ChainXorError> {
        if shellcode.is_empty() {
            return Err(ChainXorError::EmptyInput);
        }

        let bad = BadCharSet::from_slice(badchars);
        let real_len = shellcode.len() as u64;
        let padded_len = padded_len(shellcode.len()) as u64;
        let mut candidate_rng = XorShift64Star::new(start_seed.get());

        for _ in 0..MAX_SEED_SEARCH {
            let Some(seed) = NonZeroU64::new(candidate_rng.next()) else {
                continue;
            };
            let raw = seed.get();
            if !bad.is_clean(&raw.to_le_bytes()) {
                continue;
            }
            if !bad.is_clean(&(real_len ^ raw).to_le_bytes())
                || !bad.is_clean(&(padded_len ^ raw).to_le_bytes())
            {
                continue;
            }
            if data_avoids_badchars(raw, shellcode, &bad) {
                return Ok(Self::new(seed));
            }
        }

        Err(ChainXorError::NoSeedFound)
    }
}

impl ByteEncoder for ChainXorEncoder {
    fn name(&self) -> &'static str {
        "chainxor"
    }

    fn key_bytes(&self) -> [u8; 8] {
        self.seed.get().to_le_bytes()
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
                payload_len: encoded.len().saturating_sub(HEADER_LEN),
            });
        }
        Ok(decoded)
    }
}

const fn padded_len(real_len: usize) -> usize {
    match encoder::padded_len(real_len, BLOCK_LEN) {
        Some(len) => len,
        None => panic!("input length overflows block alignment"),
    }
}

fn data_avoids_badchars(seed: u64, shellcode: &[u8], bad: &BadCharSet) -> bool {
    let mut prng = XorShift64Star::new(seed);
    let mut chain = seed;

    for block in shellcode.chunks(BLOCK_LEN) {
        for &byte in block {
            if bad.contains(encode_byte(&mut prng, &mut chain, byte)) {
                return false;
            }
        }
        for _ in block.len()..BLOCK_LEN {
            if bad.contains(encode_byte(&mut prng, &mut chain, PADDING_BYTE)) {
                return false;
            }
        }
    }

    true
}

fn encode_byte(prng: &mut XorShift64Star, chain: &mut u64, plain: u8) -> u8 {
    let key_byte = (prng.next() as u8) ^ (*chain as u8);
    let cipher = plain ^ key_byte;
    *chain = (*chain << 8) | u64::from(cipher);
    cipher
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

    fn nz(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    #[test]
    fn zero_seed_is_rejected() {
        assert_eq!(ChainXorEncoder::try_new(0), Err(ChainXorError::ZeroSeed));
        assert!(ChainXorError::ZeroSeed.to_string().contains("non-zero"));
    }

    #[test]
    fn encoding_is_deterministic() {
        let encoder = ChainXorEncoder::new(nz(0x1234_5678_9abc_def0));
        let shellcode = b"deterministic input";

        assert_eq!(encoder.encode(shellcode), encoder.encode(shellcode));
    }

    #[test]
    fn decode_recovers_original_input() {
        let encoder = ChainXorEncoder::new(nz(0xdead_beef_cafe_babe));

        for real_len in 0..=50 {
            let shellcode: Vec<u8> = (0..real_len).map(|value| value as u8).collect();
            let encoded = encoder.encode(&shellcode);

            assert_eq!(encoded.len(), HEADER_LEN + padded_len(real_len));
            assert_eq!(ChainXorEncoder::decode(&encoded).unwrap(), shellcode);
        }
    }

    #[test]
    fn decode_rejects_corrupt_or_truncated_buffers() {
        assert_eq!(
            ChainXorEncoder::decode(&[0u8; 10]),
            Err(DecodeError::TruncatedHeader {
                expected: HEADER_LEN,
                actual: 10,
            })
        );
        // 24 zero bytes => seed == 0
        assert_eq!(
            ChainXorEncoder::decode(&[0u8; HEADER_LEN]),
            Err(DecodeError::ZeroSeed)
        );
        // Valid header, unaligned payload
        let mut bad = ChainXorEncoder::new(nz(42)).encode(b"hello");
        bad.push(0xaa);
        assert_eq!(
            ChainXorEncoder::decode(&bad),
            Err(DecodeError::UnalignedPayload {
                len: 9,
                block_len: BLOCK_LEN,
            })
        );
        // Valid header with real_len corrupted past payload length
        let mut corrupt = ChainXorEncoder::new(nz(42)).encode(b"hello");
        corrupt[0..8].copy_from_slice(&(999u64 ^ 42).to_le_bytes());
        assert!(matches!(
            ChainXorEncoder::decode(&corrupt),
            Err(DecodeError::InvalidLength { .. })
        ));
    }

    #[test]
    fn different_seeds_produce_different_outputs() {
        let shellcode = b"same input produces different outputs";
        let first = ChainXorEncoder::new(nz(1)).encode(shellcode);
        let second = ChainXorEncoder::new(nz(2)).encode(shellcode);

        assert_ne!(first, second);
    }

    #[test]
    fn diffusion_cascades_through_following_bytes() {
        let seed = nz(0xb105_f00d_1234_5678);
        let mut rng = test_rng(0x4d59_5df4_d0f3_3173);
        let mut total_ratio = 0.0_f64;
        let mut samples = 0_usize;

        for _ in 0..32 {
            let len = 64;
            let original: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let encoded = ChainXorEncoder::new(seed).encode(&original);
            let data = &encoded[HEADER_LEN..];

            for position in 0..len {
                let mut modified = original.clone();
                modified[position] ^= 0x01;

                let encoded_modified = ChainXorEncoder::new(seed).encode(&modified);
                let modified_data = &encoded_modified[HEADER_LEN..];

                let following = len - position - 1;
                if following == 0 {
                    continue;
                }

                let differences = (position + 1..len)
                    .filter(|&i| data[i] != modified_data[i])
                    .count();
                total_ratio += differences as f64 / following as f64;
                samples += 1;
            }
        }

        assert!(
            total_ratio / samples as f64 >= 0.5,
            "average diffusion below 50%: {}",
            total_ratio / samples as f64
        );
    }

    #[test]
    fn output_and_metadata_avoid_badchars() {
        let shellcode = [
            0x00, 0x11, 0x00, 0x22, 0x33, 0x00, 0x44, 0x55, 0x66, 0x00, 0x77, 0x88, 0x00, 0x99,
        ];
        let badchars = [0x00, 0x0a, 0x0d, 0xff];
        let encoder = ChainXorEncoder::for_badchars(&shellcode, &badchars).unwrap();
        let encoded = encoder.encode(&shellcode);

        assert!(encoded.iter().all(|byte| !badchars.contains(byte)));
        assert!(encoder
            .seed()
            .to_le_bytes()
            .iter()
            .all(|byte| !badchars.contains(byte)));
        assert_eq!(ChainXorEncoder::decode(&encoded).unwrap(), shellcode);
    }

    #[test]
    fn custom_start_seed_explores_distinct_reproducible_seed() {
        let shellcode = b"seed space check";
        let a = ChainXorEncoder::for_badchars_from(shellcode, &[0x00], nz(1)).unwrap();
        let b = ChainXorEncoder::for_badchars_from(shellcode, &[0x00], nz(999)).unwrap();
        let b_again = ChainXorEncoder::for_badchars_from(shellcode, &[0x00], nz(999)).unwrap();
        assert_eq!(b, b_again);
        assert_ne!(a.seed(), b.seed());
        assert_eq!(
            ChainXorEncoder::decode(&b.encode(shellcode)).unwrap(),
            shellcode
        );
    }

    #[test]
    fn non_block_lengths_round_trip() {
        let encoder = ChainXorEncoder::new(nz(0x00ff_aabb_ccdd_ee11));

        for real_len in [1, 7, 9, 15, 17, 23, 31] {
            let shellcode = vec![0x41; real_len];
            let encoded = encoder.encode(&shellcode);
            let padded_enc = u64::from_le_bytes(encoded[8..16].try_into().unwrap());
            let seed = u64::from_le_bytes(encoded[16..24].try_into().unwrap());
            let padded = (padded_enc ^ seed) as usize;

            assert_eq!(padded, padded_len(real_len));
            assert_eq!(encoded.len(), HEADER_LEN + padded);
            assert_eq!(ChainXorEncoder::decode(&encoded).unwrap(), shellcode);
        }
    }

    #[test]
    fn empty_input_header_decodes_to_empty() {
        let encoder = ChainXorEncoder::new(nz(0x1234_5678_9abc_def0));
        let encoded = encoder.encode(&[]);

        assert_eq!(encoded.len(), HEADER_LEN);
        assert_eq!(
            u64::from_le_bytes(encoded[0..8].try_into().unwrap()) ^ encoder.seed(),
            0
        );
        assert_eq!(
            u64::from_le_bytes(encoded[8..16].try_into().unwrap()) ^ encoder.seed(),
            0
        );
        assert_eq!(ChainXorEncoder::decode(&encoded).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn empty_input_rejected_by_badchar_search() {
        assert_eq!(
            ChainXorEncoder::for_badchars(&[], &[0x00]),
            Err(ChainXorError::EmptyInput)
        );
    }

    #[test]
    fn reports_when_no_seed_can_satisfy_badchars() {
        let badchars: Vec<u8> = (0_u8..=u8::MAX).collect();

        assert_eq!(
            ChainXorEncoder::for_badchars(&[0x42], &badchars),
            Err(ChainXorError::NoSeedFound)
        );
    }

    #[test]
    fn badchar_search_is_deterministic() {
        let shellcode = b"same input produces the same seed";
        let badchars = [0x00, 0x0a];
        let first = ChainXorEncoder::for_badchars(shellcode, &badchars).unwrap();
        let second = ChainXorEncoder::for_badchars(shellcode, &badchars).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn byte_encoder_trait_round_trips_and_checks_len() {
        let encoder = ChainXorEncoder::for_badchars(b"trait check", &[0x00]).unwrap();
        let enc: &dyn ByteEncoder = &encoder;
        let out = enc.encode(b"trait check");
        assert_eq!(enc.name(), "chainxor");
        assert_eq!(enc.key_bytes(), encoder.seed().to_le_bytes());
        assert_eq!(enc.decode_with_len(&out, 11).unwrap(), b"trait check");
        assert!(enc.decode_with_len(&out, 10).is_err());
    }

    #[test]
    fn varied_inputs_round_trip_without_external_crates() {
        let mut rng = test_rng(0x4d59_5df4_d0f3_3173);

        for case in 0..128 {
            let real_len = (rng.next() % 257) as usize;
            let shellcode: Vec<u8> = (0..real_len).map(|_| rng.next() as u8).collect();
            let seed = nz(rng.next().max(1));
            let encoder = ChainXorEncoder::new(seed);
            let encoded = encoder.encode(&shellcode);

            assert_eq!(
                encoded.len(),
                HEADER_LEN + padded_len(real_len),
                "case {case}"
            );
            assert_eq!(
                ChainXorEncoder::decode(&encoded).unwrap(),
                shellcode,
                "case {case}"
            );
        }
    }

    struct TestRng {
        state: u64,
    }

    impl TestRng {
        fn next(&mut self) -> u64 {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            self.state
        }
    }

    fn test_rng(seed: u64) -> TestRng {
        TestRng { state: seed }
    }
}
