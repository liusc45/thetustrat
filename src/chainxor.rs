// ChainXor encoder: XOR encadenado con difusión real entre bloques de 8 bytes.
//
// Contrato de formato de salida (decoder stub de Fase 3 debe implementarlo):
//   - Todo little-endian.
//   - bytes 0..8   : real_len_enc   (u64)  - real_len XOR seed.
//   - bytes 8..16  : padded_len_enc (u64)  - padded_len XOR seed.
//   - bytes 16..24 : seed           (u64)  - semilla del PRNG xorshift64*.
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
//   1. Inicializar PRNG xorshift64* con `seed`.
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

const BLOCK_LEN: usize = 8;
const PADDING_BYTE: u8 = 0x90;
const MAX_SEED_SEARCH: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainXorError {
    EmptyInput,
    NoSeedFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainXorEncoder {
    seed: u64,
}

impl ChainXorEncoder {
    pub fn new(seed: u64) -> Self {
        Self { seed }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn encode(&self, shellcode: &[u8]) -> Vec<u8> {
        let real_len = shellcode.len() as u64;
        let padded_len = padded_len(shellcode.len()) as u64;

        let mut output = Vec::with_capacity(24 + padded_len as usize);
        output.extend_from_slice(&(real_len ^ self.seed).to_le_bytes());
        output.extend_from_slice(&(padded_len ^ self.seed).to_le_bytes());
        output.extend_from_slice(&self.seed.to_le_bytes());

        let mut prng = XorShift64Star::new(self.seed);
        let mut chain = self.seed;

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

    pub fn for_badchars(shellcode: &[u8], badchars: &[u8]) -> Result<Self, ChainXorError> {
        if shellcode.is_empty() {
            return Err(ChainXorError::EmptyInput);
        }

        let real_len = shellcode.len() as u64;
        let padded_len = padded_len(shellcode.len()) as u64;
        let mut candidate_rng = XorShift64Star::new(1);

        for _ in 0..MAX_SEED_SEARCH {
            let seed = candidate_rng.next();
            if !avoids_badchars(&seed.to_le_bytes(), badchars) {
                continue;
            }
            if !avoids_badchars(&(real_len ^ seed).to_le_bytes(), badchars)
                || !avoids_badchars(&(padded_len ^ seed).to_le_bytes(), badchars)
            {
                continue;
            }
            if data_avoids_badchars(seed, shellcode, badchars) {
                return Ok(Self::new(seed));
            }
        }

        Err(ChainXorError::NoSeedFound)
    }
}

const fn padded_len(real_len: usize) -> usize {
    (real_len + (BLOCK_LEN - 1)) & !(BLOCK_LEN - 1)
}

fn avoids_badchars(bytes: &[u8], badchars: &[u8]) -> bool {
    bytes.iter().all(|byte| !badchars.contains(byte))
}

fn data_avoids_badchars(seed: u64, shellcode: &[u8], badchars: &[u8]) -> bool {
    let mut prng = XorShift64Star::new(seed);
    let mut chain = seed;

    for block in shellcode.chunks(BLOCK_LEN) {
        for &byte in block {
            if badchars.contains(&encode_byte(&mut prng, &mut chain, byte)) {
                return false;
            }
        }
        for _ in block.len()..BLOCK_LEN {
            if badchars.contains(&encode_byte(&mut prng, &mut chain, PADDING_BYTE)) {
                return false;
            }
        }
    }

    true
}

fn encode_byte(prng: &mut XorShift64Star, chain: &mut u64, plain: u8) -> u8 {
    let key_byte = (prng.next() as u8) ^ (*chain as u8);
    let cipher = plain ^ key_byte;
    *chain = (*chain << 8) | (cipher as u64);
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
        self.state.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(output: &[u8]) -> Vec<u8> {
        let real_len_enc = u64::from_le_bytes(output[0..8].try_into().unwrap());
        let padded_len_enc = u64::from_le_bytes(output[8..16].try_into().unwrap());
        let seed = u64::from_le_bytes(output[16..24].try_into().unwrap());
        let real_len = (real_len_enc ^ seed) as usize;
        let padded_len = (padded_len_enc ^ seed) as usize;
        let data = &output[24..];

        assert_eq!(data.len(), padded_len);

        let mut prng = XorShift64Star::new(seed);
        let mut chain = seed;
        let mut decoded = Vec::with_capacity(real_len);

        for &cipher in data {
            let key_byte = (prng.next() as u8) ^ (chain as u8);
            decoded.push(cipher ^ key_byte);
            chain = (chain << 8) | (cipher as u64);
        }

        decoded.truncate(real_len);
        decoded
    }

    #[test]
    fn encoding_is_deterministic() {
        let encoder = ChainXorEncoder::new(0x1234_5678_9abc_def0);
        let shellcode = b"deterministic input";

        assert_eq!(encoder.encode(shellcode), encoder.encode(shellcode));
    }

    #[test]
    fn decode_recovers_original_input() {
        let encoder = ChainXorEncoder::new(0xdead_beef_cafe_babe);

        for real_len in 0..=50 {
            let shellcode: Vec<u8> = (0..real_len).map(|value| value as u8).collect();
            let encoded = encoder.encode(&shellcode);

            assert_eq!(encoded.len(), 24 + padded_len(real_len));
            assert_eq!(decode(&encoded), shellcode);
        }
    }

    #[test]
    fn different_seeds_produce_different_outputs() {
        let shellcode = b"same input produces different outputs";
        let first = ChainXorEncoder::new(1).encode(shellcode);
        let second = ChainXorEncoder::new(2).encode(shellcode);

        assert_ne!(first, second);
    }

    #[test]
    fn diffusion_cascades_through_following_bytes() {
        let seed = 0xb105_f00d_1234_5678;
        let mut rng = test_rng(0x4d59_5df4_d0f3_3173);
        let mut total_ratio = 0.0_f64;
        let mut samples = 0_usize;

        for _ in 0..32 {
            let len = 64;
            let original: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let encoded = ChainXorEncoder::new(seed).encode(&original);
            let data = &encoded[24..];

            for position in 0..len {
                let mut modified = original.clone();
                modified[position] ^= 0x01;

                let encoded_modified = ChainXorEncoder::new(seed).encode(&modified);
                let modified_data = &encoded_modified[24..];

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
        assert_eq!(decode(&encoded), shellcode.as_slice());
    }

    #[test]
    fn non_block_lengths_round_trip() {
        let encoder = ChainXorEncoder::new(0x00ff_aabb_ccdd_ee11);

        for real_len in [1, 7, 9, 15, 17, 23, 31] {
            let shellcode = vec![0x41; real_len];
            let encoded = encoder.encode(&shellcode);
            let padded_enc = u64::from_le_bytes(encoded[8..16].try_into().unwrap());
            let seed = u64::from_le_bytes(encoded[16..24].try_into().unwrap());
            let padded = (padded_enc ^ seed) as usize;

            assert_eq!(padded, padded_len(real_len));
            assert_eq!(encoded.len(), 24 + padded);
            assert_eq!(decode(&encoded), shellcode);
        }
    }

    #[test]
    fn empty_input_header_decodes_to_empty() {
        let encoder = ChainXorEncoder::new(0x1234_5678_9abc_def0);
        let encoded = encoder.encode(&[]);

        assert_eq!(encoded.len(), 24);
        assert_eq!(
            u64::from_le_bytes(encoded[0..8].try_into().unwrap()) ^ encoder.seed(),
            0
        );
        assert_eq!(
            u64::from_le_bytes(encoded[8..16].try_into().unwrap()) ^ encoder.seed(),
            0
        );
        assert_eq!(decode(&encoded), Vec::<u8>::new());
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
    fn varied_inputs_round_trip_without_external_crates() {
        let mut rng = test_rng(0x4d59_5df4_d0f3_3173);

        for case in 0..128 {
            let real_len = (rng.next() % 257) as usize;
            let shellcode: Vec<u8> = (0..real_len).map(|_| rng.next() as u8).collect();
            let seed = rng.next();
            let encoder = ChainXorEncoder::new(seed);
            let encoded = encoder.encode(&shellcode);

            assert_eq!(encoded.len(), 24 + padded_len(real_len), "case {case}");
            assert_eq!(decode(&encoded), shellcode, "case {case}");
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
