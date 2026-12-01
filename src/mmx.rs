// Stub decoder format contract:
// - `real_len` is the original shellcode length; `padded_len` is `real_len`
//   rounded up to a multiple of 8. `0 <= padded_len - real_len < 8`.
// - Missing input bytes are padded with 0x90 before encoding. `real_len` keeps
//   the payload extent explicit; padding belongs only to the encoded blocks.
// - `key` is exactly 8 bytes in array order. As a qword it is interpreted as
//   little-endian, matching `movq` followed by `pxor` on x86.
// - `data` is exactly `padded_len` bytes and contains no header or trailer.
//   For byte offset i, `data[i] = padded_input[i] ^ key[i % 8]`.
// - Lengths, key, and data are supplied separately to the stub template. The
//   stub decodes all `padded_len` bytes in place, issues EMMS, and jumps to the
//   start of the buffer.

const BLOCK_LEN: usize = 8;
const PADDING_BYTE: u8 = 0x90;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MmxEncoder {
    key: [u8; BLOCK_LEN],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmxError {
    EmptyInput,
    NoKeyFound,
}

impl MmxEncoder {
    /// The 8-byte key the decoder stub needs; the contract is little-endian qword XOR.
    pub fn key(&self) -> [u8; BLOCK_LEN] {
        self.key
    }

    pub fn encode(&self, shellcode: &[u8]) -> Vec<u8> {
        let padded_len = padded_len(shellcode.len());
        let mut encoded = Vec::with_capacity(padded_len);

        for block in shellcode.chunks(BLOCK_LEN) {
            for (offset, byte) in block.iter().enumerate() {
                encoded.push(byte ^ self.key[offset]);
            }

            for key_byte in &self.key[block.len()..] {
                encoded.push(PADDING_BYTE ^ key_byte);
            }
        }

        encoded
    }

    pub fn for_badchars(shellcode: &[u8], badchars: &[u8]) -> Result<MmxEncoder, MmxError> {
        if shellcode.is_empty() {
            return Err(MmxError::EmptyInput);
        }

        let mut key = [0_u8; BLOCK_LEN];
        let remainder = shellcode.len() % BLOCK_LEN;

        for (position, key_byte) in key.iter_mut().enumerate() {
            let has_padding = remainder != 0 && position >= remainder;
            let candidate = (0_u8..=u8::MAX).find(|candidate| {
                if badchars.contains(candidate) {
                    return false;
                }

                if has_padding && badchars.contains(&(PADDING_BYTE ^ candidate)) {
                    return false;
                }

                shellcode
                    .iter()
                    .skip(position)
                    .step_by(BLOCK_LEN)
                    .all(|byte| !badchars.contains(&(byte ^ candidate)))
            });

            *key_byte = candidate.ok_or(MmxError::NoKeyFound)?;
        }

        Ok(MmxEncoder { key })
    }
}

const fn padded_len(real_len: usize) -> usize {
    (real_len + (BLOCK_LEN - 1)) & !(BLOCK_LEN - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(encoded: &[u8], key: &[u8; BLOCK_LEN], real_len: usize) -> Vec<u8> {
        encoded
            .iter()
            .enumerate()
            .take(real_len)
            .map(|(index, byte)| byte ^ key[index % BLOCK_LEN])
            .collect()
    }

    #[test]
    fn encoding_is_deterministic() {
        let encoder = MmxEncoder { key: *b"12345678" };
        let shellcode = b"deterministic input";

        assert_eq!(encoder.encode(shellcode), encoder.encode(shellcode));
    }

    #[test]
    fn decode_recovers_original_input() {
        let encoder = MmxEncoder {
            key: [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe],
        };

        for real_len in 0..=33 {
            let shellcode: Vec<u8> = (0..real_len).map(|value| value as u8).collect();
            let encoded = encoder.encode(&shellcode);

            assert_eq!(encoded.len(), padded_len(real_len));
            assert_eq!(decode(&encoded, &encoder.key, real_len), shellcode);
        }
    }

    #[test]
    fn key_and_output_avoid_badchars() {
        let shellcode = [
            0x00, 0x11, 0x00, 0x22, 0x33, 0x00, 0x44, 0x55, 0x66, 0x00, 0x77, 0x88, 0x00, 0x99,
        ];
        let badchars = [0x00, 0x0a, 0x0d, 0xff];
        let encoder = MmxEncoder::for_badchars(&shellcode, &badchars).unwrap();
        let encoded = encoder.encode(&shellcode);

        assert!(encoder.key.iter().all(|byte| !badchars.contains(byte)));
        assert!(encoded.iter().all(|byte| !badchars.contains(byte)));
        assert_eq!(decode(&encoded, &encoder.key, shellcode.len()), shellcode);
    }

    #[test]
    fn key_search_is_deterministic() {
        let shellcode = b"same input produces the same key";
        let first = MmxEncoder::for_badchars(shellcode, &[0x00]).unwrap();
        let second = MmxEncoder::for_badchars(shellcode, &[0x00]).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn pads_non_multiple_lengths_with_documented_byte() {
        let encoder = MmxEncoder {
            key: [0x5a; BLOCK_LEN],
        };

        for real_len in [1, 7, 9, 15, 17] {
            let shellcode = vec![0x41; real_len];
            let encoded = encoder.encode(&shellcode);
            let expected_len = (real_len + 7) & !7;

            assert_eq!(encoded.len(), expected_len);
            for (index, byte) in encoded.iter().enumerate().skip(real_len) {
                assert_eq!(*byte, PADDING_BYTE ^ encoder.key[index % BLOCK_LEN]);
            }
        }
    }

    #[test]
    fn empty_input_is_supported_by_encode_but_rejected_by_key_search() {
        let encoder = MmxEncoder {
            key: [0xaa; BLOCK_LEN],
        };

        assert!(encoder.encode(&[]).is_empty());
        assert_eq!(
            MmxEncoder::for_badchars(&[], &[0x00]),
            Err(MmxError::EmptyInput)
        );
    }

    #[test]
    fn reports_when_no_key_can_satisfy_badchars() {
        let badchars: Vec<u8> = (0_u8..=u8::MAX).collect();

        assert_eq!(
            MmxEncoder::for_badchars(&[0x42], &badchars),
            Err(MmxError::NoKeyFound)
        );
    }

    #[test]
    fn varied_inputs_round_trip_without_external_crates() {
        let mut state = 0x4d59_5df4_d0f3_3173_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for case in 0..128 {
            let real_len = (next() % 257) as usize;
            let shellcode: Vec<u8> = (0..real_len).map(|_| next() as u8).collect();
            let mut key = [0_u8; BLOCK_LEN];
            key.fill_with(|| next() as u8);
            let encoder = MmxEncoder { key };
            let encoded = encoder.encode(&shellcode);

            assert_eq!(encoded.len(), padded_len(real_len), "case {case}");
            assert_eq!(decode(&encoded, &key, real_len), shellcode, "case {case}");
        }
    }
}
