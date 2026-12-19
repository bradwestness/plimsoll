//! Minimal zero-dependency pure-Rust BLAKE3 (256-bit) digest implementation for
//! `blake3:<64 hex>` cross-profile receipt verification (`ORACLE.md` §1.3).

use std::fmt::Write as _;

const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const BLOCK_LEN_U32: u32 = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Computes the 256-bit BLAKE3 hash of `input` as lowercase hex (`64` chars).
#[must_use]
pub fn blake3_hex(input: &[u8]) -> String {
    let bytes = blake3_hash(input);
    let mut out = String::with_capacity(OUT_LEN * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the 32-byte BLAKE3 digest of `input`.
pub(crate) fn blake3_hash(input: &[u8]) -> [u8; OUT_LEN] {
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut chunk_counter: u64 = 0;

    if input.len() <= CHUNK_LEN {
        return compress_chunk(input, 0, ROOT).root_output();
    }

    let mut offset = 0usize;
    while input.len() - offset > CHUNK_LEN {
        let chunk = &input[offset..offset + CHUNK_LEN];
        let mut new_cv = compress_chunk(chunk, chunk_counter, 0).chaining_value();
        chunk_counter += 1;
        let mut total_chunks = chunk_counter;
        while total_chunks & 1 == 0 {
            if let Some(left) = cv_stack.pop() {
                new_cv = parent_output(left, new_cv, 0).chaining_value();
            }
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
        offset += CHUNK_LEN;
    }

    let mut out = compress_chunk(&input[offset..], chunk_counter, 0);
    while let Some(left) = cv_stack.pop() {
        out = parent_output(left, out.chaining_value(), 0);
    }
    out.flags |= ROOT;
    out.root_output()
}

struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        let full = compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&full[..8]);
        cv
    }

    fn root_output(&self) -> [u8; OUT_LEN] {
        let full = compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; OUT_LEN];
        for (i, word) in full[..8].iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

fn compress_chunk(chunk: &[u8], counter: u64, extra_flags: u32) -> Output {
    let mut cv = IV;
    let mut blocks_compressed = 0u8;
    let mut pos = 0usize;

    while chunk.len().saturating_sub(pos) > BLOCK_LEN {
        let block = words_from_block(&chunk[pos..pos + BLOCK_LEN]);
        let start_flag = if blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        };
        let full = compress(&cv, &block, counter, BLOCK_LEN_U32, start_flag);
        cv.copy_from_slice(&full[..8]);
        blocks_compressed += 1;
        pos += BLOCK_LEN;
    }

    let rem = &chunk[pos..];
    let mut padded = [0u8; BLOCK_LEN];
    padded[..rem.len()].copy_from_slice(rem);
    let start_flag = if blocks_compressed == 0 {
        CHUNK_START
    } else {
        0
    };
    Output {
        input_cv: cv,
        block_words: words_from_block(&padded),
        counter,
        block_len: u32::try_from(rem.len()).unwrap_or(BLOCK_LEN_U32),
        flags: start_flag | CHUNK_END | extra_flags,
    }
}

fn parent_output(left: [u32; 8], right: [u32; 8], flags: u32) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    Output {
        input_cv: IV,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN_U32,
        flags: PARENT | flags,
    }
}

fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (i, chunk) in block.as_chunks::<4>().0.iter().take(16).enumerate() {
        words[i] = u32::from_le_bytes(*chunk);
    }
    words
}

fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        (counter & 0xFFFF_FFFF) as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[cfg(test)]
mod tests {
    use super::blake3_hex;

    #[test]
    fn matches_official_blake3_test_vectors() {
        // Empty input vector from BLAKE3 specification.
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // Official BLAKE3 test vector: 1 byte (0x00).
        assert_eq!(
            blake3_hex(&[0]),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        // Official BLAKE3 test vector: 2048 bytes (i % 251), exercising multi-chunk parent merge.
        let input: Vec<u8> = (0..2048usize)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        assert_eq!(
            blake3_hex(&input),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
    }
}
