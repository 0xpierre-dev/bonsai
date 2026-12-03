//! SHA-512 over the fixed-length inputs of the fixture, using pqm4's integer compressor.
//! ZPQ_SHA512_ASM is the common/crypto_hashblocks_sha512_inner32.s source from
//! mupq/pqm4 at 0dd10ee5c4572bcf3abb80f46b997edc3055d48c. Strip the full-line
//! qhasm comments and the .arch/.fpu directives for LLVM's integrated assembler.
//! The integer instructions and labels are unchanged.
use super::*;

core::arch::global_asm!(include_str!(env!("ZPQ_SHA512_ASM")), options(raw));

unsafe extern "C" {
    fn crypto_hashblocks_sha512_m4nofpu_inner(
        state: *mut u8,
        blocks: *const u8,
        len: u32,
        constants: *const u64,
    ) -> i32;
}

#[repr(align(8))]
#[derive(Clone, Debug)]
struct Aligned<const L: usize>([u8; L]);

type State = Aligned<64>;
type Block = Aligned<128>;

fn initial() -> State {
    let words: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut state = Aligned([0; 64]);
    for (out, word) in state.0.chunks_exact_mut(8).zip(words) {
        out.copy_from_slice(&word.to_be_bytes());
    }
    state
}

fn compress(mut state: State, input: &Block) -> State {
    // The pqm4 ABI accepts an aligned 64-byte big-endian state and whole blocks.
    unsafe {
        crypto_hashblocks_sha512_m4nofpu_inner(
            state.0.as_mut_ptr(),
            input.0.as_ptr(),
            input.0.len() as u32,
            CONSTANTS.as_ptr(),
        );
    }
    state
}

/// A final block holding `length` input bytes after `prior` earlier ones, with its padding.
fn padded(length: usize, prior: usize) -> Block {
    assert!(length + 17 <= 128);
    let mut block = Aligned([0; 128]);
    block.0[length] = 0x80;
    block.0[120..].copy_from_slice(&(((prior + length) as u64) * 8).to_be_bytes());
    block
}

/// Bytes of the HMAC message before the message itself: public seed, label.
const HMAC_PREFIX: usize = N + MESSAGE_LABEL.len();
const COUNTER_OFFSET: usize = HMAC_PREFIX + MESSAGE_BYTES;
/// The fixture message, the counter and the padding fit in one block after the HMAC key block.
const _: () = assert!(COUNTER_OFFSET + 4 + 17 <= 128);

pub(super) struct HmacBlocks {
    inner: State,
    outer: State,
    counter: Block,
    digest: Block,
}

impl HmacBlocks {
    pub(super) fn new(
        key: &Key,
        message: &[u8; MESSAGE_BYTES],
    ) -> Self {
        let mut ipad = Aligned([0x36; 128]);
        let mut opad = Aligned([0x5c; 128]);
        for (i, &byte) in key.sk_prf.0.iter().enumerate() {
            ipad.0[i] ^= byte;
            opad.0[i] ^= byte;
        }
        let mut first = padded(COUNTER_OFFSET + 4, 128);
        first.0[..N].copy_from_slice(key.pk_seed.as_ref());
        first.0[N..HMAC_PREFIX].copy_from_slice(MESSAGE_LABEL);
        first.0[HMAC_PREFIX..COUNTER_OFFSET].copy_from_slice(message);
        Self {
            inner: compress(initial(), &ipad),
            outer: compress(initial(), &opad),
            counter: first,
            digest: padded(64, 128),
        }
    }

    pub(super) fn candidate(&mut self, value: [u8; 4]) -> Node {
        self.counter.0[COUNTER_OFFSET..COUNTER_OFFSET + 4].copy_from_slice(&value);
        let inner = compress(self.inner.clone(), &self.counter);
        self.digest.0[..64].copy_from_slice(&inner.0);
        Array(
            compress(self.outer.clone(), &self.digest).0[..N]
                .try_into()
                .unwrap(),
        )
    }
}

/// Bytes of the first digest stage: label, randomizer, public key, message.
const FIRST_STAGE_BYTES: usize = MESSAGE_LABEL.len() + 3 * N + MESSAGE_BYTES;
/// Bytes of the second digest stage: label, randomizer, public seed, first stage, four zeros.
const SECOND_STAGE_BYTES: usize = DIGEST_LABEL.len() + 2 * N + 64 + 4;
/// The first stage fits in one block, but its padding does not: the length spills into a second.
const _: () = assert!(FIRST_STAGE_BYTES < 128 && FIRST_STAGE_BYTES + 17 > 128);
const _: () = assert!(SECOND_STAGE_BYTES == 128);
const _: () = assert!(MESSAGE_LABEL.len() == DIGEST_LABEL.len());

/// The schedule of the block that ends the first stage: zeros, then the input length.
static FIRST_STAGE_LENGTH_ROUNDS: [u64; 80] = length_rounds(FIRST_STAGE_BYTES as u16);

/// The message digest. Both stages span two blocks, and only the first block of each holds the
/// randomizer. The second block of each holds no input, only padding, so its schedule is a
/// constant.
pub(super) struct PublicBlocks {
    first: Block,
    second: Block,
}

impl PublicBlocks {
    pub(super) fn new(
        key: &Key,
        message: &[u8; MESSAGE_BYTES],
    ) -> Self {
        let label = MESSAGE_LABEL.len();
        let mut first = Aligned([0; 128]);
        first.0[..label].copy_from_slice(MESSAGE_LABEL);
        first.0[label + N..label + 2 * N].copy_from_slice(key.pk_seed.as_ref());
        first.0[label + 2 * N..label + 3 * N].copy_from_slice(&key.root);
        first.0[label + 3 * N..FIRST_STAGE_BYTES].copy_from_slice(message);
        first.0[FIRST_STAGE_BYTES] = 0x80;
        let mut second = Aligned([0; 128]);
        second.0[..label].copy_from_slice(DIGEST_LABEL);
        second.0[label + N..label + 2 * N].copy_from_slice(key.pk_seed.as_ref());
        Self { first, second }
    }

    pub(super) fn digest(&mut self, r: &Node) -> [u8; 31] {
        let label = MESSAGE_LABEL.len();
        self.first.0[label..label + N].copy_from_slice(r);
        self.second.0[label..label + N].copy_from_slice(r);
        let inner = finish_block(compress(initial(), &self.first), &FIRST_STAGE_LENGTH_ROUNDS);
        self.second.0[label + 2 * N..label + 2 * N + 64].copy_from_slice(&inner.0);
        let digest = finish_block(compress(initial(), &self.second), &PADDING_ROUNDS);
        digest.0[..31].try_into().unwrap()
    }
}

/// The schedule of the block that pads an input of exactly one block.
static PADDING_ROUNDS: [u64; 80] = padding_rounds(128);

/// The schedule of a final block holding only the input length, for an input whose `0x80` pad
/// byte ended the block before.
const fn length_rounds(input_bytes: u16) -> [u64; 80] {
    let mut block = [0; 128];
    let bits = (input_bytes * 8).to_be_bytes();
    block[126] = bits[0];
    block[127] = bits[1];
    schedule(&block)
}

const fn padding_rounds(input_bytes: u16) -> [u64; 80] {
    let mut block = [0; 128];
    block[0] = 0x80;
    let bits = (input_bytes * 8).to_be_bytes();
    block[126] = bits[0];
    block[127] = bits[1];
    schedule(&block)
}

/// The message schedule of one block with the round constants added, for [`finish_block`].
const fn schedule(block: &[u8; 128]) -> [u64; 80] {
    let mut words = [0u64; 80];
    let mut i = 0;
    while i < 16 {
        let mut word = 0u64;
        let mut byte = 0;
        while byte < 8 {
            word = (word << 8) | block[8 * i + byte] as u64;
            byte += 1;
        }
        words[i] = word;
        i += 1;
    }
    while i < 80 {
        let x = words[i - 15];
        let y = words[i - 2];
        let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
        let s1 = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
        words[i] = words[i - 16]
            .wrapping_add(s0)
            .wrapping_add(words[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    i = 0;
    while i < 80 {
        words[i] = words[i].wrapping_add(CONSTANTS[i]);
        i += 1;
    }
    words
}

/// Compresses a block whose [`schedule`] is already known.
fn finish_block(input: State, rounds: &[u64; 80]) -> State {
    let old: [u64; 8] =
        core::array::from_fn(|i| u64::from_be_bytes(input.0[i * 8..i * 8 + 8].try_into().unwrap()));
    let mut v = old;
    for word in rounds.iter().copied() {
        let [a, b, c, d, e, f, g, h] = v;
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(g ^ (e & (f ^ g)))
            .wrapping_add(word);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (c & (a ^ b));
        v = [
            t1.wrapping_add(s0).wrapping_add(maj),
            a,
            b,
            c,
            d.wrapping_add(t1),
            e,
            f,
            g,
        ];
    }
    let mut out = Aligned([0; 64]);
    for ((dst, x), y) in out.0.chunks_exact_mut(8).zip(v).zip(old) {
        dst.copy_from_slice(&x.wrapping_add(y).to_be_bytes());
    }
    out
}

/// SHA-512 state after the public seed block for fixed-size Merkle parents.
#[derive(Clone, Debug)]
pub(crate) struct ParentHash(State);

impl ParentHash {
    pub(crate) fn new(seed: &[u8]) -> Self {
        let mut prefix = Aligned([0; 128]);
        prefix.0[..N].copy_from_slice(seed);
        Self(compress(initial(), &prefix))
    }

    pub(crate) fn hash(&self, address: &[u8], left: &[u8], right: &[u8]) -> [u8; N] {
        let mut block = padded(22 + 2 * N, 128);
        block.0[..22].copy_from_slice(address);
        block.0[22..22 + N].copy_from_slice(left);
        block.0[22 + N..22 + 2 * N].copy_from_slice(right);
        compress(self.0.clone(), &block).0[..N].try_into().unwrap()
    }
}

// FIPS 180-4 SHA-512 round constants, in the native-word order expected by pqm4.
static CONSTANTS: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];
