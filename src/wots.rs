//! The one-time signature that each hypertree layer uses to sign the root below it.
//!
//! This is WOTS+C from SPHINCS+C. A plain WOTS+ signature adds checksum chains, so that
//! raising any digit forces another one down. Here the digits are a hash of the signed node
//! and a counter, and a signature is valid only if they add up to a fixed sum. Raising one
//! digit then also forces another down, with no checksum chains and a 4-byte counter.
#[cfg(feature = "sign")]
use crate::backend::compress;
use crate::backend::Backend;
use crate::backend::State;
use crate::hash::{bits, Hashes, Kind, Node, Position, Reader};
use crate::params::{
    N, WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_BITS, WOTS_DIGIT_SUM, WOTS_LABEL,
    WOTS_LEADING_ZERO_BITS, WOTS_MAX_DIGIT,
};

pub(crate) type Digits = [u32; WOTS_CHAINS];

/// The digit of every chain for a signed node and a counter. A signature may use them only
/// if [`digit_sum`] gives [`WOTS_DIGIT_SUM`].
pub(crate) fn digits<B: Backend>(
    hashes: &Hashes<B>,
    key: Position,
    message: &Node,
    counter: &[u8],
) -> (bool, Digits) {
    #[cfg(feature = "trace")]
    crate::trace::count_digits();
    let digest = B::Short::new().hash(&[
        WOTS_LABEL,
        &hashes.pk_seed,
        &key.address(Kind::WotsChain, [key.leaf, 0, 0]),
        message,
        counter,
    ]);
    let digits = core::array::from_fn(|chain| {
        bits(
            &digest,
            WOTS_LEADING_ZERO_BITS + chain * WOTS_DIGIT_BITS,
            WOTS_DIGIT_BITS,
        )
    });
    (bits(&digest, 0, WOTS_LEADING_ZERO_BITS) == 0, digits)
}

pub(crate) fn digit_sum(digits: &Digits) -> u32 {
    digits.iter().sum()
}

/// The signer's counter search for one signed node. A digit hash is two SHA-256 blocks, and
/// only the counter in the second changes between tries. So the first block is compressed once,
/// each try compresses only the second, and the leading bit and digit sum are read straight
/// from the state words. Gives the same results as [`digits`] and [`digit_sum`].
#[cfg(feature = "sign")]
pub(crate) struct DigitSearch {
    /// SHA-256 state after the first block of the digit hash.
    midstate: [u32; 8],
    /// The second and final block, with the counter at [`SEARCH_COUNTER`].
    tail: [u8; 64],
}

/// Bytes of the digit hash before the signed node: the label, public seed and address.
#[cfg(feature = "sign")]
const SEARCH_PREFIX: usize = WOTS_LABEL.len() + N + core::mem::size_of::<crate::hash::Address>();
/// Bytes of the whole digit-hash input: the prefix, the signed node and the counter.
#[cfg(feature = "sign")]
const SEARCH_INPUT: usize = SEARCH_PREFIX + N + WOTS_COUNTER_BYTES;
/// Bytes of the signed node that fall in the first block.
#[cfg(feature = "sign")]
const SEARCH_SPLIT: usize = 64 - SEARCH_PREFIX;
/// Where the counter sits in the final block.
#[cfg(feature = "sign")]
const SEARCH_COUNTER: usize = N - SEARCH_SPLIT;
// The input spans exactly two blocks, and the digits are 3-bit fields within the first five
// state words.
#[cfg(feature = "sign")]
const _: () = assert!(
    SEARCH_PREFIX <= 64
        && SEARCH_INPUT > 64
        && SEARCH_INPUT - 64 + 1 + 8 <= 64
        && WOTS_DIGIT_BITS == 3
        && WOTS_LEADING_ZERO_BITS + WOTS_CHAINS * WOTS_DIGIT_BITS <= 5 * 32
);

#[cfg(feature = "sign")]
impl DigitSearch {
    pub(crate) fn new(pk_seed: &Node, key: Position, message: &Node) -> Self {
        let address = key.address(Kind::WotsChain, [key.leaf, 0, 0]);
        let mut first = [0; 64];
        let mut at = 0;
        let parts: [&[u8]; 4] = [WOTS_LABEL, pk_seed, &address, &message[..SEARCH_SPLIT]];
        for part in parts {
            first[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let mut midstate = compress::SHA256_IV;
        compress::sha256(&mut midstate, &first);
        let mut tail = [0; 64];
        tail[..SEARCH_COUNTER].copy_from_slice(&message[SEARCH_SPLIT..]);
        tail[SEARCH_INPUT - 64] = 0x80;
        tail[56..].copy_from_slice(&((SEARCH_INPUT * 8) as u64).to_be_bytes());
        Self { midstate, tail }
    }

    /// Hashes one counter. Returns whether the leading bit is clear, the digit sum, and the
    /// state words holding the digits, for [`digits_from_words`].
    pub(crate) fn try_counter(
        &mut self,
        counter: &[u8; WOTS_COUNTER_BYTES],
    ) -> (bool, u32, [u32; 5]) {
        #[cfg(feature = "trace")]
        crate::trace::count_digits();
        self.tail[SEARCH_COUNTER..SEARCH_INPUT - 64].copy_from_slice(counter);
        let mut state = self.midstate;
        compress::sha256(&mut state, &self.tail);
        let words = [state[0], state[1], state[2], state[3], state[4]];
        let clear = words[0] >> (32 - WOTS_LEADING_ZERO_BITS) == 0;
        (clear, sum_of_digits(&words), words)
    }
}

/// One mask per state word, marking bit `offset` (0 for the weight-4 bit, 2 for weight 1) of
/// every digit, bits numbered from the most significant bit of the first word.
#[cfg(feature = "sign")]
const fn digit_bit_masks(offset: usize) -> [u32; 5] {
    let mut masks = [0; 5];
    let mut chain = 0;
    while chain < WOTS_CHAINS {
        let bit = WOTS_LEADING_ZERO_BITS + chain * WOTS_DIGIT_BITS + offset;
        masks[bit / 32] |= 1 << (31 - bit % 32);
        chain += 1;
    }
    masks
}

/// The digit sum read from the state words. A digit adds 4, 2 and 1 for its three bits, so the
/// sum is a weighted count of the set bits under three masks.
#[cfg(feature = "sign")]
fn sum_of_digits(words: &[u32; 5]) -> u32 {
    const MASKS: [[u32; 5]; 3] = [digit_bit_masks(0), digit_bit_masks(1), digit_bit_masks(2)];
    let mut sum = 0;
    for (word, index) in words.iter().zip(0..) {
        sum += 4 * (word & MASKS[0][index]).count_ones()
            + 2 * (word & MASKS[1][index]).count_ones()
            + (word & MASKS[2][index]).count_ones();
    }
    sum
}

/// The digits held in the state words, as [`digits`] reads them from the digest.
#[cfg(feature = "sign")]
pub(crate) fn digits_from_words(words: &[u32; 5]) -> Digits {
    core::array::from_fn(|chain| {
        let start = WOTS_LEADING_ZERO_BITS + chain * WOTS_DIGIT_BITS;
        (start..start + WOTS_DIGIT_BITS).fold(0, |value, bit| {
            (value << 1) | (words[bit / 32] >> (31 - bit % 32) & 1)
        })
    })
}

/// Advances one chain value from step `from` to step `to`.
pub(crate) fn chain(
    hashes: &Hashes<impl Backend>,
    key: Position,
    chain: usize,
    mut value: Node,
    from: u32,
    to: u32,
) -> Node {
    for step in from..to {
        value = hashes.f(
            key.address(Kind::WotsChain, [key.leaf, chain as u32, step]),
            &value,
        );
    }
    value
}

pub(crate) fn compress_endpoints(
    hashes: &Hashes<impl Backend>,
    key: Position,
    endpoints: &[Node; WOTS_CHAINS],
) -> Node {
    hashes.t(
        key.address(Kind::WotsPublicKey, [key.leaf, 0, 0]),
        endpoints,
    )
}

/// Walks every chain value in `signature` to its end and returns the one-time public key
/// (a hypertree leaf). Does not check the digit sum.
pub(crate) fn public_key_from_digits(
    hashes: &Hashes<impl Backend>,
    key: Position,
    digits: &Digits,
    signature: &mut Reader,
) -> Node {
    let mut endpoints = [[0; N]; WOTS_CHAINS];
    for (index, endpoint) in endpoints.iter_mut().enumerate() {
        *endpoint = chain(
            hashes,
            key,
            index,
            signature.node(),
            digits[index],
            WOTS_MAX_DIGIT,
        );
    }
    compress_endpoints(hashes, key, &endpoints)
}

/// Recovers the one-time public key from a signature over `message`, or `None` when the
/// digits do not add up to the required sum.
pub(crate) fn public_key_from_signature(
    hashes: &Hashes<impl Backend>,
    key: Position,
    message: &Node,
    signature: &mut Reader,
) -> Option<Node> {
    let (clear, digits) = digits(hashes, key, message, signature.take(WOTS_COUNTER_BYTES));
    (clear && digit_sum(&digits) == WOTS_DIGIT_SUM)
        .then(|| public_key_from_digits(hashes, key, &digits, signature))
}
