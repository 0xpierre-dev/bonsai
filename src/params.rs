//! Parameters of ZPQ-SHA2-160. Every size below follows from these.

/// Bytes in a tree node, a secret value and each half of the public key.
pub const N: usize = 20;

/// Number of FORS trees opened by one signature.
pub const FORS_TREES: usize = 18;
/// Height of each FORS tree.
pub const FORS_HEIGHT: usize = 10;
/// Message-digest bits that must be zero. The signer searches for a randomizer that meets this.
pub const GRIND_BITS: usize = 0;

/// Height of each hypertree layer, bottom layer first.
pub const HEIGHTS: [usize; 3] = [8, 8, 16];
/// Height of the whole hypertree: a signature selects one of `2^32` FORS keys.
pub const TOTAL_HEIGHT: usize = 32;
/// Height of the live subtree in a regular key.
pub const LIVE_HEIGHT: usize = 9;
/// Size of the SHA-384 key and message binding.
pub const BUFF_BYTES: usize = 48;

/// Bits per one-time-signature digit. Chains have `2^3 - 1 = 7` steps.
pub const WOTS_DIGIT_BITS: usize = 3;
/// Largest digit, and the number of hash steps in a full chain.
pub const WOTS_MAX_DIGIT: u32 = (1 << WOTS_DIGIT_BITS) - 1;
/// Chains in a one-time signature: `159 / 3`. There are no checksum chains.
pub const WOTS_CHAINS: usize = (8 * N - 1) / WOTS_DIGIT_BITS;
/// Required sum of the digits, which replaces a checksum.
pub const WOTS_DIGIT_SUM: u32 = 232;
/// Bytes of the counter the signer searches to reach [`WOTS_DIGIT_SUM`].
pub const WOTS_COUNTER_BYTES: usize = 4;
/// Bytes of one one-time signature: the counter, then one value per chain.
pub const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;

/// Bytes of one FORS proof: a secret and its sibling path.
pub const FORS_PROOF_BYTES: usize = (1 + FORS_HEIGHT) * N;

/// Bytes of a public key: the public seed followed by the hypertree root.
pub const PUBLIC_KEY_BYTES: usize = 2 * N;
/// Bytes of a signature.
pub const SIGNATURE_BYTES: usize =
    N + FORS_TREES * FORS_PROOF_BYTES + HEIGHTS.len() * WOTS_BYTES + TOTAL_HEIGHT * N + BUFF_BYTES;

/// Label hashed with every message. It separates this scheme from any other use of the key.
pub(crate) const MESSAGE_LABEL: &[u8] = b"ZPQ-SHA2-160/FORS/v1";
/// Label hashed when deriving one-time-signature digits.
pub(crate) const WOTS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS/v1";

const _: () = {
    let mut total = 0;
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        total += HEIGHTS[layer];
        layer += 1;
    }
    assert!(total == TOTAL_HEIGHT);
    assert!(WOTS_CHAINS == 53);
    assert!(WOTS_DIGIT_SUM <= WOTS_CHAINS as u32 * WOTS_MAX_DIGIT);
    assert!(SIGNATURE_BYTES == 7860);
    // The message digest is one SHA-512 output.
    assert!(FORS_TREES * FORS_HEIGHT + GRIND_BITS + TOTAL_HEIGHT <= 512);
};
