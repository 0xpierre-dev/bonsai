//! The one-time signature that each hypertree layer uses to sign the root below it.
//!
//! This is the WOTS+ of FIPS 205 with base-8 digits: 54 digits carry the signed node and
//! three carry a checksum, so raising any digit forces another one down.
use crate::hash::{bits, Hashes, Kind, Node, Position, Reader};
use crate::params::{
    N, WOTS_CHAINS, WOTS_CHECKSUM_CHAINS, WOTS_DIGIT_BITS, WOTS_MAX_DIGIT, WOTS_MESSAGE_CHAINS,
};

pub(crate) type Digits = [u32; WOTS_CHAINS];

/// The digit of every chain for a signed node: its base-8 digits, then the checksum's.
pub(crate) fn digits(message: &Node) -> Digits {
    // 160 bits do not fill 54 three-bit digits: the last digit ends in two zero bits.
    let mut padded = [0; N + 1];
    padded[..N].copy_from_slice(message);
    let mut digits = [0; WOTS_CHAINS];
    let (message_digits, checksum_digits) = digits.split_at_mut(WOTS_MESSAGE_CHAINS);
    for (chain, digit) in message_digits.iter_mut().enumerate() {
        *digit = bits(&padded, chain * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS);
    }
    let checksum: u32 = message_digits.iter().map(|d| WOTS_MAX_DIGIT - d).sum();
    for (place, digit) in checksum_digits.iter_mut().rev().enumerate() {
        *digit = (checksum >> (place * WOTS_DIGIT_BITS)) & WOTS_MAX_DIGIT;
    }
    debug_assert!(checksum_digits.len() == WOTS_CHECKSUM_CHAINS);
    digits
}

/// Advances one chain value from step `from` to step `to`.
pub(crate) fn chain(
    hashes: &Hashes,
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
    hashes: &Hashes,
    key: Position,
    endpoints: &[Node; WOTS_CHAINS],
) -> Node {
    hashes.t(
        key.address(Kind::WotsPublicKey, [key.leaf, 0, 0]),
        endpoints,
    )
}

/// Recovers the one-time public key (a hypertree leaf) from a signature over `message`.
pub(crate) fn public_key_from_signature(
    hashes: &Hashes,
    key: Position,
    message: &Node,
    signature: &mut Reader,
) -> Node {
    let digits = digits(message);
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
