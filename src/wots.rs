//! The one-time signature that each hypertree layer uses to sign the root below it.
use crate::hash::{bits, Hashes, Kind, Node, Position, Reader};
use crate::params::{
    N, WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_BITS, WOTS_DIGIT_SUM, WOTS_LABEL, WOTS_MAX_DIGIT,
};
use sha2::{Digest, Sha256};

pub(crate) type Digits = [u32; WOTS_CHAINS];

/// Digits for a message and counter, or `None` when they do not add up to the required sum.
pub(crate) fn digits(
    hashes: &Hashes,
    key: Position,
    message: &Node,
    counter: &[u8],
) -> Option<Digits> {
    let digest = Sha256::new()
        .chain_update(WOTS_LABEL)
        .chain_update(hashes.pk_seed)
        .chain_update(key.address(Kind::WotsChain, [key.leaf, 0, 0]))
        .chain_update(message)
        .chain_update(counter)
        .finalize();
    // 160 bits do not fill 54 three-bit digits: the last digit ends in two zero bits.
    let mut padded = [0; N + 1];
    padded[..N].copy_from_slice(&digest[..N]);
    let digits: Digits =
        core::array::from_fn(|chain| bits(&padded, chain * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS));
    (digits.iter().sum::<u32>() == WOTS_DIGIT_SUM).then_some(digits)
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
) -> Option<Node> {
    let digits = digits(hashes, key, message, signature.take(WOTS_COUNTER_BYTES))?;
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
    Some(compress_endpoints(hashes, key, &endpoints))
}
