//! Signature verification.
use crate::hash::{binding_digest, fold_path, message_digest, Hashes, Node, Position, Reader};
use crate::params::{BUFF_BYTES, HEIGHTS, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use crate::{fors, wots};

/// Returns whether `signature` is a valid signature of the exact `message` bytes under
/// `public_key`.
///
/// A public key is 40 bytes and a signature 7,860 bytes. Any other length is rejected.
/// Verification never panics and its cost does not depend on the message length beyond
/// hashing it once.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match (public_key.try_into(), signature.try_into()) {
        (Ok(public_key), Ok(signature)) => verify_sized(public_key, message, signature),
        _ => false,
    }
}

fn verify_sized(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let (pk_seed, root) = public_key.split_at(N);
    let hashes = Hashes::new(pk_seed.try_into().expect("public key holds two nodes"));
    let (inner, trailer) = signature.split_at(SIGNATURE_BYTES - BUFF_BYTES);
    let binding = binding_digest(public_key, message);
    if trailer != binding {
        return false;
    }
    let mut signature = Reader(inner);

    let digest = message_digest(&signature.node(), public_key, &binding);
    if digest.grind != 0 {
        return false;
    }

    // The FORS public key is signed by the bottom layer. Each layer's root is signed by the
    // layer above, and the top root is the public key.
    let mut signed: Node = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut index = digest.index;
    for (layer, height) in HEIGHTS.into_iter().enumerate() {
        let key = Position::new(layer, index);
        let Some(leaf) = wots::public_key_from_signature(&hashes, key, &signed, &mut signature)
        else {
            return false;
        };
        let path = signature.take(height * N);
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
    }
    debug_assert!(signature.0.is_empty());
    signed == root
}
