//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! code favours clarity over speed and rebuilds every tree it needs. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::hash::{message_digest, Address, Hashes, Kind, MessageDigest, Node, Position};
use crate::params::{
    FORS_HEIGHT, FORS_TREES, HEIGHTS, MESSAGE_LABEL, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::{fors, wots};
use alloc::{vec, vec::Vec};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

/// Every level of a Merkle tree, leaves first, root last.
type Levels = Vec<Vec<Node>>;

const TOP_LAYER: usize = HEIGHTS.len() - 1;

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    sk_seed: Node,
    sk_prf: Node,
    public_key: [u8; PUBLIC_KEY_BYTES],
    hashes: Hashes,
    top: Levels,
}

impl SigningKey {
    /// Derives the key from its three seeds. `sk_seed` generates every secret value,
    /// `sk_prf` generates randomizers, and `pk_seed` is public.
    ///
    /// Builds the top tree, which takes about as long as one signature.
    #[must_use]
    pub fn from_seeds(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let mut key = Self {
            sk_seed,
            sk_prf,
            public_key: [0; PUBLIC_KEY_BYTES],
            hashes: Hashes::new(&pk_seed),
            top: Vec::new(),
        };
        key.top = key.tree(Position::new(TOP_LAYER, 0));
        key.public_key[..N].copy_from_slice(&pk_seed);
        key.public_key[N..].copy_from_slice(root(&key.top));
        key
    }

    /// The public seed followed by the hypertree root.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public_key
    }

    /// Signs the exact `message` bytes.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.sign_with(
            message,
            |grind| grind == 0,
            |_layer, sum| sum == WOTS_DIGIT_SUM,
        )
    }

    /// Signs with the first randomizer whose grinding bits satisfy `grind_ok` and, in each
    /// layer, the first counter whose digit sum satisfies `sum_ok`. Tests use this to build
    /// signatures that break one of the two rules and nothing else.
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        grind_ok: impl Fn(u32) -> bool,
        sum_ok: impl Fn(usize, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let (randomizer, digest) = self.randomizer(message, grind_ok);
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend(randomizer);

        let mut signed = self.fors_sign(&digest, &mut out);
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            self.wots_sign(key, &signed, |sum| sum_ok(layer, sum), &mut out);
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                rebuilt = self.tree(key);
                &rebuilt
            };
            out.extend(sibling_path(levels, key.leaf).flatten());
            signed = *root(levels);
            index = key.tree;
        }
        out.try_into().expect("the fields add up to a signature")
    }

    /// Tries counters from zero until the message digest has its required zero bits.
    fn randomizer(&self, message: &[u8], accept: impl Fn(u32) -> bool) -> (Node, MessageDigest) {
        let mut mac =
            Hmac::<Sha512>::new_from_slice(&self.sk_prf).expect("HMAC takes a key of any length");
        mac.update(&self.public_key[..N]);
        mac.update(MESSAGE_LABEL);
        mac.update(message);
        for counter in 0..=u32::MAX {
            let tag = mac.clone().chain_update(counter.to_be_bytes()).finalize();
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag.into_bytes()[..N]);
            let digest = message_digest(&randomizer, &self.public_key, message);
            if accept(digest.grind) {
                return (randomizer, digest);
            }
        }
        unreachable!("one counter in 256 is accepted on average")
    }

    /// Appends sixteen FORS proofs and returns the FORS public key.
    fn fors_sign(&self, digest: &MessageDigest, out: &mut Vec<u8>) -> Node {
        let key = Position::new(0, digest.index);
        let mut roots = [[0; N]; FORS_TREES];
        for (tree, root_slot) in roots.iter_mut().enumerate() {
            let first = fors::first_leaf(tree);
            let secret = |leaf: u32| {
                let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
                self.hashes.f(address, &self.sk_seed)
            };
            let leaves = (0..1 << FORS_HEIGHT)
                .map(|leaf| self.hashes.f(key.fors_node(0, first + leaf), &secret(leaf)))
                .collect();
            let levels = merkle_levels(&self.hashes, leaves, |height, index| {
                key.fors_node(height, (first >> height) + index)
            });
            let chosen = digest.fors_leaves[tree];
            out.extend(secret(chosen));
            out.extend(sibling_path(&levels, chosen).flatten());
            *root_slot = *root(&levels);
        }
        fors::compress_roots(&self.hashes, key, &roots)
    }

    fn wots_secret(&self, key: Position, chain: usize) -> Node {
        let address = key.address(Kind::WotsSecret, [key.leaf, chain as u32, 0]);
        self.hashes.f(address, &self.sk_seed)
    }

    fn wots_public_key(&self, key: Position) -> Node {
        let endpoints: [Node; WOTS_CHAINS] = core::array::from_fn(|chain| {
            let secret = self.wots_secret(key, chain);
            wots::chain(&self.hashes, key, chain, secret, 0, WOTS_MAX_DIGIT)
        });
        wots::compress_endpoints(&self.hashes, key, &endpoints)
    }

    /// Appends the one-time signature of `message` under the key at `key`, trying counters
    /// from zero until the digit sum satisfies `sum_ok`.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        sum_ok: impl Fn(u32) -> bool,
        out: &mut Vec<u8>,
    ) {
        let (counter, digits) = (0..=u32::MAX)
            .find_map(|counter| {
                let counter = counter.to_be_bytes();
                let digits = wots::digits(&self.hashes, key, message, &counter);
                sum_ok(wots::digit_sum(&digits)).then_some((counter, digits))
            })
            .expect("about one counter in 893 has the required digit sum");
        out.extend(counter);
        for (chain, digit) in digits.into_iter().enumerate() {
            let secret = self.wots_secret(key, chain);
            out.extend(wots::chain(&self.hashes, key, chain, secret, 0, digit));
        }
    }

    /// Builds the whole hypertree tree that contains `key`.
    fn tree(&self, key: Position) -> Levels {
        let leaves = (0..1 << HEIGHTS[key.layer])
            .map(|leaf| self.wots_public_key(Position { leaf, ..key }))
            .collect();
        merkle_levels(&self.hashes, leaves, |height, index| {
            key.tree_node(height, index)
        })
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

fn merkle_levels(
    hashes: &Hashes,
    leaves: Vec<Node>,
    address_at: impl Fn(u32, u32) -> Address,
) -> Levels {
    let mut levels = vec![leaves];
    for height in 1.. {
        let below = &levels[levels.len() - 1];
        if below.len() == 1 {
            break;
        }
        let parents = below
            .chunks_exact(2)
            .zip(0..)
            .map(|(pair, index)| hashes.t(address_at(height, index), pair))
            .collect();
        levels.push(parents);
    }
    levels
}

/// The sibling of `leaf` and of each of its ancestors below the root, lowest first.
fn sibling_path(levels: &Levels, leaf: u32) -> impl Iterator<Item = &Node> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(move |(height, nodes)| &nodes[((leaf >> height) ^ 1) as usize])
}

fn root(levels: &Levels) -> &Node {
    &levels[levels.len() - 1][0]
}
