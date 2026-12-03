//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::hash::{
    binding_digest, message_digest, Address, Hashes, Kind, MessageDigest, Node, Position,
};
use crate::params::{
    FORS_HEIGHT, FORS_TREES, HEIGHTS, LIVE_HEIGHT, MESSAGE_LABEL, N, PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES, TOTAL_HEIGHT, WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::{fors, wots};
use alloc::{vec, vec::Vec};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

/// Every level of a Merkle tree, leaves first, root last.
type Levels = Vec<Vec<Node>>;

const TOP_LAYER: usize = HEIGHTS.len() - 1;

/// Selects the top tree built from the input seeds. Both modes share a verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyMode {
    Regular = 0,
    Custody = 1,
}

fn derive_secret(mut input: Node, mode: KeyMode, role: u8) -> Node {
    let mut mac = Hmac::<Sha512>::new_from_slice(&input).unwrap();
    input.zeroize();
    mac.update(b"ZPQ-SHA2-160/7860/key/v1");
    mac.update(&[mode as u8, role]);
    mac.finalize().into_bytes()[..N].try_into().unwrap()
}

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    mode: KeyMode,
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
    /// Regular setup builds 512 leaves. Custody setup distributes the full top
    /// tree across available CPUs when built with the default standard-library support.
    #[must_use]
    pub fn from_seeds(mode: KeyMode, sk_seed: Node, sk_prf: Node, pk_seed: Node) -> Self {
        #[cfg(feature = "std")]
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        #[cfg(not(feature = "std"))]
        let workers = 1;
        Self::build(mode, sk_seed, sk_prf, pk_seed, workers)
    }

    pub(crate) fn build(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        let mut key = Self {
            mode,
            sk_seed: derive_secret(sk_seed, mode, 0),
            sk_prf: derive_secret(sk_prf, mode, 1),
            public_key: [0; PUBLIC_KEY_BYTES],
            hashes: Hashes::new(&pk_seed),
            top: Vec::new(),
        };
        let top = Position::new(TOP_LAYER, 0);
        key.public_key[..N].copy_from_slice(&pk_seed);
        key.top = key.tree(top, if mode == KeyMode::Custody { workers } else { 1 });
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
        self.sign_with(message, |_layer, clear, sum| clear && sum == WOTS_DIGIT_SUM)
    }

    /// Tests can select a counter with the wrong digit sum in exactly one layer.
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let binding = binding_digest(&self.public_key, message);
        let (randomizer, digest) = self.randomizer(&binding);
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend(randomizer);

        let mut signed = self.fors_sign(&digest, &mut out);
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            self.wots_sign(
                key,
                &signed,
                |clear, sum| sum_ok(layer, clear, sum),
                &mut out,
            );
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                rebuilt = self.tree(key, 1);
                &rebuilt
            };
            out.extend(sibling_path(levels, key.leaf).flatten());
            signed = *root(levels);
            index = key.tree;
        }
        out.extend(binding);
        out.try_into().expect("the fields add up to a signature")
    }

    /// Tries counters from zero until the position belongs to the prepared top tree.
    fn randomizer(&self, message: &[u8]) -> (Node, MessageDigest) {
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
            let live_bits = TOTAL_HEIGHT - HEIGHTS[TOP_LAYER] + LIVE_HEIGHT;
            if digest.grind == 0
                && (self.mode == KeyMode::Custody
                    || (digest.index >> live_bits == 0 && digest.index & 0x8080 == 0))
            {
                return (randomizer, digest);
            }
        }
        unreachable!("randomizer counter exhausted")
    }

    /// Appends eighteen FORS proofs and returns the FORS public key.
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
        sum_ok: impl Fn(bool, u32) -> bool,
        out: &mut Vec<u8>,
    ) {
        let (counter, digits) = (0..=u32::MAX)
            .find_map(|counter| {
                let counter = counter.to_be_bytes();
                let (clear, digits) = wots::digits(&self.hashes, key, message, &counter);
                sum_ok(clear, wots::digit_sum(&digits)).then_some((counter, digits))
            })
            .expect("one-time counter exhausted");
        out.extend(counter);
        for (chain, digit) in digits.into_iter().enumerate() {
            let secret = self.wots_secret(key, chain);
            out.extend(wots::chain(&self.hashes, key, chain, secret, 0, digit));
        }
    }

    /// Build the live part of this tree, then fold in each omitted right sibling.
    fn tree(&self, key: Position, workers: usize) -> Levels {
        let full = HEIGHTS[key.layer];
        let live = match self.mode {
            KeyMode::Regular if key.layer == TOP_LAYER => LIVE_HEIGHT,
            KeyMode::Regular => full - 1,
            KeyMode::Custody => full,
        };
        let mut levels = merkle_levels(&self.hashes, self.leaves(key, live, workers), |h, i| {
            key.tree_node(h, i)
        });
        for h in live..full {
            let mut mac = Hmac::<Sha512>::new_from_slice(&self.sk_prf).unwrap();
            mac.update(&self.public_key[..N]);
            mac.update(b"ZPQ-SHA2-160/pruned-node/v3");
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            pair.push(mac.finalize().into_bytes()[..N].try_into().unwrap());
            let parent = self.hashes.t(key.tree_node(h as u32 + 1, 0), pair);
            levels.push(vec![parent]);
        }
        levels
    }
    fn leaves(&self, key: Position, height: usize, workers: usize) -> Vec<Node> {
        let mut leaves = vec![[0; N]; 1 << height];
        let fill = |start: usize, chunk: &mut [Node]| {
            for (offset, node) in chunk.iter_mut().enumerate() {
                *node = self.wots_public_key(Position {
                    leaf: (start + offset) as u32,
                    ..key
                });
            }
        };
        #[cfg(feature = "std")]
        if workers > 1 {
            let chunk_size = leaves.len().div_ceil(workers);
            std::thread::scope(|scope| {
                for (i, chunk) in leaves.chunks_mut(chunk_size).enumerate() {
                    scope.spawn(move || fill(i * chunk_size, chunk));
                }
            });
            return leaves;
        }
        #[cfg(not(feature = "std"))]
        let _ = workers;
        fill(0, &mut leaves);
        leaves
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
