//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key and message always give the same signature. The
//! signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its seeds on
//! drop but is not hardened against side channels or fault injection.
use crate::backend::{Backend, Hmac, Signer, State};
use crate::hash::{message_digest, Address, Hashes, Kind, MessageDigest, Node, Position};
use crate::params::{
    FORS_HEIGHT, FORS_TREES, HEIGHTS, KEY_LABEL, LIVE_HEIGHTS, MESSAGE_LABEL, N, PARAMETER_BLOCK,
    PRUNED_NODE_LABEL, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_CHAINS,
    WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
#[cfg(feature = "trace")]
use crate::trace::KeygenTrace;
use crate::trace::{SignTrace, Stopwatch, TreeTrace};
use crate::{fors, wots};
use alloc::{vec, vec::Vec};
use zeroize::Zeroize;

/// HMAC-SHA512 on the signer's SHA-512 core.
type SignerHmac = Hmac<<Signer as Backend>::Long>;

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

/// Derives SK.seed (role 0) and SK.prf (role 1) from both secret inputs. The HMAC key is the
/// first input followed by the second, so changing either input changes both secrets. The HMAC
/// message is the key label, the mode and role bytes, then the SHA-512 hash of the parameter
/// block, so a change to any parameter or label also gives unrelated secrets.
pub(crate) fn derive_secrets(mut first: Node, mut second: Node, mode: KeyMode) -> (Node, Node) {
    let mut key = [0; 2 * N];
    key[..N].copy_from_slice(&first);
    key[N..].copy_from_slice(&second);
    first.zeroize();
    second.zeroize();
    let parameters = <Signer as Backend>::Long::new().hash(&[&PARAMETER_BLOCK]);
    let derive = |role: u8| -> Node {
        let mut mac = SignerHmac::new(&key);
        mac.update(KEY_LABEL);
        mac.update(&[mode as u8, role]);
        mac.update(&parameters);
        mac.finalize()[..N].try_into().unwrap()
    };
    let secrets = (derive(0), derive(1));
    key.zeroize();
    secrets
}

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    mode: KeyMode,
    sk_seed: Node,
    sk_prf: Node,
    public_key: [u8; PUBLIC_KEY_BYTES],
    hashes: Hashes<Signer>,
    top: Levels,
}

impl SigningKey {
    /// Derives the key from its three seeds. `sk_seed` and `sk_prf` are secret and together
    /// derive every secret value and randomizer. Choose a fresh uniform `pk_seed` for each
    /// key, or derive it with a keyed pseudorandom function on a path unique to that key.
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

    /// [`Self::from_seeds`], also timing each phase of the key setup with `clock`, which
    /// returns nanoseconds. Gives the same key.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn from_seeds_traced(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        clock: &mut dyn FnMut() -> u64,
    ) -> (Self, KeygenTrace) {
        #[cfg(feature = "std")]
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        #[cfg(not(feature = "std"))]
        let workers = 1;
        let mut stopwatch = Stopwatch::new(clock);
        let (sk_seed, sk_prf) = derive_secrets(sk_seed, sk_prf, mode);
        let secrets_ns = stopwatch.lap();
        let (key, top) =
            Self::build_derived(mode, sk_seed, sk_prf, pk_seed, workers, &mut stopwatch);
        (key, KeygenTrace { secrets_ns, top })
    }

    pub(crate) fn build(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        let (sk_seed, sk_prf) = derive_secrets(sk_seed, sk_prf, mode);
        Self::build_derived(
            mode,
            sk_seed,
            sk_prf,
            pk_seed,
            workers,
            &mut Stopwatch::off(),
        )
        .0
    }

    /// Builds the key from the derived secret seeds, timing the top tree with `stopwatch`.
    fn build_derived(
        mode: KeyMode,
        sk_seed: Node,
        sk_prf: Node,
        pk_seed: Node,
        workers: usize,
        stopwatch: &mut Stopwatch,
    ) -> (Self, TreeTrace) {
        let mut key = Self {
            mode,
            sk_seed,
            sk_prf,
            public_key: [0; PUBLIC_KEY_BYTES],
            hashes: Hashes::<Signer>::new(&pk_seed),
            top: Vec::new(),
        };
        let top = Position::new(TOP_LAYER, 0);
        key.public_key[..N].copy_from_slice(&pk_seed);
        let workers = if mode == KeyMode::Custody { workers } else { 1 };
        let (levels, trace) = key.tree(top, workers, stopwatch);
        key.top = levels;
        key.public_key[N..].copy_from_slice(root(&key.top));
        (key, trace)
    }

    /// The public seed followed by the hypertree root.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public_key
    }

    /// Signs the exact `message` bytes. The caller enforces the lifetime budget across all
    /// copies and restores of this key: 2^21 signatures in regular mode or 2^28 in custody mode.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        self.sign_choosing(message, honest_counter, &mut Stopwatch::off(), &mut trace)
    }

    /// [`Self::sign`], also timing each phase of the signature with `clock`, which returns
    /// nanoseconds. Gives the same signature.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn sign_traced(
        &self,
        message: &[u8],
        clock: &mut dyn FnMut() -> u64,
    ) -> ([u8; SIGNATURE_BYTES], SignTrace) {
        let mut trace = SignTrace::default();
        let signature = self.sign_choosing(
            message,
            honest_counter,
            &mut Stopwatch::new(clock),
            &mut trace,
        );
        (signature, trace)
    }

    /// Every level of the prepared top tree, leaves first.
    #[cfg(test)]
    pub(crate) fn top_levels(&self) -> &[Vec<Node>] {
        &self.top
    }

    /// Signs with another rule for accepting a one-time counter, so tests can build signatures
    /// that break or bend that rule in one layer. Only test builds have it: an honest signer
    /// always takes the smallest qualifying counter.
    #[cfg(test)]
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        self.sign_choosing(message, sum_ok, &mut Stopwatch::off(), &mut trace)
    }

    /// Signs, giving each layer the first counter from zero upward that `sum_ok` accepts,
    /// and times each phase with `stopwatch` into `trace`. Returning only the signature keeps
    /// one copy of it on the stack, which small devices need.
    fn sign_choosing(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
        stopwatch: &mut Stopwatch,
        trace: &mut SignTrace,
    ) -> [u8; SIGNATURE_BYTES] {
        let (randomizer, digest, tries) = self.randomizer(message);
        trace.randomizer_ns = stopwatch.lap();
        trace.randomizer_tries = tries;
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend(randomizer);

        let mut signed = self.fors_sign(&digest, &mut out);
        trace.fors_ns = stopwatch.lap();
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            let (search_ns, tries) = self.wots_sign(
                key,
                &signed,
                |clear, sum| sum_ok(layer, clear, sum),
                &mut out,
                stopwatch,
            );
            trace.wots_search_ns[layer] = search_ns;
            trace.wots_tries[layer] = tries;
            trace.wots_chains_ns[layer] = stopwatch.lap();
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                let (levels, tree) = self.tree(key, 1, stopwatch);
                trace.lower_trees[layer] = tree;
                rebuilt = levels;
                &rebuilt
            };
            out.extend(sibling_path(levels, key.leaf).flatten());
            signed = *root(levels);
            index = key.tree;
            trace.paths_ns += stopwatch.lap();
        }
        out.try_into().expect("the fields add up to a signature")
    }

    /// Tries counters from zero until the position belongs to the prepared top tree. The HMAC
    /// takes the message, so the randomizer depends on it through the secret key. The counter
    /// comes last, so the HMAC state after the message is computed once and each trial appends
    /// four bytes.
    /// Returns the randomizer, its message digest and how many randomizers it tried.
    fn randomizer(&self, message: &[u8]) -> (Node, MessageDigest, u32) {
        let mut mac = SignerHmac::new(&self.sk_prf);
        mac.update(&self.public_key[..N]);
        mac.update(MESSAGE_LABEL);
        mac.update(message);
        for counter in 0..=u32::MAX {
            let mut attempt = mac.clone();
            attempt.update(&counter.to_be_bytes());
            let tag = attempt.finalize();
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag[..N]);
            let digest = message_digest::<Signer>(&randomizer, &self.public_key, message);
            if digest.grind == 0
                && (self.mode == KeyMode::Custody || digest.index & PRUNED_POSITION_BITS == 0)
            {
                return (randomizer, digest, counter.saturating_add(1));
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
            let chosen = digest.fors_leaves[tree];
            let (tree_root, path) = self.fors_tree(key, first, chosen);
            out.extend(self.fors_secret(key, first, chosen));
            out.extend(path.iter().flatten());
            *root_slot = tree_root;
        }
        fors::compress_roots(&self.hashes, key, &roots)
    }

    /// The secret value of leaf `leaf` of the FORS tree whose first leaf is `first`.
    fn fors_secret(&self, key: Position, first: u32, leaf: u32) -> Node {
        let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
        self.hashes.f(address, &self.sk_seed)
    }

    /// Builds the FORS tree whose first leaf is `first` one leaf at a time, holding one waiting
    /// left node per height instead of every level, and returns its root and the sibling path
    /// of leaf `chosen`, lowest sibling first. It hashes the same nodes at the same addresses as
    /// building every level, only in a different order, so the output is the same.
    fn fors_tree(&self, key: Position, first: u32, chosen: u32) -> (Node, [Node; FORS_HEIGHT]) {
        let mut path = [[0; N]; FORS_HEIGHT];
        let mut waiting = [[0; N]; FORS_HEIGHT];
        let mut tree_root = [0; N];
        for leaf in 0..1u32 << FORS_HEIGHT {
            let secret = self.fors_secret(key, first, leaf);
            let mut node = self.hashes.f(key.fors_node(0, first + leaf), &secret);
            let (mut height, mut index) = (0, leaf);
            loop {
                if height == FORS_HEIGHT {
                    tree_root = node;
                    break;
                }
                if index == (chosen >> height) ^ 1 {
                    path[height] = node;
                }
                if index & 1 == 0 {
                    waiting[height] = node;
                    break;
                }
                index >>= 1;
                height += 1;
                node = self.hashes.t(
                    key.fors_node(height as u32, (first >> height) + index),
                    &[waiting[height - 1], node],
                );
            }
        }
        (tree_root, path)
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
    /// from zero until the digit sum satisfies `sum_ok`. The search runs in order on one
    /// thread, so the honest signer always emits the smallest qualifying counter. A one-time
    /// key that released a second set of digits would be close to forgeable.
    ///
    /// Returns the time the search took by `stopwatch`, and how many counters it tried.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        sum_ok: impl Fn(bool, u32) -> bool,
        out: &mut Vec<u8>,
        stopwatch: &mut Stopwatch,
    ) -> (u64, u32) {
        let mut search = wots::DigitSearch::new(&self.hashes.pk_seed, key, message);
        let (counter, words) = (0..=u32::MAX)
            .find_map(|counter| {
                let counter = counter.to_be_bytes();
                let (clear, sum, words) = search.try_counter(&counter);
                sum_ok(clear, sum).then_some((counter, words))
            })
            .expect("one-time counter exhausted");
        let search_ns = stopwatch.lap();
        out.extend(counter);
        for (chain, digit) in wots::digits_from_words(&words).into_iter().enumerate() {
            let secret = self.wots_secret(key, chain);
            out.extend(wots::chain(&self.hashes, key, chain, secret, 0, digit));
        }
        (search_ns, u32::from_be_bytes(counter).saturating_add(1))
    }

    /// Build the live part of this tree, then fold in each omitted right sibling, timing each
    /// of the three with `stopwatch`.
    fn tree(
        &self,
        key: Position,
        workers: usize,
        stopwatch: &mut Stopwatch,
    ) -> (Levels, TreeTrace) {
        let full = HEIGHTS[key.layer];
        let live = match self.mode {
            KeyMode::Regular => LIVE_HEIGHTS[key.layer],
            KeyMode::Custody => full,
        };
        let leaves = self.leaves(key, live, workers);
        let leaves_ns = stopwatch.lap();
        let mut levels = merkle_levels(&self.hashes, leaves, |h, i| key.tree_node(h, i));
        let merkle_ns = stopwatch.lap();
        for h in live..full {
            let mut mac = SignerHmac::new(&self.sk_prf);
            mac.update(&self.public_key[..N]);
            mac.update(PRUNED_NODE_LABEL);
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            pair.push(mac.finalize()[..N].try_into().unwrap());
            let parent = self.hashes.t(key.tree_node(h as u32 + 1, 0), pair);
            levels.push(vec![parent]);
        }
        let trace = TreeTrace {
            leaves_ns,
            merkle_ns,
            pruned_ns: stopwatch.lap(),
        };
        (levels, trace)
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

/// The rule an honest signer applies in every layer: the leading bit clear and the digits at
/// the required sum.
fn honest_counter(_layer: usize, clear: bool, sum: u32) -> bool {
    clear && sum == WOTS_DIGIT_SUM
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

fn merkle_levels(
    hashes: &Hashes<Signer>,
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

#[cfg(test)]
mod streamed_fors_tests {
    use super::*;

    /// Streaming a FORS tree gives the root and sibling path that building every level gives,
    /// for every leaf a signature can choose.
    #[test]
    fn streamed_fors_tree_matches_every_level_built() {
        let key = SigningKey::from_seeds(KeyMode::Regular, [1; N], [2; N], [3; N]);
        for (tree, index) in [(0, 0x1234_5678), (FORS_TREES - 1, 0xffff_ff00)] {
            let position = Position::new(0, index);
            let first = fors::first_leaf(tree);
            let leaves = (0..1 << FORS_HEIGHT)
                .map(|leaf| {
                    let secret = key.fors_secret(position, first, leaf);
                    key.hashes.f(position.fors_node(0, first + leaf), &secret)
                })
                .collect();
            let levels = merkle_levels(&key.hashes, leaves, |height, index| {
                position.fors_node(height, (first >> height) + index)
            });
            for chosen in 0..1 << FORS_HEIGHT {
                let (tree_root, path) = key.fors_tree(position, first, chosen);
                assert_eq!(tree_root, *root(&levels), "leaf {chosen}");
                assert!(
                    path.iter().eq(sibling_path(&levels, chosen)),
                    "leaf {chosen}"
                );
            }
        }
    }
}
