//! Authenticated companion cache for the two unpruned bottom trees.
use super::*;

const MAX_HEIGHT: usize = 7;
const MAX_LEAVES: usize = 1 << MAX_HEIGHT;

impl Key {
    fn cache_tag(&self, secret: &[u8; 32], layer: u8, tree: u32, root: &Node) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(b"PQ-B160/mixed-SHA2/16x9/9677/w8/sum229/root/v1");
        mac.update(&self.public_key());
        mac.update(&[CACHE_LAYOUT_ID, layer]);
        mac.update(&tree.to_be_bytes());
        mac.update(root);
        mac
    }
}

impl Stream {
    fn cache_position(&self, layer: u8) -> Option<(u32, u32, WotsHash)> {
        // At this point the signed child has been converted to its public leaf locally.
        if !self.path_accepted || layer > 1 || self.piece != FORS_TREES + 2 + 2 * usize::from(layer)
        {
            return None;
        }
        let heights = HEIGHTS;
        let shift: u32 = heights[..usize::from(layer)]
            .iter()
            .copied()
            .map(u32::from)
            .sum();
        let height = heights[usize::from(layer)];
        let index = self.address >> shift;
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let mut address = tree_address(u32::from(layer), tree);
        address.key_pair_adrs.set(leaf);
        Some((tree, leaf, address))
    }

    /// Generates all public leaves locally and certifies only their computed root.
    pub fn fill_cache(
        &mut self,
        key: &Key,
        secret: &[u8; 32],
        layer: u8,
        leaves: &mut [u8; MAX_LEAVES * N],
    ) -> Option<([u8; MAX_HEIGHT * N + 32], usize, usize)> {
        let (tree, leaf, address) = self.cache_position(layer)?;
        let height = usize::from(HEIGHTS[usize::from(layer)]);
        let count = 1 << height;
        let path_bytes = height * N;
        let mut nodes: [Node; MAX_LEAVES] = core::array::from_fn(|_| Node::default());
        for i in 0..count {
            let node = if i as u32 == leaf {
                self.message.clone()
            } else {
                key.xmss_node(&address, 0, i as u32)
            };
            leaves[i * N..(i + 1) * N].copy_from_slice(&node);
            nodes[i] = node;
        }
        let mut entry = [0; MAX_HEIGHT * N + 32];
        for h in 0..height {
            entry[h * N..(h + 1) * N].copy_from_slice(&nodes[(leaf as usize >> h) ^ 1]);
            for i in 0..(count >> (h + 1)) {
                nodes[i] = key.parent(
                    &address,
                    (h + 1) as u32,
                    i as u32,
                    &nodes[2 * i],
                    &nodes[2 * i + 1],
                );
            }
        }
        entry[path_bytes..path_bytes + 32].copy_from_slice(
            &key.cache_tag(secret, layer, tree, &nodes[0])
                .finalize()
                .into_bytes(),
        );
        self.message = nodes[0].clone();
        self.piece += 1;
        Some((entry, path_bytes + 32, count * N))
    }

    /// Advances to the parent signing layer only after verifying the addressed root.
    pub fn use_cache(
        &mut self,
        key: &Key,
        secret: &[u8; 32],
        layer: u8,
        entry: &[u8],
    ) -> Option<()> {
        let (tree, leaf, address) = self.cache_position(layer)?;
        let path_bytes = usize::from(HEIGHTS[usize::from(layer)]) * N;
        if entry.len() != path_bytes + 32 {
            return None;
        }
        let (path, tag) = entry.split_at(path_bytes);
        let mut node = self.message.clone();
        for (h, bytes) in path.chunks_exact(N).enumerate() {
            node = key.join(
                &address,
                h as u32,
                leaf >> h,
                &node,
                &Node::try_from(bytes).ok()?,
            );
        }
        key.cache_tag(secret, layer, tree, &node)
            .verify_slice(tag)
            .ok()?;
        self.message = node;
        self.piece += 1;
        Some(())
    }
}
