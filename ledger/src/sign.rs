//! Stream a public test signature over short APDUs.
use crate::{
    fixture,
    scheme::{Key, Stream, MAX_PIECE_BYTES, N},
};
pub const CHUNK_BYTES: usize = 255;
pub struct Signer {
    session: Option<(Key, Option<Stream>)>,
    cache_secret: [u8; 32],
    public_leaves: [u8; 128 * N],
    public_leaves_len: usize,
    piece: [u8; MAX_PIECE_BYTES],
    piece_len: usize,
    sent: usize,
}

impl Signer {
    pub const fn new() -> Self {
        Signer {
            session: None,
            cache_secret: [0; 32],
            public_leaves: [0; 128 * N],
            public_leaves_len: 0,
            piece: [0; MAX_PIECE_BYTES],
            piece_len: 0,
            sent: 0,
        }
    }

    /// Writes the next chunk of the signature to `out` and returns its length: 0 once the
    /// whole signature has been sent, `None` when no signature was started.
    pub fn next_chunk(&mut self, out: &mut [u8; CHUNK_BYTES]) -> Option<usize> {
        if self.sent == self.piece_len {
            self.sent = 0;
            self.piece_len = {
                let (key, stream) = self.session.as_mut()?;
                stream
                    .as_mut()?
                    .next_piece(key, &mut self.piece)
                    .unwrap_or(0)
            };
        }
        let len = (self.piece_len - self.sent).min(CHUNK_BYTES);
        out[..len].copy_from_slice(&self.piece[self.sent..self.sent + len]);
        self.sent += len;
        Some(len)
    }

    pub fn keygen(&mut self, iteration: u32) -> [u8; 2 * N] {
        ledger_device_sdk::random::rand_bytes(&mut self.cache_secret);
        self.sent = 0;
        self.piece_len = 0;
        self.public_leaves_len = 0;
        let key = Key::new(
            fixture::seed(5, iteration),
            fixture::seed(6, iteration),
            fixture::seed(7, iteration),
        );
        let pk = key.public_key();
        self.session = Some((key, None));
        pk
    }

    pub fn start(&mut self, iteration: u32) -> Option<u16> {
        let (key, current) = self.session.as_mut()?;
        *current = None;
        self.sent = 0;
        self.piece_len = 0;
        self.public_leaves_len = 0;
        let stream = key.start(&fixture::message(iteration))?;
        let index = stream.top_index(key);
        *current = Some(stream);
        Some(index)
    }

    pub fn fill_cache(&mut self, layer: u8) -> Option<([u8; 7 * N + 32], usize)> {
        if self.sent != self.piece_len {
            return None;
        }
        match &mut self.session {
            Some((key, Some(stream))) => {
                let (entry, length, leaf_bytes) =
                    stream.fill_cache(key, &self.cache_secret, layer, &mut self.public_leaves)?;
                self.public_leaves_len = leaf_bytes;
                Some((entry, length))
            }
            _ => None,
        }
    }
    pub fn use_cache(&mut self, layer: u8, entry: &[u8]) -> Option<()> {
        if self.sent != self.piece_len {
            return None;
        }
        match &mut self.session {
            Some((key, Some(stream))) => stream.use_cache(key, &self.cache_secret, layer, entry),
            _ => None,
        }
    }
    pub fn public_leaf_page(&self, page: u8) -> Option<&[u8]> {
        self.public_leaves[..self.public_leaves_len]
            .chunks(12 * N)
            .nth(usize::from(page))
    }

    pub fn balanced_path(&mut self, path: &[u8], more: bool) -> bool {
        match &mut self.session {
            Some((key, Some(stream))) => stream.accept_top_path(key, path, more),
            _ => false,
        }
    }
}
