//! Public deterministic fixture inputs used to reproduce the measured signatures.
pub fn seed(role: u8, iteration: u32) -> [u8; 20] {
    let counter = iteration.to_le_bytes();
    core::array::from_fn(|i| (role ^ 0xc0) ^ counter[i % 4] ^ (i as u8).wrapping_mul(29))
}

pub fn message(iteration: u32) -> [u8; 36] {
    let mut message = [0; 36];
    message[..32].copy_from_slice(&b"keystone pq signature benchmark message."[..32]);
    message[32..].copy_from_slice(&iteration.to_be_bytes());
    message
}
