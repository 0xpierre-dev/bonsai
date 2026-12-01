use crate::{params::N, verify, SigningKey};
use std::{format, fs, path::Path, vec::Vec};

fn vector(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(name),
    )
    .unwrap()
}

/// The public seeds of the Ledger research firmware (`ledger/src/fixture.rs`).
fn fixture_seed(role: u8, key_number: u32) -> [u8; N] {
    let counter = key_number.to_le_bytes();
    core::array::from_fn(|i| (role ^ 0xc0) ^ counter[i % 4] ^ (i as u8).wrapping_mul(29))
}

fn fixture_key(key_number: u32) -> SigningKey {
    SigningKey::from_seeds(
        fixture_seed(5, key_number),
        fixture_seed(6, key_number),
        fixture_seed(7, key_number),
    )
}

#[test]
fn reference_signer_reproduces_the_ledger_signatures() {
    let key = fixture_key(0);
    assert_eq!(key.public_key().as_slice(), vector("pk.bin"));
    for number in 130..140 {
        let message = vector(&format!("{number}.msg"));
        let signature = key.sign(&message);
        assert!(
            signature.as_slice() == vector(&format!("{number}.sig")),
            "signature {number} differs from the device output"
        );
        assert!(verify(&key.public_key(), &message, &signature));
    }
}
