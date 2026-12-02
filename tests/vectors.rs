//! Checks of the public verifier against the checked-in signatures.
use std::{fs, path::Path};
use zpq_sha2_160::{verify, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

fn vector(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(name),
    )
    .unwrap()
}

#[test]
fn accepts_the_ten_fixture_signatures() {
    let key = vector("pk.bin");
    for number in 130..140 {
        let message = vector(&format!("{number}.msg"));
        let signature = vector(&format!("{number}.sig"));
        assert!(verify(&key, &message, &signature), "vector {number}");
    }
}

#[test]
fn rejects_a_change_to_any_byte() {
    let key = vector("pk.bin");
    let message = vector("130.msg");
    let signature = vector("130.sig");
    assert_eq!(key.len(), PUBLIC_KEY_BYTES);
    assert_eq!(signature.len(), SIGNATURE_BYTES);
    for position in 0..signature.len() {
        let mut changed = signature.clone();
        changed[position] ^= 1 << (position % 8);
        assert!(
            !verify(&key, &message, &changed),
            "signature byte {position}"
        );
    }
    for position in 0..key.len() {
        let mut changed = key.clone();
        changed[position] ^= 1 << (position % 8);
        assert!(
            !verify(&changed, &message, &signature),
            "public key byte {position}"
        );
    }
    for position in 0..message.len() {
        let mut changed = message.clone();
        changed[position] ^= 1 << (position % 8);
        assert!(
            !verify(&key, &changed, &signature),
            "message byte {position}"
        );
    }
}

#[test]
fn rejects_wrong_lengths() {
    let key = vector("pk.bin");
    let message = vector("130.msg");
    let signature = vector("130.sig");
    for length in [0, 1, PUBLIC_KEY_BYTES - 1, PUBLIC_KEY_BYTES + 1] {
        let mut resized = key.clone();
        resized.resize(length, 0);
        assert!(!verify(&resized, &message, &signature));
    }
    for length in [0, 1, SIGNATURE_BYTES - 1, SIGNATURE_BYTES + 1] {
        let mut resized = signature.clone();
        resized.resize(length, 0);
        assert!(!verify(&key, &message, &resized));
    }
    assert!(!verify(&key, &[], &signature));
}
