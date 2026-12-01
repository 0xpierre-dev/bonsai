use pq_transparent_hash_scheme::verify;
use std::{fs, path::Path};

fn vector(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(name),
    )
    .unwrap()
}

#[test]
fn accepts_ten_original_hardware_signatures() {
    let key = vector("pk.bin");
    for i in 130..140 {
        assert!(
            verify(
                &key,
                &vector(&format!("{i}.msg")),
                &vector(&format!("{i}.sig"))
            ),
            "vector {i}"
        );
    }
}

#[test]
fn rejects_malformed_and_mismatched_inputs() {
    let key = vector("pk.bin");
    let msg = vector("130.msg");
    let sig = vector("130.sig");
    for n in [0, 1, 39, 41] {
        let mut k = key.clone();
        k.resize(n, 0);
        assert!(!verify(&k, &msg, &sig));
    }
    for n in [0, 1, 8135, 8137] {
        let mut s = sig.clone();
        s.resize(n, 0);
        assert!(!verify(&key, &msg, &s));
    }
    for offset in [0, 20] {
        let mut k = key.clone();
        k[offset] ^= 1;
        assert!(!verify(&k, &msg, &sig));
    }
    for offset in [0, 20, 3220, 3224, 8135] {
        let mut s = sig.clone();
        s[offset] ^= 1;
        assert!(!verify(&key, &msg, &s));
    }
    assert!(!verify(&key, &vector("131.msg"), &sig));
    assert!(!verify(&key, &[], &sig));
}
