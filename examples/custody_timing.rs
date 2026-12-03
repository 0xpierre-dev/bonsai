//! Time custody setup and signing. Run the release build on four available x86-64 vCPUs.
use std::time::Instant;
use zpq_sha2_160::{verify, KeyMode, SigningKey};

fn main() {
    let workers = std::thread::available_parallelism().unwrap().get();
    assert_eq!(
        workers, 4,
        "select four CPUs before running this measurement"
    );
    assert_eq!(std::env::consts::ARCH, "x86_64");
    let start = Instant::now();
    let key = SigningKey::from_seeds(KeyMode::Custody, [1; 20], [2; 20], [3; 20]);
    let setup = start.elapsed().as_secs_f64();
    println!("message,setup_s,sign_s,signature_bytes");
    for number in 130u32..160 {
        let mut message = b"ZPQ-SHA2-160 fixture message no.".to_vec();
        message.extend(number.to_be_bytes());
        let start = Instant::now();
        let signature = key.sign(&message);
        let signing = start.elapsed().as_secs_f64();
        assert!(verify(&key.public_key(), &message, &signature));
        println!("{number},{setup:.6},{signing:.6},{}", signature.len());
    }
}
