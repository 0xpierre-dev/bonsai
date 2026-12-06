//! Time key setup and signing in both modes, on the fixture messages `custody_timing` signs.
//! The last line is a SHA-256 over every public key and signature, to compare builds.
use sha2::{Digest, Sha256};
use std::time::Instant;
use zpq_sha2_160::{verify, KeyMode, SigningKey};

fn main() {
    let workers = std::thread::available_parallelism().unwrap().get();
    println!("{}, {workers} CPUs", std::env::consts::ARCH);
    let mut output = Sha256::new();
    for (name, mode) in [("regular", KeyMode::Regular), ("custody", KeyMode::Custody)] {
        let start = Instant::now();
        let key = SigningKey::from_seeds(mode, [1; 20], [2; 20], [3; 20]);
        let setup = start.elapsed().as_secs_f64();
        output.update(key.public_key());
        let mut times = Vec::new();
        for number in 130u32..160 {
            let mut message = b"ZPQ-SHA2-160 fixture message no.".to_vec();
            message.extend(number.to_be_bytes());
            let start = Instant::now();
            let signature = key.sign(&message);
            times.push(start.elapsed().as_secs_f64() * 1000.0);
            assert!(verify(&key.public_key(), &message, &signature));
            output.update(signature);
        }
        times.sort_by(f64::total_cmp);
        // Nearest-rank p90 of 30 observations is the 27th.
        println!(
            "{name}: setup {setup:.3} s, signing median {:.2} ms, p90 {:.2} ms",
            (times[14] + times[15]) / 2.0,
            times[26]
        );
    }
    let digest: String = output
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("output {digest}");
}
