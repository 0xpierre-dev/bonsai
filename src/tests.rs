//! Tests of the reference signer, and the generator of the files under `vectors/`.
//!
//! `ZPQ_BLESS=1 cargo test` rewrites those files from the reference signer. Without it the
//! test fails if they differ.
use crate::hash::{fold_path, message_digest, Hashes, Position, Reader};
use crate::params::{
    FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_BYTES,
    WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::{fors, verify, wots, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    env, format, fs,
    path::PathBuf,
    string::{String, ToString},
    vec,
    vec::Vec,
};

type Seeds = [[u8; N]; 3];

/// The public seeds of the Ledger research firmware (`ledger/src/fixture.rs`).
fn fixture_seeds(key_number: u32) -> Seeds {
    let counter = key_number.to_le_bytes();
    [5, 6, 7].map(|role: u8| {
        core::array::from_fn(|i| (role ^ 0xc0) ^ counter[i % 4] ^ (i as u8).wrapping_mul(29))
    })
}

/// The numbered message the firmware signs.
fn fixture_message(number: u32) -> Vec<u8> {
    let mut message = b"ZPQ-SHA2-160 fixture message no.".to_vec();
    message.extend(number.to_be_bytes());
    message
}

fn counting_seeds() -> Seeds {
    [0, 1, 2].map(|seed| core::array::from_fn(|i| (seed * N + i) as u8))
}

fn key(seeds: Seeds) -> SigningKey {
    SigningKey::from_seeds(seeds[0], seeds[1], seeds[2])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Case {
    name: &'static str,
    comment: &'static str,
    valid: bool,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    /// Present when the signature is the reference signer's honest output.
    seeds: Option<Seeds>,
}

/// The values a verifier computes on the way to the root, for debugging an implementation.
/// Computing them enforces neither the grinding rule nor the digit sum.
struct Trace {
    grind: u32,
    fors_leaves: [u32; FORS_TREES],
    hypertree_index: u32,
    fors_public_key: [u8; N],
    /// The counter of each layer's one-time signature, bottom layer first.
    counters: [u32; HEIGHTS.len()],
    /// The sum of the digits that each counter gives.
    digit_sums: [u32; HEIGHTS.len()],
    layer_roots: [[u8; N]; HEIGHTS.len()],
}

fn trace(public_key: &[u8; PUBLIC_KEY_BYTES], message: &[u8], signature: &[u8]) -> Trace {
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut signature = Reader(signature);
    let digest = message_digest(&signature.node(), public_key, message);
    let fors_public_key = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut signed = fors_public_key;
    let mut index = digest.index;
    let mut counters = [0; HEIGHTS.len()];
    let mut digit_sums = [0; HEIGHTS.len()];
    let layer_roots = core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        let counter = signature.take(WOTS_COUNTER_BYTES);
        let digits = wots::digits(&hashes, key, &signed, counter);
        counters[layer] = u32::from_be_bytes(counter.try_into().unwrap());
        digit_sums[layer] = wots::digit_sum(&digits);
        let leaf = wots::public_key_from_digits(&hashes, key, &digits, &mut signature);
        let path = signature.take(HEIGHTS[layer] * N);
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
        signed
    });
    Trace {
        grind: digest.grind,
        fors_leaves: digest.fors_leaves,
        hypertree_index: digest.index,
        fors_public_key,
        counters,
        digit_sums,
        layer_roots,
    }
}

/// Names of the cases that break the digit-sum rule, by hypertree layer.
const DIGIT_SUM_CASES: [&str; HEIGHTS.len()] = [
    "digit-sum-wrong-in-layer-0",
    "digit-sum-wrong-in-layer-1",
    "digit-sum-wrong-in-layer-2",
    "digit-sum-wrong-in-layer-3",
];

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut honest = |name, comment, seeds: Seeds, message: Vec<u8>| {
        let key = key(seeds);
        let signature = key.sign(&message).to_vec();
        cases.push(Case {
            name,
            comment,
            valid: true,
            public_key: key.public_key().to_vec(),
            message,
            signature,
            seeds: Some(seeds),
        });
    };
    honest(
        "fixture-key-message-130",
        "The first message of the Ledger research firmware, also stored as 130.sig.",
        fixture_seeds(0),
        fixture_message(130),
    );
    honest(
        "empty-message",
        "A message of no bytes.",
        counting_seeds(),
        Vec::new(),
    );
    honest(
        "32-byte-message",
        "A message the size of a transaction digest.",
        counting_seeds(),
        (0..32).collect(),
    );
    honest(
        "long-message",
        "A 300-byte message under all-zero seeds.",
        [[0; N]; 3],
        (0..300).map(|i| (i * 7 % 256) as u8).collect(),
    );

    let seeds = counting_seeds();
    let signer = key(seeds);
    let public_key = signer.public_key().to_vec();
    let message: Vec<u8> = (0..32).collect();
    let signature = signer.sign(&message).to_vec();
    let mut invalid = |name, comment, public_key: &[u8], message: &[u8], signature: &[u8]| {
        cases.push(Case {
            name,
            comment,
            valid: false,
            public_key: public_key.to_vec(),
            message: message.to_vec(),
            signature: signature.to_vec(),
            seeds: None,
        });
    };

    invalid(
        "grinding-bits-not-zero",
        "Signed with a randomizer whose eight grinding bits are not zero. Every hash in the \
         signature is consistent and it recovers the right root, so only the grinding rule \
         rejects it.",
        &public_key,
        &message,
        &signer.sign_with(
            &message,
            |grind| grind != 0,
            |_layer, sum| sum == WOTS_DIGIT_SUM,
        ),
    );
    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        invalid(
            name,
            "Signed with a counter whose digits do not add up to 229 in one hypertree layer \
             (0 is the bottom layer). Every hash in the signature is consistent and it \
             recovers the right root, so only the digit-sum rule rejects it.",
            &public_key,
            &message,
            &signer.sign_with(
                &message,
                |grind| grind == 0,
                |at, sum| (sum == WOTS_DIGIT_SUM) != (at == layer),
            ),
        );
    }

    let first_wots = N + FORS_TREES * FORS_PROOF_BYTES;
    let flips = [
        (
            "randomizer-changed",
            "One bit of the randomizer changed.",
            0,
        ),
        (
            "fors-secret-changed",
            "One bit of the first FORS secret changed.",
            N,
        ),
        (
            "fors-path-changed",
            "One bit of the first FORS sibling changed.",
            2 * N,
        ),
        (
            "one-time-counter-changed",
            "One bit of the bottom layer's counter changed.",
            first_wots + WOTS_COUNTER_BYTES - 1,
        ),
        (
            "one-time-signature-changed",
            "One bit of the first chain value of the bottom layer changed.",
            first_wots + WOTS_COUNTER_BYTES,
        ),
        (
            "hypertree-path-changed",
            "One bit of the first hypertree sibling changed.",
            first_wots + WOTS_BYTES,
        ),
        (
            "last-byte-changed",
            "One bit of the last byte changed.",
            SIGNATURE_BYTES - 1,
        ),
    ];
    for (name, comment, position) in flips {
        let mut changed = signature.clone();
        changed[position] ^= 1;
        invalid(name, comment, &public_key, &message, &changed);
    }

    let mut other_message = message.clone();
    other_message[31] ^= 1;
    invalid(
        "message-changed",
        "A valid signature checked against a message that differs in one bit.",
        &public_key,
        &other_message,
        &signature,
    );
    invalid(
        "signature-one-byte-short",
        "A valid signature without its last byte.",
        &public_key,
        &message,
        &signature[..SIGNATURE_BYTES - 1],
    );
    let mut long = signature.clone();
    long.push(0);
    invalid(
        "signature-one-byte-long",
        "A valid signature followed by one extra byte.",
        &public_key,
        &message,
        &long,
    );
    for (name, comment, position) in [
        (
            "public-seed-changed",
            "One bit of the public seed changed.",
            0,
        ),
        (
            "public-root-changed",
            "One bit of the public root changed.",
            PUBLIC_KEY_BYTES - 1,
        ),
    ] {
        let mut changed = public_key.clone();
        changed[position] ^= 1;
        invalid(name, comment, &changed, &message, &signature);
    }
    invalid(
        "public-key-one-byte-short",
        "A valid signature checked against a public key without its last byte.",
        &public_key[..PUBLIC_KEY_BYTES - 1],
        &message,
        &signature,
    );
    invalid(
        "another-key",
        "A valid signature checked against the public key of the all-zero seeds.",
        &key([[0; N]; 3]).public_key(),
        &message,
        &signature,
    );
    cases
}

fn json(cases: &[Case]) -> String {
    let mut out = String::from("{\n  \"scheme\": \"ZPQ-SHA2-160\",\n");
    out += &format!("  \"public_key_bytes\": {PUBLIC_KEY_BYTES},\n");
    out += &format!("  \"signature_bytes\": {SIGNATURE_BYTES},\n  \"cases\": [\n");
    for (number, case) in cases.iter().enumerate() {
        let mut fields = vec![
            ("name", format!("\"{}\"", case.name)),
            ("comment", format!("\"{}\"", case.comment)),
            ("valid", case.valid.to_string()),
            ("public_key", format!("\"{}\"", hex(&case.public_key))),
            ("message", format!("\"{}\"", hex(&case.message))),
            ("signature", format!("\"{}\"", hex(&case.signature))),
        ];
        if let Some([sk_seed, sk_prf, pk_seed]) = case.seeds {
            let public_key = case.public_key.as_slice().try_into().unwrap();
            let trace = trace(public_key, &case.message, &case.signature);
            let roots: Vec<_> = trace.layer_roots.iter().map(|r| hex(r)).collect();
            fields.extend([
                ("sk_seed", format!("\"{}\"", hex(&sk_seed))),
                ("sk_prf", format!("\"{}\"", hex(&sk_prf))),
                ("pk_seed", format!("\"{}\"", hex(&pk_seed))),
                ("fors_leaves", format!("{:?}", trace.fors_leaves)),
                ("hypertree_index", trace.hypertree_index.to_string()),
                (
                    "fors_public_key",
                    format!("\"{}\"", hex(&trace.fors_public_key)),
                ),
                ("one_time_counters", format!("{:?}", trace.counters)),
                ("layer_roots", format!("[\"{}\"]", roots.join("\", \""))),
            ]);
        }
        let body: Vec<_> = fields
            .iter()
            .map(|(name, value)| format!("      \"{name}\": {value}"))
            .collect();
        let comma = if number + 1 == cases.len() { "" } else { "," };
        out += &format!("    {{\n{}\n    }}{comma}\n", body.join(",\n"));
    }
    out + "  ]\n}\n"
}

/// Every generated file under `vectors/`, by name.
fn vector_files() -> Vec<(String, Vec<u8>)> {
    let signer = key(fixture_seeds(0));
    let mut files = vec![("pk.bin".to_string(), signer.public_key().to_vec())];
    let mut sums = String::new();
    for number in 130..140 {
        let message = fixture_message(number);
        let signature = signer.sign(&message);
        sums += &format!("{}  {number}.sig\n", hex(&Sha256::digest(signature)));
        files.push((format!("{number}.msg"), message));
        files.push((format!("{number}.sig"), signature.to_vec()));
    }
    files.push(("SHA256SUMS".to_string(), sums.into_bytes()));
    files.push(("kat.json".to_string(), json(&cases()).into_bytes()));
    files
}

#[test]
fn vectors_on_disk_are_the_reference_signer_output() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    for (name, contents) in vector_files() {
        let path = directory.join(&name);
        if env::var_os("ZPQ_BLESS").is_some() {
            fs::write(&path, &contents).unwrap();
        }
        assert!(
            fs::read(&path).ok().as_deref() == Some(contents.as_slice()),
            "vectors/{name} is stale: run `ZPQ_BLESS=1 cargo test` and review the change"
        );
    }
}

#[test]
fn cases_verify_as_labelled() {
    for case in cases() {
        assert_eq!(
            verify(&case.public_key, &case.message, &case.signature),
            case.valid,
            "{}",
            case.name
        );
    }
}

/// The cases built to break one rule must be right in every other respect, or a verifier
/// that skipped that rule would still reject them for another reason.
#[test]
fn each_rule_case_breaks_only_its_rule() {
    let cases = cases();
    let trace_of = |name: &str| {
        let case = cases.iter().find(|case| case.name == name).unwrap();
        assert!(!case.valid, "{name}");
        let public_key: &[u8; PUBLIC_KEY_BYTES] = case.public_key.as_slice().try_into().unwrap();
        let trace = trace(public_key, &case.message, &case.signature);
        assert_eq!(
            trace.layer_roots[HEIGHTS.len() - 1],
            public_key[N..],
            "{name}"
        );
        trace
    };

    let grinding = trace_of("grinding-bits-not-zero");
    assert_ne!(grinding.grind, 0);
    assert_eq!(grinding.digit_sums, [WOTS_DIGIT_SUM; HEIGHTS.len()]);

    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        let trace = trace_of(name);
        assert_eq!(trace.grind, 0, "{name}");
        for (at, sum) in trace.digit_sums.into_iter().enumerate() {
            assert_eq!(sum == WOTS_DIGIT_SUM, at != layer, "{name}, layer {at}");
        }
    }
}

#[test]
fn signs_and_verifies_messages_of_many_lengths() {
    let signer = key(counting_seeds());
    let public_key = signer.public_key();
    // 31/32 and 47/48 bytes sit on the SHA-512 padding and block edges of the message hash.
    for length in [0, 1, 31, 32, 36, 47, 48, 49, 111, 112, 300] {
        let message: Vec<u8> = (0..length).map(|i| i as u8).collect();
        let signature = signer.sign(&message);
        assert!(verify(&public_key, &message, &signature), "length {length}");
        assert!(
            signature == signer.sign(&message),
            "signing is deterministic"
        );
        let mut longer = message.clone();
        longer.push(0);
        assert!(!verify(&public_key, &longer, &signature), "length {length}");
    }
}

#[test]
fn digits_are_base_8_and_the_last_ends_in_two_zero_bits() {
    let hashes = Hashes::new(&[7; N]);
    let key = Position::new(1, 12345);
    for counter in 0..64u32 {
        let digits = wots::digits(&hashes, key, &[9; N], &counter.to_be_bytes());
        assert!(digits.iter().all(|&digit| digit <= WOTS_MAX_DIGIT));
        // 54 digits hold 162 bits and the hash supplies 160.
        assert_eq!(digits[WOTS_CHAINS - 1] & 3, 0);
    }
}
