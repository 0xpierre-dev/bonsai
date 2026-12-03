//! Tests of the reference signer, and the generator of the files under `vectors/`.
//!
//! `ZPQ_BLESS=1 cargo test` rewrites those files from the reference signer. Without it the
//! test fails if they differ.
use crate::hash::{fold_path, message_digest, Hashes, Position, Reader};
use crate::params::{
    FORS_PROOF_BYTES, FORS_TREES, HEIGHTS, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_BYTES,
    WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM,
};
use crate::{fors, verify, wots, KeyMode, SigningKey};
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
    SigningKey::from_seeds(KeyMode::Regular, seeds[0], seeds[1], seeds[2])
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
    fors_leaves: [u32; FORS_TREES],
    hypertree_index: u32,
    fors_public_key: [u8; N],
    /// The counter of each layer's one-time signature, bottom layer first.
    counters: [u32; HEIGHTS.len()],
    /// The sum of the digits that each counter gives.
    digit_sums: [u32; HEIGHTS.len()],
    leading_zero: [bool; HEIGHTS.len()],
    omitted_siblings: Vec<String>,
    layer_roots: [[u8; N]; HEIGHTS.len()],
}

fn trace(public_key: &[u8; PUBLIC_KEY_BYTES], message: &[u8], signature: &[u8]) -> Trace {
    let hashes = Hashes::new(public_key[..N].try_into().unwrap());
    let mut signature = Reader(signature);
    let binding = crate::hash::binding_digest(public_key, message);
    let digest = message_digest(&signature.node(), public_key, &binding);
    let fors_public_key = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut signed = fors_public_key;
    let mut index = digest.index;
    let mut counters = [0; HEIGHTS.len()];
    let mut leading_zero = [false; HEIGHTS.len()];
    let mut omitted_siblings = Vec::new();
    let mut digit_sums = [0; HEIGHTS.len()];
    let layer_roots = core::array::from_fn(|layer| {
        let key = Position::new(layer, index);
        let counter = signature.take(WOTS_COUNTER_BYTES);
        let (clear, digits) = wots::digits(&hashes, key, &signed, counter);
        leading_zero[layer] = clear;
        counters[layer] = u32::from_be_bytes(counter.try_into().unwrap());
        digit_sums[layer] = wots::digit_sum(&digits);
        let leaf = wots::public_key_from_digits(&hashes, key, &digits, &mut signature);
        let path = signature.take(HEIGHTS[layer] * N);
        let live_height = [7, 7, 9][layer];
        omitted_siblings.extend(path[live_height * N..].chunks_exact(N).map(hex));
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
        signed
    });
    Trace {
        fors_leaves: digest.fors_leaves,
        hypertree_index: digest.index,
        fors_public_key,
        counters,
        digit_sums,
        leading_zero,
        omitted_siblings,
        layer_roots,
    }
}

/// Names of the cases that break the digit-sum rule, by hypertree layer.
const DIGIT_SUM_CASES: [&str; HEIGHTS.len()] = [
    "digit-sum-wrong-in-layer-0",
    "digit-sum-wrong-in-layer-1",
    "digit-sum-wrong-in-layer-2",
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

    let mut wrong_inner = signer.sign(b"another message");
    wrong_inner[SIGNATURE_BYTES - 48..].copy_from_slice(&signature[SIGNATURE_BYTES - 48..]);
    invalid(
        "wrong-inner-message",
        "Correct binding trailer with an inner signature over a different digest.",
        &public_key,
        &message,
        &wrong_inner,
    );
    invalid(
        "missing-binding",
        "All inner fields present, with the binding omitted.",
        &public_key,
        &message,
        &signature[..SIGNATURE_BYTES - 48],
    );
    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        invalid(
            name,
            "Signed with a counter whose digits do not add up to 232 in one hypertree layer \
             (0 is the bottom layer). Every hash in the signature is consistent and it \
             recovers the right root, so only the digit-sum rule rejects it.",
            &public_key,
            &message,
            &signer.sign_with(&message, |at, clear, sum| {
                clear && ((sum == WOTS_DIGIT_SUM) != (at == layer))
            }),
        );
    }

    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        invalid(
            name,
            "All digits sum to 232, but the leading digest bit is set in this layer.",
            &public_key,
            &message,
            &signer.sign_with(&message, |at, clear, sum| {
                sum == WOTS_DIGIT_SUM && (clear != (at == layer))
            }),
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
            "pruned-sibling-changed",
            "Changed the last omitted sibling of the top authentication path.",
            SIGNATURE_BYTES - 49,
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
            let custody = case.name == "custody-high-position";
            fields.push((
                "mode",
                format!("\"{}\"", if custody { "custody" } else { "regular" }),
            ));
            if !custody {
                fields.push((
                    "omitted_siblings",
                    format!("[\"{}\"]", trace.omitted_siblings.join("\", \"")),
                ));
            }
            fields.push((
                "buff_digest",
                format!("\"{}\"", hex(&case.signature[SIGNATURE_BYTES - 48..])),
            ));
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
    let mut cases = cases();
    let seeds = counting_seeds();
    let custody = SigningKey::from_seeds(KeyMode::Custody, seeds[0], seeds[1], seeds[2]);
    let public_key = custody.public_key();
    let (message, signature) = (0u32..)
        .find_map(|i| {
            let message = fixture_message(i);
            let signature = custody.sign(&message);
            let info = trace(&public_key, &message, &signature);
            (info.hypertree_index >= 1 << 31).then_some((message, signature))
        })
        .unwrap();
    assert!(verify(&public_key, &message, &signature));
    let serial = SigningKey::build(KeyMode::Custody, seeds[0], seeds[1], seeds[2], 1);
    assert_eq!(serial.public_key(), public_key);
    assert_eq!(serial.sign(&message), signature);
    cases.push(Case {
        name: "custody-high-position",
        comment: "Full top tree, position bit 31 set.",
        valid: true,
        public_key: public_key.to_vec(),
        message,
        signature: signature.to_vec(),
        seeds: Some(seeds),
    });
    files.push(("kat.json".to_string(), json(&cases).into_bytes()));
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

    for (layer, name) in DIGIT_SUM_CASES.into_iter().enumerate() {
        let trace = trace_of(name);
        assert!(trace.leading_zero.iter().all(|&clear| clear));
        for (at, sum) in trace.digit_sums.into_iter().enumerate() {
            assert_eq!(sum == WOTS_DIGIT_SUM, at != layer, "{name}, layer {at}");
        }
    }
    for (layer, name) in ["high-bit-bottom", "high-bit-middle", "high-bit-top"]
        .into_iter()
        .enumerate()
    {
        let trace = trace_of(name);
        assert_eq!(trace.digit_sums, [WOTS_DIGIT_SUM; HEIGHTS.len()]);
        assert_eq!(trace.leading_zero, core::array::from_fn(|at| at != layer));
    }
}

#[test]
fn signs_and_verifies_messages_of_many_lengths() {
    let signer = key(counting_seeds());
    let public_key = signer.public_key();
    // The 60-byte binding prefix puts 51/52 and 67/68 on SHA-384 padding and block edges.
    for length in [0, 1, 31, 32, 36, 47, 48, 49, 51, 52, 67, 68, 111, 112, 300] {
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
fn digits_skip_exactly_the_leading_bit() {
    let seed = [7; N];
    let hashes = Hashes::new(&seed);
    let key = Position::new(1, 12345);
    for counter in 0..64u32 {
        let c = counter.to_be_bytes();
        let (clear, digits) = wots::digits(&hashes, key, &[9; N], &c);
        let digest = Sha256::new()
            .chain_update(crate::params::WOTS_LABEL)
            .chain_update(seed)
            .chain_update(key.address(crate::hash::Kind::WotsChain, [key.leaf, 0, 0]))
            .chain_update([9; N])
            .chain_update(c)
            .finalize();
        assert_eq!(clear, digest[0] & 0x80 == 0);
        assert_eq!(digits[0], (digest[0] as u32 >> 4) & 7);
        assert_eq!(digits[WOTS_CHAINS - 1], digest[N - 1] as u32 & 7);
    }
}
