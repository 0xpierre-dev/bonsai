import hashlib
import hmac
import json
import struct
import unittest
from pathlib import Path

from verify import (DIGEST_LABEL, FORS_TREES, FORS_HEIGHT, HEIGHTS, MESSAGE_LABEL, WOTS_BYTES,
                    WOTS_CHAINS, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM, WOTS_LABEL, NODE_BYTES, address,
                    message_digest, message_hash, verify, wots_digits)

VECTORS = Path(__file__).resolve().parents[1] / "vectors"

# Signer parameters that a verifier does not need, written out again from the specification.
GRIND_BITS = 0
LIVE_HEIGHTS = (9, 7, 7)  # Top first, like HEIGHTS.
WOTS_DIGIT_BITS = 3
WOTS_LEADING_ZERO_BITS = 1
PRUNED_NODE_LABEL = b"ZPQ-SHA2-160/pruned-node/v1"
KEY_LABEL = b"ZPQ-SHA2-160/key/v1"
PRUNED_POSITION_BITS = 0xFE008080  # Position bits that select an omitted subtree of a regular key.


def parameter_block():
    """The block that key derivation hashes, built from the specification's table."""
    def integer(value):
        return struct.pack(">I", value)

    layers = b"".join(integer(full) + integer(live)
                      for full, live in zip(reversed(HEIGHTS), reversed(LIVE_HEIGHTS)))
    return (b"".join(map(integer, (NODE_BYTES, FORS_TREES, FORS_HEIGHT, GRIND_BITS, len(HEIGHTS))))
            + layers
            + b"".join(map(integer, (WOTS_DIGIT_BITS, WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_LEADING_ZERO_BITS,
                                     WOTS_COUNTER_BYTES)))
            + b"".join(integer(len(label)) + label
                       for label in (MESSAGE_LABEL, DIGEST_LABEL, WOTS_LABEL, PRUNED_NODE_LABEL)))


def derive_secret(first, second, mode, role):
    """SK.seed (role 0) or SK.prf (role 1) from both secret inputs. Regular mode is 0, custody 1."""
    message = KEY_LABEL + bytes([mode, role]) + hashlib.sha512(parameter_block()).digest()
    return hmac.digest(first + second, message, "sha512")[:NODE_BYTES]


class Vectors(unittest.TestCase):
    def test_fixture_signatures(self):
        key = (VECTORS / "pk.bin").read_bytes()
        for i in range(130, 140):
            with self.subTest(i=i):
                self.assertTrue(verify(key, (VECTORS / f"{i}.msg").read_bytes(),
                                       (VECTORS / f"{i}.sig").read_bytes()))

    def test_labelled_cases(self):
        """Agree with the Rust reference on every case, valid or not."""
        cases = json.loads((VECTORS / "kat.json").read_text())["cases"]
        self.assertTrue(any(case["valid"] for case in cases))
        self.assertTrue(any(not case["valid"] for case in cases))
        # Keep the boundary cases in the published vector set.
        for rule in ("signature-for-another-message", "custody-high-position", "pruned-sibling-changed",
                     "high-bit-bottom", "high-bit-middle", "high-bit-top",
                     *(f"digit-sum-wrong-in-layer-{n}" for n in range(3)),
                     "second-counter-in-layer-0"):
            self.assertIn(rule, [case["name"] for case in cases])
        for case in cases:
            with self.subTest(case=case["name"]):
                accepted = verify(*(bytes.fromhex(case[field])
                                    for field in ("public_key", "message", "signature")))
                self.assertEqual(accepted, case["valid"])

    def test_honest_counters_are_the_smallest(self):
        """Signers must use the smallest qualifying counter. Verifiers do not check it."""
        cases = json.loads((VECTORS / "kat.json").read_text())["cases"]
        honest = [case for case in cases if "one_time_counters" in case]
        self.assertGreaterEqual(len(honest), 5)
        for case in honest:
            pk_seed = bytes.fromhex(case["pk_seed"])
            signed = [case["fors_public_key"], *case["layer_roots"][:-1]]
            index = case["hypertree_index"]
            for layer, height in enumerate(reversed(HEIGHTS)):
                tree, leaf = divmod(index, 1 << height)
                index = tree
                node = bytes.fromhex(signed[layer])

                def qualifies(counter):
                    digits = wots_digits(pk_seed, layer, tree, leaf, node, counter.to_bytes(4, "big"))
                    return digits is not None and sum(digits) == WOTS_DIGIT_SUM

                counter = case["one_time_counters"][layer]
                with self.subTest(case=case["name"], layer=layer):
                    self.assertTrue(qualifies(counter))
                    self.assertFalse(any(qualifies(c) for c in range(counter)))

    def test_key_derivation_follows_the_specification(self):
        kat = json.loads((VECTORS / "kat.json").read_text())
        block = parameter_block()
        self.assertEqual(len(block), 167)
        self.assertEqual(block.hex(), kat["parameter_block"])
        self.assertEqual(hashlib.sha512(block).hexdigest(), kat["parameter_block_sha512"])
        self.assertEqual(KEY_LABEL.decode(), kat["key_label"])
        derived = [case for case in kat["cases"] if "derived_sk_seed" in case]
        self.assertEqual({case["mode"] for case in derived}, {"regular", "custody"})
        for case in derived:
            mode = {"regular": 0, "custody": 1}[case["mode"]]
            with self.subTest(case=case["name"]):
                first, second = (bytes.fromhex(case[k]) for k in ("sk_seed", "sk_prf"))
                for role, expected in enumerate(("derived_sk_seed", "derived_sk_prf")):
                    self.assertEqual(derive_secret(first, second, mode, role).hex(), case[expected])

    def test_pruned_nodes_follow_the_specification(self):
        cases = json.loads((VECTORS / "kat.json").read_text())["cases"]
        for case in cases:
            if case.get("mode") != "regular":
                continue
            pk, message, first, second = (bytes.fromhex(case[k])
                                          for k in ("public_key", "message", "sk_seed", "sk_prf"))
            prf = derive_secret(first, second, 0, 1)
            expected = []
            position = case["hypertree_index"]
            self.assertEqual(position & PRUNED_POSITION_BITS, 0)
            signature = bytes.fromhex(case["signature"])
            offset = NODE_BYTES * (1 + FORS_TREES * (1 + FORS_HEIGHT))
            for layer, (live, full) in enumerate(zip(reversed(LIVE_HEIGHTS), reversed(HEIGHTS))):
                position >>= full
                offset += WOTS_BYTES
                for height in range(live, full):
                    node_address = address(layer, position, 2, 0, height, 1)
                    transcript = pk[:NODE_BYTES] + PRUNED_NODE_LABEL + node_address
                    sibling = hmac.digest(prf, transcript, "sha512")[:NODE_BYTES]
                    start = offset + height * NODE_BYTES
                    self.assertEqual(signature[start:start + NODE_BYTES], sibling)
                    expected.append(sibling.hex())
                offset += full * NODE_BYTES
            self.assertEqual(expected, case["omitted_siblings"])

    def test_randomizers_follow_the_specification(self):
        """Each honest randomizer is the HMAC of its recorded counter, and that counter is the first
        one whose position the key can sign: zero for custody, the first live position otherwise."""
        cases = json.loads((VECTORS / "kat.json").read_text())["cases"]
        honest = [case for case in cases if "randomizer_counter" in case]
        self.assertEqual({case["mode"] for case in honest}, {"regular", "custody"})
        for case in honest:
            pk, message, signature, first, second = (bytes.fromhex(case[k]) for k in (
                "public_key", "message", "signature", "sk_seed", "sk_prf"))
            mode = {"regular": 0, "custody": 1}[case["mode"]]
            prf = derive_secret(first, second, mode, 1)
            def randomizer(counter):
                transcript = pk[:NODE_BYTES] + MESSAGE_LABEL + message + counter.to_bytes(4, "big")
                return hmac.digest(prf, transcript, "sha512")[:NODE_BYTES]

            def position(counter):
                return message_digest(randomizer(counter), pk, message) & 0xFFFFFFFF

            counter = case["randomizer_counter"]
            with self.subTest(case=case["name"]):
                self.assertEqual(randomizer(counter), signature[:NODE_BYTES])
                self.assertEqual(position(counter), case["hypertree_index"])
                if mode == 1:
                    self.assertEqual(counter, 0)
                else:
                    self.assertEqual(position(counter) & PRUNED_POSITION_BITS, 0)
                    self.assertTrue(all(position(c) & PRUNED_POSITION_BITS for c in range(counter)))

    def test_empty_message_digest_layout(self):
        pk = bytes(range(40))
        randomizer = bytes(range(20))
        first = b"ZPQ-SHA2-160/FORS/v1" + randomizer + pk
        second = b"ZPQ-SHA2-160/DGST/v1" + randomizer + pk[:20] + hashlib.sha512(first).digest() + bytes(4)
        self.assertEqual((len(first), len(second)), (80, 128))
        self.assertEqual(message_hash(randomizer, pk, b""), hashlib.sha512(second).digest())
