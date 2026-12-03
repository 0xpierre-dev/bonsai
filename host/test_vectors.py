import hmac
import json
import unittest
from pathlib import Path

from verify import FORS_TREES, FORS_HEIGHT, WOTS_BYTES, NODE_BYTES, address, binding_digest, verify

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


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
        for rule in ("wrong-inner-message", "custody-high-position", "pruned-sibling-changed",
                     "high-bit-bottom", "high-bit-middle", "high-bit-top",
                     *(f"digit-sum-wrong-in-layer-{n}" for n in range(3))):
            self.assertIn(rule, [case["name"] for case in cases])
        for case in cases:
            with self.subTest(case=case["name"]):
                accepted = verify(*(bytes.fromhex(case[field])
                                    for field in ("public_key", "message", "signature")))
                self.assertEqual(accepted, case["valid"])

    def test_pruned_nodes_follow_the_specification(self):
        cases = json.loads((VECTORS / "kat.json").read_text())["cases"]
        for case in cases:
            if case.get("mode") != "regular":
                continue
            pk, message, raw_prf = (bytes.fromhex(case[k]) for k in ("public_key", "message", "sk_prf"))
            self.assertEqual(binding_digest(pk, message).hex(), case["buff_digest"])
            prf = hmac.digest(raw_prf, b"ZPQ-SHA2-160/7860/key/v1" + bytes([0, 1]), "sha512")[:NODE_BYTES]
            expected = []
            position = case["hypertree_index"]
            self.assertEqual(position & 0xfe008080, 0)
            signature = bytes.fromhex(case["signature"])
            offset = NODE_BYTES * (1 + FORS_TREES * (1 + FORS_HEIGHT))
            for layer, (live, full) in enumerate(((7, 8), (7, 8), (9, 16))):
                position >>= full
                offset += WOTS_BYTES
                for height in range(live, full):
                    node_address = address(layer, position, 2, 0, height, 1)
                    transcript = pk[:NODE_BYTES] + b"ZPQ-SHA2-160/pruned-node/v3" + node_address
                    sibling = hmac.digest(prf, transcript, "sha512")[:NODE_BYTES]
                    start = offset + height * NODE_BYTES
                    self.assertEqual(signature[start:start + NODE_BYTES], sibling)
                    expected.append(sibling.hex())
                offset += full * NODE_BYTES
            self.assertEqual(expected, case["omitted_siblings"])
