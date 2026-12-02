import json
import unittest
from pathlib import Path

from verify import verify, wots_digits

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
        for case in cases:
            with self.subTest(case=case["name"]):
                accepted = verify(*(bytes.fromhex(case[field])
                                    for field in ("public_key", "message", "signature")))
                self.assertEqual(accepted, case["valid"])

    def test_checksum_digits(self):
        self.assertEqual(wots_digits(bytes(20)), [0] * 54 + [5, 7, 2])
        self.assertEqual(wots_digits(b"\xff" * 20), [7] * 53 + [4, 0, 0, 3])
