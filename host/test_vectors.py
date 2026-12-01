import unittest
from pathlib import Path

from verify import verify

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


class HardwareVectors(unittest.TestCase):
    def test_original_signatures(self):
        key = (VECTORS / "pk.bin").read_bytes()
        for i in range(130, 140):
            with self.subTest(i=i):
                self.assertTrue(verify(key, (VECTORS / f"{i}.msg").read_bytes(),
                                       (VECTORS / f"{i}.sig").read_bytes()))

    def test_rejects_bad_inputs(self):
        key = (VECTORS / "pk.bin").read_bytes()
        msg = (VECTORS / "130.msg").read_bytes()
        sig = (VECTORS / "130.sig").read_bytes()
        for k, m, s in [(key[:-1], msg, sig), (key+b"x", msg, sig), (key, msg, sig[:-1]),
                        (key, msg, sig+b"x"), (bytes(40), msg, sig), (key, b"", sig),
                        (key, msg, sig[:-1]+bytes([sig[-1] ^ 1]))]:
            self.assertFalse(verify(k, m, s))
