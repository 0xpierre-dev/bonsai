import random
import unittest

from fors_keys import average_bits, key_bits


class ForsKeys(unittest.TestCase):
    def test_budgets_cross_160_bits_on_average(self):
        """The security notes' crossings: 2^21.48 regular and 2^28.78 custody signatures."""
        self.assertAlmostEqual(average_bits(23, 21.48), 160.0, delta=0.05)
        self.assertAlmostEqual(average_bits(32, 28.78), 160.0, delta=0.05)

    def test_keys_spread_around_the_average(self):
        bits = key_bits(23, 21.48, 2000, random.Random(1))
        self.assertEqual(bits, sorted(bits))
        self.assertLess(bits[2], average_bits(23, 21.48))
        self.assertGreater(bits[-1], average_bits(23, 21.48))
        self.assertEqual(bits, key_bits(23, 21.48, 2000, random.Random(1)))
