"""How much FORS security individual keys keep after a given number of signatures.

The security notes quote a signing budget as the number of signatures at which a forger's
chance per guess, averaged over all keys, reaches 2^-160. This script also reports how that
chance spreads across keys: the median key and the unluckiest 1% and 0.1% of keys.

Model. Every signature selects one of `positions` FORS keys uniformly at random (2^23 live
positions for a regular key, 2^32 for custody) and reveals one of 1,024 secrets in each of 18
trees. The number of signatures is Poisson-distributed with the given mean, so the number of
times each position is used is an independent Poisson count. A forger's guess is a fresh digest:
a uniform position among all 2^32 and a uniform leaf in each tree. It succeeds when that
position was used and every one of its 18 leaves has been revealed there. A position used r
times is counted with its expected coverage, (1 - (1 - 2^-10)^r)^18; the spread between
positions with the same r is left out. The result for a key is -log2 of its success chance per
guess, in bits.

Run `python3 fors_keys.py` from this directory to print the table in the security notes. It
takes about ten seconds and uses a fixed seed, so every run prints the same figures. It needs
Python 3.12 or later for random.binomialvariate.
"""
import argparse
import math
import random

FORS_TREES = 18
FORS_HEIGHT = 10
POSITION_BITS = 32

MODES = {  # Live positions as a power of two, and the signature counts to report.
    "regular": (23, (21, 21.48, 22, 24, 26, 28)),
    "custody": (32, (28, 28.78, 30, 32)),
}


def poisson_probabilities(mean):
    """P(count = r) for r = 0, 1, ... until the rest is negligible, and the tail sums P(count >= r)."""
    last = int(mean + 14 * math.sqrt(mean + 1) + 40)
    probabilities = [math.exp(-mean + r * math.log(mean) - math.lgamma(r + 1)) for r in range(last)]
    tails, total = [0.0] * last, 0.0
    for r in reversed(range(last)):
        total += probabilities[r]
        tails[r] = total
    return probabilities, tails


def coverage(uses):
    """Chance that a fresh guess at a position used `uses` times finds all its leaves revealed."""
    return (1 - (1 - 2.0 ** -FORS_HEIGHT) ** uses) ** FORS_TREES


def average_bits(log2_positions, log2_signatures):
    """Bits of the success chance per guess averaged over keys, the figure the budgets quote."""
    probabilities, _ = poisson_probabilities(2.0 ** (log2_signatures - log2_positions))
    used = sum(p * coverage(r) for r, p in enumerate(probabilities))
    return (POSITION_BITS - log2_positions) - math.log2(used)


def key_bits(log2_positions, log2_signatures, keys, rng):
    """Bits for each of `keys` independent signing histories, sorted from the weakest key."""
    positions = 2 ** log2_positions
    probabilities, tails = poisson_probabilities(2.0 ** (log2_signatures - log2_positions))
    hits = [coverage(r) for r in range(len(probabilities))]
    results = []
    for _ in range(keys):
        # How many positions were used exactly r times, drawn one r at a time from those left.
        remaining, chance = positions, 0.0
        for r, probability in enumerate(probabilities):
            if remaining == 0:
                break
            count = rng.binomialvariate(remaining, min(1.0, probability / tails[r]))
            remaining -= count
            chance += count * hits[r]
        results.append(POSITION_BITS - math.log2(chance))
    return sorted(results)


def table(keys, seed):
    rng = random.Random(seed)
    rows = []
    for mode, (log2_positions, counts) in MODES.items():
        for log2_signatures in counts:
            bits = key_bits(log2_positions, log2_signatures, keys, rng)
            rows.append((mode, log2_signatures, average_bits(log2_positions, log2_signatures),
                         bits[keys // 2], bits[keys // 100], bits[keys // 1000]))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keys", type=int, default=100_000, help="signing histories per row")
    parser.add_argument("--seed", type=int, default=2635)
    args = parser.parse_args()
    print("| Signer | Signatures | Average over keys | Median key | Worst 1% | Worst 0.1% |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    for mode, log2_signatures, average, median, worst1, worst01 in table(args.keys, args.seed):
        print(f"| {mode.capitalize()} | 2^{log2_signatures:g} | {average:.1f} | {median:.1f} | "
              f"{worst1:.1f} | {worst01:.1f} |")


if __name__ == "__main__":
    main()
