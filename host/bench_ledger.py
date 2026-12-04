"""Run the Keystone Bonsai bench on a Ledger running the `bench` build, printing its lines in the
Keystone format (`PQRESULT`, `PQTRACE`) so one parser reads both devices. See "Bench" in
docs/ledger.md.
"""
import argparse
import functools
import hashlib
import statistics
import struct
import time
from collections import defaultdict

from transport import App, HidTransport, SpeculosTransport
from verify import SIGNATURE_BYTES, address, seeded_hash, verify

MESSAGE = b"keystone pq signature benchmark "
NOP, HASH, KEYGEN, SIGN, STEP, READ, INFO = range(0x40, 0x47)
# Each path's P2 and the suffix of its rows and signer. The portable ones keep the Keystone names.
PATHS = {"portable": (0, ""), "os": (1, " os"), "lean": (2, " lean")}
# The OS path runs only the two SHA rows and does not sign.
SIGNERS = ("portable", "lean")
OS_ROWS = 2
# The reference signer's public key and the SHA-256 of its signature for the first three
# iterations of these seeds and this message (src/sign.rs at the pinned commit).
REFERENCE = [
    ("0b16315c7f9aa5c0e30e293457729db8dbe6012c7503e69212ef7735ef42d112fa20f9926e454bff",
     "e1063f5d6ddf94197931f53cbaf7e92c2a96c1cc640737994d2db55829835de3"),
    ("0a16315c7e9aa5c0e20e293456729db8dae6012c659612482fe1f91445f16303e5cb5cda03a9cfdd",
     "62e22d783e46e874f2c40022fbbad7427d394fbd7cee818b1fa261eaf118d48a"),
    ("0916315c7d9aa5c0e10e293455729db8d9e6012c16f6282a5b7deb4d23cc6c7644edcaad0d900cae",
     "96bbfd1498516f4a4b7571c6e959985077306bea56c9534628c067ebde8a7021"),
]
# Row names in the Keystone order, and how many compressions each row's command runs.
HASH_ROWS = (
    ("SHA-256 block", 10_000),
    ("SHA-512 block", 10_000),
    ("bonsai F", 10_000),
    ("bonsai T 2 nodes", 10_000),
    ("bonsai T 53 nodes", 9_000),
)
# The SHA-256 and SHA-512 states after 10,000 compressions of a block of 0x5a bytes from the
# initial state, with no padding, which the SHA rows return. hashlib has no raw compression, so
# these come from a separate FIPS 180-4 implementation.
RAW_STATES = (
    bytes.fromhex("8f3abe366b51e6b53b40a7c391f3e8316614107d98440082b3b9d95abe1b5dab"),
    bytes.fromhex("ccc0ac1a819bd5ae8e88b959146ea8e25311707f746d2f75099bdff029ab59d3"
                  "a092d7e46c9e55d8dde70cb53b8bfc0bc4b5db984bc4d900e8a8f5b20683f646"),
)


class Bench:
    """Times commands to the bench app, less the round trip of an empty command."""

    def __init__(self, app, samples):
        self.app = app
        trips = []
        for _ in range(samples):
            start = time.perf_counter_ns()
            app.send(NOP)
            trips.append(time.perf_counter_ns() - start)
        self.round_trip = statistics.median(trips)
        self.spread = statistics.quantiles(trips, n=10)

    def timed(self, ins, p1=0, p2=0, data=b""):
        """Sends one command. Returns the reply and the device time in nanoseconds."""
        start = time.perf_counter_ns()
        reply = self.app.send(ins, p1, p2, data)
        return reply, max(0, time.perf_counter_ns() - start - self.round_trip)


def us(ns):
    """Whole microseconds, rounded down as on the Keystone."""
    return int(ns // 1000)


@functools.cache
def expected_row(row, path):
    """What hash row `row` returns on `path`: a raw SHA state, the OS's digest of the same blocks
    as one message, or F and T recomputed with hashlib from the Keystone bench's inputs."""
    if row < OS_ROWS:
        if path != "os":
            return RAW_STATES[row]
        sha = (hashlib.sha256, hashlib.sha512)[row]
        return sha(b"\x5a" * (64 << row) * 10_000).digest()
    seed = b"\x5a" * 20
    if row == 2:
        f = seeded_hash(seed, hashlib.sha256, 64)
        value = b"\x3c" * 20
        for step in range(10_000):
            value = f(address(0, 0, 0, 0, 0, step), value)
        return value
    t = seeded_hash(seed, hashlib.sha512, 128)
    nodes, calls = (2, 10_000) if row == 3 else (53, 1_000)
    inputs = [b"\x3c" * 20] * nodes
    for index in range(calls):
        inputs[0] = t(address(0, 0, 2, 0, 1, index), b"".join(inputs))
    return inputs[0]


def hash_rows(bench, summary, paths):
    """Times each hash row on the given paths, checks each output before printing its time and
    records µs per block."""
    for row, (name, blocks) in enumerate(HASH_ROWS):
        for path in paths:
            if path == "os" and row >= OS_ROWS:
                continue
            p2, suffix = PATHS[path]
            output, ns = bench.timed(HASH, row, p2)
            if output != expected_row(row, path):
                raise ValueError(f"{name}{suffix}: wrong output")
            print(f"PQRESULT {name}{suffix} n=1 keygen_us=0 sign_us={us(ns)} verify_us=0 sig=0 "
                  "pk=0", flush=True)
            summary[name][path] = ns / 1000 / blocks


def field(code, arg, keygen):
    """The Keystone trace field a phase's time belongs to."""
    if code in (1, 2, 3):
        name = ("leaves", "merkle", "pruned")[code - 1]
        return name if keygen else f"t{arg}_{name}"
    return {0: "secrets", 4: "rand", 5: "fors", 6: f"w{arg}_search", 7: f"w{arg}_chain",
            8: "paths"}[code]


def run_phases(bench, keygen):
    """Steps through every phase. Returns each field's time and the signature bytes."""
    times = defaultdict(int)
    output = bytearray()
    more = True
    while more:
        (code, arg, more), ns = bench.timed(STEP)
        times[field(code, arg, keygen)] += ns
        while chunk := bench.app.send(READ):
            output += chunk
    info = bench.app.send(INFO)
    counts = dict(zip(("F", "T", "Tblk", "dig", "msg"), struct.unpack(">5I", info[40:60])))
    return times, bytes(output), info[:40], counts, struct.unpack(">4I", info[60:76])


def trace_line(scheme, step, iteration, times, counts, fields):
    """One `PQTRACE` line. Host-timed phases leave no time outside them, so total = phases."""
    total = sum(times.values())
    body = " ".join(fields + [f"phases_us={us(total)}"]
                    + [f"{name}={value}" for name, value in counts.items()])
    return f"PQTRACE {scheme} {step} it={iteration + 1} total_us={us(total)} {body}"


def regular(bench, path, iterations, signatures):
    """Sets up a key and signs, `iterations` times, tracing each step as the Keystone does."""
    p2, suffix = PATHS[path]
    scheme = "bonsai regular" + suffix
    keygens, signs = [], []
    for iteration in range(iterations):
        # KEYGEN derives the public seed and hashes its block, so its time counts as key setup.
        _, start_ns = bench.timed(KEYGEN, p2=p2, data=iteration.to_bytes(4, "big"))
        times, _, pk, counts, _ = run_phases(bench, keygen=True)
        times["secrets"] += start_ns
        keygens.append(sum(times.values()))
        fields = [f"{name}_us={us(times[name])}" for name in ("secrets", "leaves", "merkle", "pruned")]
        print(trace_line(scheme.replace(" ", "-"), "keygen", iteration, times, counts, fields),
              flush=True)

        bench.app.send(SIGN)
        times, signature, _, counts, tries = run_phases(bench, keygen=False)
        if len(signature) != SIGNATURE_BYTES or not verify(pk, MESSAGE, signature):
            raise ValueError(f"{scheme} iteration {iteration + 1}: signature does not verify")
        if signatures.setdefault(iteration, signature) != signature:
            raise ValueError(f"{scheme} iteration {iteration + 1}: signers signed differently")
        if iteration < len(REFERENCE) and (pk.hex(), hashlib.sha256(signature).hexdigest()) != \
                REFERENCE[iteration]:
            raise ValueError(f"{scheme} iteration {iteration + 1}: differs from the reference signer")
        signs.append(sum(times.values()))
        fields = [f"rand_us={us(times['rand'])}", f"rand_tries={tries[0]}",
                  f"fors_us={us(times['fors'])}"]
        for layer in range(3):
            fields += [f"w{layer}_search_us={us(times[f'w{layer}_search'])}",
                       f"w{layer}_tries={tries[1 + layer]}",
                       f"w{layer}_chain_us={us(times[f'w{layer}_chain'])}"]
            if layer < 2:
                fields += [f"t{layer}_{name}_us={us(times[f't{layer}_{name}'])}"
                           for name in ("leaves", "merkle", "pruned")]
        fields.append(f"paths_us={us(times['paths'])}")
        print(trace_line(scheme.replace(" ", "-"), "sign", iteration, times, counts, fields),
              flush=True)
    print(f"PQRESULT {scheme} n={iterations} keygen_us={us(statistics.median(keygens))} "
          f"sign_us={us(statistics.median(signs))} verify_us=0 sig={SIGNATURE_BYTES} pk=40",
          flush=True)


def names(allowed):
    """An argparse type for a comma-separated list of names from `allowed`."""
    def parse(text):
        chosen = [name for name in text.split(",") if name]
        unknown = [name for name in chosen if name not in allowed]
        if unknown:
            raise argparse.ArgumentTypeError(
                f"unknown {', '.join(unknown)}; choose from {', '.join(allowed)}")
        return chosen
    return parse


def main():
    """Runs the chosen rows, then the chosen signers."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999, help="localhost Speculos APDU port")
    parser.add_argument("--usb", action="store_true", help="the bench app running on a device")
    parser.add_argument("--iterations", type=int, default=3, help="key setups and signatures per signer")
    parser.add_argument("--paths", type=names(PATHS), default="portable,os,lean",
                        help="comma-separated hash paths for the rows")
    parser.add_argument("--signers", type=names(SIGNERS), default="portable,lean",
                        help="comma-separated signers")
    args = parser.parse_args()
    transport = HidTransport() if args.usb else SpeculosTransport("127.0.0.1", args.port, 600)
    bench = Bench(App(transport), 50)
    print(f'PQRUN schemes=all iterations={args.iterations} options="ledger, host-timed phases, '
          f'round trip {us(bench.round_trip)} us subtracted (p10 {us(bench.spread[0])}, '
          f'p90 {us(bench.spread[-1])})"', flush=True)
    summary = defaultdict(dict)
    hash_rows(bench, summary, args.paths)
    signatures = {}
    for signer in args.signers:
        regular(bench, signer, args.iterations, signatures)
    print("# us per block: " + ", ".join(PATHS))
    for name, costs in summary.items():
        print(f"# {name}: " + ", ".join(f"{costs[p]:.2f}" if p in costs else "-" for p in PATHS))


if __name__ == "__main__":
    main()
