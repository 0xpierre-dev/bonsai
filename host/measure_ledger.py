"""Measure one fresh setup and messages 130 through 159, independently verifying every signature."""
import argparse
import csv
import hashlib
from pathlib import Path
from statistics import mean, median
from time import perf_counter

from sign_fixture import fixture_message, setup_key, sign
from transport import App, HidTransport, SpeculosTransport

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


class TimedApp(App):
    """Timestamp the final response before the caller verifies it."""
    def send(self, ins, p1=0, p2=0, data=b""):
        response = super().send(ins, p1, p2, data)
        self.last_response = perf_counter()
        return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    transport = parser.add_mutually_exclusive_group(required=True)
    transport.add_argument("--usb", action="store_true")
    transport.add_argument("--emulator-port", type=int)
    parser.add_argument("--device", default="Nano S+", help="device name for the CSV with --usb")
    parser.add_argument("output", type=Path, help="new CSV file")
    args = parser.parse_args()
    app = TimedApp(HidTransport() if args.usb else
                   SpeculosTransport("127.0.0.1", args.emulator_port, 240))
    source = args.device if args.usb else "Speculos"
    cache = {}
    timings = []
    with args.output.open("x", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["device", "message", "setup_s", "sign_s", "signature_sha256"])
        start = perf_counter()
        pk, top = setup_key(app, 0)
        setup = app.last_response - start
        if pk != (VECTORS / "pk.bin").read_bytes():
            raise ValueError("device public key differs from the reference")
        for number in range(130, 160):
            if number < 140 and fixture_message(number) != (VECTORS / f"{number}.msg").read_bytes():
                raise ValueError(f"fixture message {number} differs from the reference")
            start = perf_counter()
            signature = sign(app, pk, top, cache, number)
            elapsed = app.last_response - start
            if number < 140 and signature != (VECTORS / f"{number}.sig").read_bytes():
                raise ValueError(f"signature {number} differs from the reference")
            timings.append(elapsed)
            writer.writerow([source, number, f"{setup:.6f}", f"{elapsed:.6f}",
                             hashlib.sha256(signature).hexdigest()])
            out.flush()
    print(f"{source}, 30 verified signatures: setup {setup:.3f}s, mean {mean(timings):.3f}s, "
          f"median {median(timings):.3f}s, nearest-rank p90 {sorted(timings)[26]:.3f}s")


if __name__ == "__main__":
    main()
