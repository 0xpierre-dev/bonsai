"""Exercise signing and authenticated cache reuse against an already-running Speculos app."""
import argparse
from pathlib import Path

from sign_fixture import path_for, setup_key, sign
from transport import ApduError, App, SpeculosTransport


def expect_status(action, status):
    try:
        action()
    except ApduError as error:
        if error.status == status:
            return
        raise
    raise ValueError(f"expected the device to return {status:#06x}")


class CacheCommands(App):
    """Record accepted cache commands so a cache hit cannot be mistaken for a refill."""

    def __init__(self, transport):
        super().__init__(transport)
        self.accepted = []

    def send(self, ins, p1=0, p2=0, data=b""):
        response = super().send(ins, p1, p2, data)
        if ins in (0x29, 0x2a):
            self.accepted.append((ins, p1))
        return response


def check(port):
    vectors = Path(__file__).resolve().parents[1] / "vectors"
    app = CacheCommands(SpeculosTransport("127.0.0.1", port, 240))
    expected_pk = (vectors / "pk.bin").read_bytes()

    def setup():
        pk, top = setup_key(app, 0)
        if pk != expected_pk:
            raise ValueError("unexpected fixture public key")
        return pk, top

    # A key is usable only once every top leaf has been read.
    app.send(0x24, data=bytes(4))
    app.send(0x27)
    expect_status(lambda: app.send(0x28), 0x6985)
    expect_status(lambda: app.send(0x25, data=bytes(4)), 0x6985)

    pk, top = setup()
    expect_status(lambda: app.send(0x27), 0x6985)
    for ins in (0x03, 0x21, 0x27, 0x28, 0x29, 0x2b, 0x2c):
        expect_status(lambda: app.send(ins, data=b"x"), 0x6e03)
    number = 130
    leaf = int.from_bytes(app.send(0x25, data=number.to_bytes(4, "big")), "big")
    expect_status(lambda: app.send(0x21), 0x6985)
    expect_status(lambda: app.send(0x26, data=bytes(180)), 0x6a80)
    expect_status(lambda: app.send(0x21), 0x6985)

    altered = bytearray(path_for(top, leaf))
    altered[-1] ^= 1
    app.send(0x26, p1=1, data=altered[:240])
    expect_status(lambda: app.send(0x26, data=altered[240:]), 0x6a80)
    expect_status(lambda: app.send(0x21), 0x6985)

    expected = (vectors / "130.sig").read_bytes()
    cache = {}
    for instruction in (0x29, 0x2a):
        app.accepted.clear()
        if sign(app, pk, top, cache, number) != expected:
            raise ValueError("signature differs from the reference vector")
        if app.accepted != [(instruction, 0), (instruction, 1)]:
            raise ValueError(f"unexpected cache commands: {app.accepted}")
    if len(cache) != 2:
        raise ValueError("expected both bottom trees in the cache")
    old_tags = {key: tag for key, (_, tag) in cache.items()}
    if setup() != (pk, top):
        raise ValueError("a second setup of the same key gave different leaves")
    app.accepted.clear()
    if sign(app, pk, top, cache, number) != expected:
        raise ValueError("failed to recover after key setup")
    if app.accepted != [(0x29, 0), (0x29, 1)]:
        raise ValueError("expected a fresh fill for each stale certificate")
    if any(tag == old_tags[key] for key, (_, tag) in cache.items()):
        raise ValueError("stale authentication tag survived a new key setup")
    for number in range(131, 140):
        signature = sign(app, pk, top, cache, number)
        if signature != (vectors / f"{number}.sig").read_bytes():
            raise ValueError(f"signature {number} differs from the reference vector")
    print("All ten fixture signatures reproduced. Vector 130 reproduced with empty and populated caches. Stale certificates rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    check(parser.parse_args().port)
