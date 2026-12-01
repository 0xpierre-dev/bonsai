"""Exercise signing and authenticated cache reuse against an already-running Speculos app."""
import argparse
from pathlib import Path

from sign_fixture import fixture_top_tree, sign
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
    pk, top = fixture_top_tree(0)

    def setup():
        if app.send(0x24, p1=19, p2=2, data=bytes(4)) != pk:
            raise ValueError("unexpected fixture public key")

    setup()
    for ins in (0x03, 0x21, 0x29, 0x2b):
        expect_status(lambda: app.send(ins, data=b"x"), 0x6e03)
    number = 130
    app.send(0x25, p2=7, data=number.to_bytes(4, "big"))
    expect_status(lambda: app.send(0x21), 0x6985)
    expect_status(lambda: app.send(0x26, data=bytes(180)), 0x6a80)
    expect_status(lambda: app.send(0x21), 0x6985)

    expected = (vectors / "130.sig").read_bytes()
    cache = {}
    for instruction in (0x29, 0x2a):
        app.accepted.clear()
        if sign(app, pk, top, cache, number) != expected:
            raise ValueError("signature differs from the original hardware vector")
        if app.accepted != [(instruction, 0), (instruction, 1)]:
            raise ValueError(f"unexpected cache commands: {app.accepted}")
    if len(cache) != 2:
        raise ValueError("expected both bottom trees in the cache")
    old_tags = {key: tag for key, (_, tag) in cache.items()}
    setup()
    app.accepted.clear()
    if sign(app, pk, top, cache, number) != expected:
        raise ValueError("failed to recover after key setup")
    if app.accepted != [(0x29, 0), (0x29, 1)]:
        raise ValueError("expected a fresh fill for each stale certificate")
    if any(tag == old_tags[key] for key, (_, tag) in cache.items()):
        raise ValueError("stale authentication tag survived a new key setup")
    print("Vector 130 reproduced with empty and populated caches. Stale certificates rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    check(parser.parse_args().port)
