"""Reproduce a public fixture signature with the Nano S+ research app."""
import argparse
from pathlib import Path
from transport import ApduError, App, HidTransport, SpeculosTransport
from verify import (FORS_HEIGHT, FORS_TREES, HEIGHTS, NODE_BYTES, SIGNATURE_BYTES, WOTS_BYTES, address,
                    binding_digest, message_digest, tree_hashes, verify)

FORS_END = NODE_BYTES + FORS_TREES * (1 + FORS_HEIGHT) * NODE_BYTES
TOP_LAYER = len(HEIGHTS) - 1
LIVE_HEIGHT = 9
TOP_LEAVES = 1 << LIVE_HEIGHT
LEAVES_PER_PAGE = 12


def fixture_message(number):
    return b"ZPQ-SHA2-160 fixture message no." + number.to_bytes(4, "big")


def tree_levels(pk_seed, layer, tree, leaves, height=None):
    if height is None:
        height = HEIGHTS[-1-layer]
    _, parent = tree_hashes(pk_seed)
    if len(leaves) != (1 << height) or any(len(node) != NODE_BYTES for node in leaves):
        raise ValueError("incomplete public leaf set")
    levels = [leaves]
    for height in range(1, height + 1):
        nodes = levels[-1]
        levels.append([parent(address(layer, tree, 2, 0, height, i//2), nodes[i]+nodes[i+1])
                       for i in range(0, len(nodes), 2)])
    return levels


def setup_key(app, key_number):
    """Set up a test key on the device. Returns its public key and its top tree.

    The device sends the top tree's public leaves while it computes them and keeps only the
    root. The host rebuilds the tree from those leaves, so it needs nothing secret.
    """
    app.send(0x24, data=key_number.to_bytes(4, "big"))
    raw = b"".join(app.send(0x27) for _ in range(-(-TOP_LEAVES // LEAVES_PER_PAGE)))
    pk = app.send(0x28)
    if len(pk) != 2 * NODE_BYTES:
        raise ValueError("invalid public key response")
    leaves = [raw[i:i+NODE_BYTES] for i in range(0, len(raw), NODE_BYTES)]
    levels = tree_levels(pk[:NODE_BYTES], TOP_LAYER, 0, leaves, LIVE_HEIGHT)
    upper = app.send(0x2c)
    if len(upper) != (HEIGHTS[0] - LIVE_HEIGHT) * NODE_BYTES:
        raise ValueError("invalid upper sibling response")
    _, parent = tree_hashes(pk[:NODE_BYTES])
    for offset in range(0, len(upper), NODE_BYTES):
        levels[-1].append(upper[offset:offset + NODE_BYTES])
        height = len(levels)
        levels.append([parent(address(TOP_LAYER, 0, 2, 0, height, 0), b"".join(levels[-1]))])
    if levels[-1][0] != pk[NODE_BYTES:]:
        raise ValueError("top leaves do not hash to the device's public key")
    return pk, levels


def path_for(levels, leaf):
    if not 0 <= leaf < len(levels[0]):
        raise ValueError("device selected an invalid top leaf")
    return b"".join(nodes[(leaf >> height) ^ 1] for height, nodes in enumerate(levels[:-1]))


def sign(app, pk, top, cache, number):
    """Assemble and verify one signature. Cache certificates belong to this key setup."""
    message = fixture_message(number)
    signature = bytearray()

    def drain(end):
        while len(signature) < end:
            piece = app.send(0x21)
            if not piece or len(signature) + len(piece) > end:
                raise ValueError("device crossed a signature piece boundary")
            signature.extend(piece)

    top_index = app.send(0x25, data=number.to_bytes(4, "big"))
    if len(top_index) != 2:
        raise ValueError("invalid top leaf response")
    selected = int.from_bytes(top_index, "big")
    path = path_for(top, selected)
    for offset in range(0, len(path), 240):
        app.send(0x26, p1=int(offset + 240 < len(path)), data=path[offset:offset + 240])
    drain(20)
    index = message_digest(bytes(signature), pk, binding_digest(pk, message)) & ((1 << sum(HEIGHTS)) - 1)
    if selected != index >> sum(HEIGHTS[1:]):
        raise ValueError("selected leaf differs from message digest")
    drain(FORS_END)
    for layer in (0, 1):
        drain(len(signature) + WOTS_BYTES)
        tree, leaf = divmod(index, 256)
        index = tree
        key = (pk, layer, tree)
        if key in cache:
            levels, tag = cache[key]
            path = path_for(levels, leaf)
            try:
                app.send(0x2a, p1=layer, data=path + tag)
            except ApduError as error:
                if error.status != 0x6a80:
                    raise
                del cache[key]
        if key not in cache:
            proof = app.send(0x29, p1=layer)
            if len(proof) != 160 + 32:
                raise ValueError("invalid cache certificate length")
            raw = b"".join(app.send(0x2b, p1=page) for page in range(11))
            leaves = [raw[i:i+20] for i in range(0, len(raw), 20)]
            levels = tree_levels(pk[:20], layer, tree, leaves, 7)
            levels[-1].append(proof[140:160])
            _, parent = tree_hashes(pk[:NODE_BYTES])
            levels.append([parent(address(layer, tree, 2, 0, 8, 0), b"".join(levels[-1]))])
            path = path_for(levels, leaf)
            if path != proof[:160]:
                raise ValueError("public leaves differ from certified path")
            cache[key] = levels, proof[160:]
        signature.extend(path)
    drain(SIGNATURE_BYTES)
    if app.send(0x21) or not verify(pk, message, bytes(signature)):
        raise ValueError("device signature failed independent verification")
    return bytes(signature)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("number", type=int)
    parser.add_argument("output", type=Path)
    parser.add_argument("--port", type=int, default=9999, help="localhost Speculos APDU port")
    parser.add_argument("--usb", action="store_true", help="connect to an already-running test app over USB")
    args = parser.parse_args()
    if not 0 <= args.number < 2**32:
        parser.error("number must fit an unsigned 32-bit integer")
    transport = HidTransport() if args.usb else SpeculosTransport("127.0.0.1", args.port, 240)
    app = App(transport)
    pk, top = setup_key(app, 0)
    if pk != (Path(__file__).resolve().parents[1] / "vectors" / "pk.bin").read_bytes():
        raise ValueError("device fixture key mismatch")
    signature = sign(app, pk, top, {}, args.number)
    with args.output.open("xb") as output:
        output.write(signature)


if __name__ == "__main__":
    main()
