"""Reproduce a public fixture signature with the Nano S+ research app."""
import argparse
from pathlib import Path
from transport import ApduError, App, HidTransport, SpeculosTransport
from verify import (CHECKSUM_CHAINS, HEIGHTS, MESSAGE_CHAINS, NODE_BYTES, SIGNATURE_BYTES, address,
                    chain, message_digest, tree_hashes, verify)

WOTS_CHAINS = MESSAGE_CHAINS + CHECKSUM_CHAINS
FORS_END = NODE_BYTES + 16 * 10 * NODE_BYTES


def fixture_seed(role, key_number):
    counter = key_number.to_bytes(4, "little")
    return bytes((role ^ 0xc0) ^ counter[i % 4] ^ ((29 * i) & 255) for i in range(20))


def fixture_message(number):
    return b"ZPQ-SHA2-160 fixture message no." + number.to_bytes(4, "big")


def tree_levels(pk_seed, layer, tree, leaves):
    _, parent = tree_hashes(pk_seed)
    if len(leaves) != (1 << HEIGHTS[-1-layer]) or any(len(node) != NODE_BYTES for node in leaves):
        raise ValueError("incomplete public leaf set")
    levels = [leaves]
    for height in range(1, HEIGHTS[-1-layer] + 1):
        nodes = levels[-1]
        levels.append([parent(address(layer, tree, 2, 0, height, i//2), nodes[i]+nodes[i+1])
                       for i in range(0, len(nodes), 2)])
    return levels


def fixture_top_tree(key_number):
    pk_seed = fixture_seed(7, key_number)
    sk_seed = fixture_seed(5, key_number)
    short, long = tree_hashes(pk_seed)
    leaves = []
    for leaf in range(512):
        ends = []
        for i in range(WOTS_CHAINS):
            secret = short(address(3, 0, 5, leaf, i), sk_seed)
            ends.append(chain(short, 3, 0, leaf, i, secret, 0, 7))
        leaves.append(long(address(3, 0, 1, leaf), b"".join(ends)))
    levels = tree_levels(pk_seed, 3, 0, leaves)
    return pk_seed + levels[-1][0], levels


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
    app.send(0x26, data=path_for(top, int.from_bytes(top_index, "big")))
    drain(20)
    index = message_digest(bytes(signature), pk, message) & ((1 << 29) - 1)
    drain(FORS_END)
    for layer in (0, 1):
        drain(len(signature) + WOTS_CHAINS * NODE_BYTES)
        tree, leaf = divmod(index, 128)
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
            if len(proof) != 140 + 32:
                raise ValueError("invalid cache certificate length")
            raw = b"".join(app.send(0x2b, p1=page) for page in range(11))
            leaves = [raw[i:i+20] for i in range(0, len(raw), 20)]
            levels = tree_levels(pk[:20], layer, tree, leaves)
            path = path_for(levels, leaf)
            if path != proof[:140]:
                raise ValueError("public leaves differ from certified path")
            cache[key] = levels, proof[140:]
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
    pk, top = fixture_top_tree(0)
    if app.send(0x24, data=bytes(4)) != pk:
        raise ValueError("device fixture key mismatch")
    signature = sign(app, pk, top, {}, args.number)
    with args.output.open("xb") as output:
        output.write(signature)


if __name__ == "__main__":
    main()
