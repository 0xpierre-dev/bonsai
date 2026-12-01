"""Independent A-g8 verifier derived from the Python hardware measurement host."""
import hashlib
import struct

NODE_BYTES = 20
HEIGHTS = (9, 6, 7, 7)  # Top first.
FORS_DOMAIN = b"M-Balanced/FORS+C/v1"
WOTS_DOMAIN = b"M-Balanced/WOTS+C/v1"

def address(layer, tree, kind, first=0, second=0, third=0):
    return struct.pack(">BQBIII", layer, tree, kind, first, second, third)


def seeded_hash(seed_bytes, hash_function, block_size):
    prefix = hash_function(seed_bytes.ljust(block_size, b"\0"))

    def digest(adrs, data):
        state = prefix.copy()
        state.update(adrs)
        state.update(data)
        return state.digest()[:NODE_BYTES]

    return digest


def tree_hashes(seed_bytes):
    return (seeded_hash(seed_bytes, hashlib.sha256, 64),
            seeded_hash(seed_bytes, hashlib.sha512, 128))


def message_digest(randomizer, public_key, message):
    inner = hashlib.sha512(randomizer + public_key + FORS_DOMAIN + message).digest()
    block = hashlib.sha512(randomizer + public_key[:NODE_BYTES] + inner + bytes(4)).digest()
    return int.from_bytes(block[:31], "big") >> (248 - 181)


def chain(hash256, layer, tree, leaf, chain_index, value, start, end):
    for step in range(start, end):
        value = hash256(address(layer, tree, 0, leaf, chain_index, step), value)
    return value


def verify(public_key, message, signature):
    """Recover the root using only the signed message and public data."""
    if len(public_key) != 2 * NODE_BYTES or len(signature) != 8136:
        return False
    pk_seed, root = public_key[:NODE_BYTES], public_key[NODE_BYTES:]
    hash256, hash512 = tree_hashes(pk_seed)
    digest = message_digest(signature[:NODE_BYTES], public_key, message)
    heights = HEIGHTS
    height = sum(heights)
    fors_height = 9
    digest_bits = 16 * fors_height + 8 + height
    index = digest & ((1 << height) - 1)
    grind_mask = (1 << 8) - 1
    if (digest >> height) & grind_mask:
        return False

    at = NODE_BYTES
    fors_tree, fors_leaf = divmod(index, 1 << heights[-1])
    roots = []
    for tree_number in range(16):
        shift = digest_bits - fors_height * (tree_number + 1)
        leaf_index = (digest >> shift) & ((1 << fors_height) - 1)
        absolute = (tree_number << fors_height) + leaf_index
        value = hash256(address(0, fors_tree, 3, fors_leaf, 0, absolute), signature[at:at + NODE_BYTES])
        at += NODE_BYTES
        for height in range(1, fors_height + 1):
            sibling = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            pair = (sibling + value) if absolute & 1 else (value + sibling)
            absolute >>= 1
            value = hash512(address(0, fors_tree, 3, fors_leaf, height, absolute), pair)
        roots.append(value)
    value = hash512(address(0, fors_tree, 4, fors_leaf), b"".join(roots))

    for layer, tree_height in enumerate(reversed(heights)):
        tree, leaf = divmod(index, 1 << tree_height)
        counter = signature[at:at + 4]
        at += 4
        data = WOTS_DOMAIN + pk_seed + address(layer, tree, 0, leaf) + value + counter
        encoded_digits = hashlib.sha256(data).digest()
        wots_digest = int.from_bytes(encoded_digits[:NODE_BYTES], "big")
        wots_digest <<= 54 * 3 - NODE_BYTES * 8
        digits = [
            (wots_digest >> (i * 3)) & 7
            for i in reversed(range(54))
        ]
        if sum(digits) != 229:
            return False
        endpoints = []
        for chain_index, digit in enumerate(digits):
            element = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            endpoints.append(
                chain(hash256, layer, tree, leaf, chain_index, element, digit, 7)
            )
        value = hash512(address(layer, tree, 1, leaf), b"".join(endpoints))
        for height in range(1, tree_height + 1):
            sibling = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            pair = (sibling + value) if leaf & 1 else (value + sibling)
            leaf >>= 1
            value = hash512(address(layer, tree, 2, 0, height, leaf), pair)
        index = tree
    return value == root and at == len(signature)


