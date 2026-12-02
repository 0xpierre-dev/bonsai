"""Second ZPQ-SHA2-160 verifier, written separately from the Rust one."""
import hashlib
import struct

NODE_BYTES = 20
HEIGHTS = (9, 6, 7, 7)  # Top first.
MESSAGE_LABEL = b"ZPQ-SHA2-160/FORS/v1"
WOTS_LABEL = b"ZPQ-SHA2-160/WOTS/v1"
WOTS_CHAINS = 54        # Base-8 digits of a 160-bit hash, padded with two zero bits.
WOTS_DIGIT_SUM = 229    # Required sum of those digits, which replaces a checksum.
WOTS_COUNTER_BYTES = 4
WOTS_BYTES = WOTS_COUNTER_BYTES + WOTS_CHAINS * NODE_BYTES
SIGNATURE_BYTES = 8136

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
    inner = hashlib.sha512(randomizer + public_key + MESSAGE_LABEL + message).digest()
    block = hashlib.sha512(randomizer + public_key[:NODE_BYTES] + inner + bytes(4)).digest()
    return int.from_bytes(block[:31], "big") >> (248 - 181)


def chain(hash256, layer, tree, leaf, chain_index, value, start, end):
    for step in range(start, end):
        value = hash256(address(layer, tree, 0, leaf, chain_index, step), value)
    return value


def wots_digits(pk_seed, layer, tree, leaf, node, counter):
    """Base-8 digits, most significant first, of the hash of a signed node and a counter."""
    data = WOTS_LABEL + pk_seed + address(layer, tree, 0, leaf) + node + counter
    value = int.from_bytes(hashlib.sha256(data).digest()[:NODE_BYTES], "big")
    value <<= WOTS_CHAINS * 3 - NODE_BYTES * 8
    return [(value >> (i * 3)) & 7 for i in reversed(range(WOTS_CHAINS))]


def verify(public_key, message, signature):
    """Recover the root using only the signed message and public data."""
    if len(public_key) != 2 * NODE_BYTES or len(signature) != SIGNATURE_BYTES:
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
        counter = signature[at:at + WOTS_COUNTER_BYTES]
        at += WOTS_COUNTER_BYTES
        digits = wots_digits(pk_seed, layer, tree, leaf, value, counter)
        if sum(digits) != WOTS_DIGIT_SUM:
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
