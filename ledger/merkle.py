"""Merkle tree with inclusion proofs, following the RFC 6962 (Certificate
Transparency) construction: leaves and inner nodes use different prefixes, and
the tree splits at the largest power of two smaller than n, so odd leaf counts
need no duplication.
"""
from .crypto import sha256

EMPTY_ROOT = sha256(b"")


def _leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    """Root over the raw leaf values (each leaf is hashed internally)."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return _leaf_hash(leaves[0])
    k = _split(n)
    return _node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Audit path (sibling hashes, bottom to top) for leaves[index]."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_proof(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int,
                     proof: list[bytes], root: bytes) -> bool:
    """Check that `leaf` sits at `index` in a tree of `tree_size` leaves with `root`."""
    if not 0 <= index < tree_size:
        return False

    def compute(idx: int, size: int, path: list[bytes]) -> bytes | None:
        if size == 1:
            return _leaf_hash(leaf) if not path else None
        if not path:
            return None
        k = _split(size)
        sibling = path[-1]
        if idx < k:
            sub = compute(idx, k, path[:-1])
            return None if sub is None else _node_hash(sub, sibling)
        sub = compute(idx - k, size - k, path[:-1])
        return None if sub is None else _node_hash(sibling, sub)

    return compute(index, tree_size, list(proof)) == root
