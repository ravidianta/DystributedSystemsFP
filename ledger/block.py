"""Blocks: ordered transactions committed by a Merkle root, hash-chained."""
from dataclasses import dataclass

from . import crypto, merkle
from .transaction import Transaction

GENESIS_PREV = b"\x00" * 32


@dataclass(frozen=True)
class Block:
    height: int
    prev_hash: bytes
    transactions: tuple[Transaction, ...]

    @property
    def merkle_root(self) -> bytes:
        return merkle.merkle_root([t.tx_id() for t in self.transactions])

    @property
    def hash(self) -> bytes:
        # Ordering comes from height (consensus sequence), not wall-clock time.
        header = self.height.to_bytes(8, "big") + self.prev_hash + self.merkle_root
        return crypto.sha256(header)

    def inclusion_proof(self, index: int) -> list[bytes]:
        return merkle.inclusion_proof([t.tx_id() for t in self.transactions], index)
