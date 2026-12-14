"""Replicated state: balances, per-account nonces and the block chain.

Every replica must apply the same blocks in the same order and reach the same
state. Validation here is deterministic so honest replicas never diverge.
"""
import json

from . import crypto
from .block import GENESIS_PREV, Block
from .transaction import Transaction


class InvalidTransaction(Exception):
    pass


class InvalidBlock(Exception):
    pass


class Ledger:
    def __init__(self, genesis_balances: dict[str, int] | None = None):
        self.balances: dict[str, int] = dict(genesis_balances or {})
        self.nonces: dict[str, int] = {}
        self.chain: list[Block] = []
        # Replicated metadata that is not a balance: PBFT keeps the membership key
        # epochs and the accountability record (proven misbehaviour) here, so that
        # they are covered by the state digest. Empty for the baselines.
        self.meta: dict = {}

    @property
    def height(self) -> int:
        return len(self.chain)

    @property
    def tip_hash(self) -> bytes:
        return self.chain[-1].hash if self.chain else GENESIS_PREV

    @staticmethod
    def _check(tx: Transaction, balances: dict, nonces: dict) -> None:
        if tx.amount <= 0:
            raise InvalidTransaction("amount must be positive")
        if tx.sender == tx.recipient:
            raise InvalidTransaction("sender and recipient are the same")
        if not tx.has_valid_signature():
            raise InvalidTransaction("bad signature")
        if tx.nonce != nonces.get(tx.sender, 0):
            raise InvalidTransaction("wrong nonce (replay or gap)")
        if balances.get(tx.sender, 0) < tx.amount:
            raise InvalidTransaction("insufficient balance")

    def validate_transaction(self, tx: Transaction) -> None:
        self._check(tx, self.balances, self.nonces)

    def filter_valid(self, txs: list[Transaction]) -> tuple[list[Transaction], list[bool]]:
        """Deterministically keep the transactions that are valid in this order.

        Used at execution time: every honest replica runs it on the same ordered
        batch and the same state, so all of them keep the same subset. A faulty
        leader that orders an invalid transaction therefore cannot make honest
        replicas diverge; the transaction is simply marked as failed.
        Returns (valid transactions, ok flag per input transaction).
        """
        balances, nonces = dict(self.balances), dict(self.nonces)
        valid: list[Transaction] = []
        flags: list[bool] = []
        for tx in txs:
            try:
                self._check(tx, balances, nonces)
            except InvalidTransaction:
                flags.append(False)
                continue
            balances[tx.sender] -= tx.amount
            balances[tx.recipient] = balances.get(tx.recipient, 0) + tx.amount
            nonces[tx.sender] = nonces.get(tx.sender, 0) + 1
            valid.append(tx)
            flags.append(True)
        return valid, flags

    def state_digest(self) -> bytes:
        """Digest of the whole replicated state: chain tip plus balances and nonces.

        Replicas exchange it in checkpoints. Two replicas with the same digest at
        the same height hold the same history and the same balances.
        """
        parts = [self.height, self.tip_hash.hex(), sorted(self.balances.items()),
                 sorted(self.nonces.items())]
        if self.meta:
            parts.append(self.meta)
        body = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
        return crypto.sha256(body)

    def build_block(self, txs: list[Transaction]) -> Block:
        """Build the next block from a list of transactions (all must be valid in order)."""
        block = Block(self.height, self.tip_hash, tuple(txs))
        self._simulate(block)  # raises if any transaction is invalid
        return block

    def _simulate(self, block: Block) -> tuple[dict, dict]:
        balances, nonces = dict(self.balances), dict(self.nonces)
        for tx in block.transactions:
            self._check(tx, balances, nonces)
            balances[tx.sender] -= tx.amount
            balances[tx.recipient] = balances.get(tx.recipient, 0) + tx.amount
            nonces[tx.sender] = nonces.get(tx.sender, 0) + 1
        return balances, nonces

    def apply_block(self, block: Block) -> None:
        """Atomically apply a block: either every transaction is valid or nothing changes."""
        if block.height != self.height:
            raise InvalidBlock("wrong height")
        if block.prev_hash != self.tip_hash:
            raise InvalidBlock("prev_hash does not match chain tip")
        try:
            balances, nonces = self._simulate(block)
        except InvalidTransaction as e:
            raise InvalidBlock(f"invalid transaction in block: {e}") from e
        self.balances, self.nonces = balances, nonces
        self.chain.append(block)
