"""Client-facing bookkeeping shared by PBFT, Raft and the central server.

Keeps the pool of pending client transactions, remembers which client
connections wait for which transaction, and sends one reply message per
executed block to each waiting client. Keeping this identical in all three
systems makes the benchmark comparison fair.
"""
from __future__ import annotations

import time
from collections import OrderedDict
from typing import Any

from ledger.block import Block
from ledger.transaction import Transaction

from .net import Conn


class RequestPool:
    def __init__(self, replica_id: int) -> None:
        self.replica_id = replica_id
        # tx_id hex -> (transaction, arrival time); insertion order = arrival order
        self.pending: OrderedDict[str, tuple[Transaction, float]] = OrderedDict()
        self.waiting: dict[str, set[Conn]] = {}
        self.results: dict[str, tuple[int, str, bool]] = {}  # tx_id -> (height, block hash, ok)
        self.censored_accounts: set[str] = set()  # used only by the "censor" attack

    def add(self, tx: Transaction, conn: Conn | None) -> str:
        """Register a client request. Returns its tx_id hex."""
        tid = tx.tx_id().hex()
        done = self.results.get(tid)
        if done is not None:
            if conn is not None:  # already executed: answer at once
                self._reply(conn, done[0], done[1], [[tid, done[2]]])
            return tid
        if conn is not None:
            self.waiting.setdefault(tid, set()).add(conn)
        if tid not in self.pending:
            self.pending[tid] = (tx, time.monotonic())
        return tid

    def take(self, limit: int, skip: set[str]) -> list[Transaction]:
        out: list[Transaction] = []
        for tid, (tx, _) in self.pending.items():
            if tid in skip or tx.sender in self.censored_accounts:
                continue
            out.append(tx)
            if len(out) >= limit:
                break
        return out

    def oldest_age(self) -> float:
        if not self.pending:
            return 0.0
        _, (_, t) = next(iter(self.pending.items()))
        return time.monotonic() - t

    def restart_timers(self) -> None:
        now = time.monotonic()
        for tid, (tx, _) in self.pending.items():
            self.pending[tid] = (tx, now)

    def executed(self, block: Block, batch: list[Transaction], flags: list[bool]) -> None:
        """Record results for one executed block and reply to waiting clients."""
        bhash = block.hash.hex()
        per_conn: dict[Conn, list[list[Any]]] = {}
        for tx, ok in zip(batch, flags):
            tid = tx.tx_id().hex()
            if tid in self.results:
                continue  # duplicate inside the ordered history; first result stands
            self.results[tid] = (block.height, bhash, ok)
            self.pending.pop(tid, None)
            for conn in self.waiting.pop(tid, ()):
                per_conn.setdefault(conn, []).append([tid, ok])
        for conn, res in per_conn.items():
            self._reply(conn, block.height, bhash, res)

    def _reply(self, conn: Conn, height: int, bhash: str, results: list[list[Any]]) -> None:
        conn.send({"type": "reply", "replica": self.replica_id, "height": height,
                   "block": bhash, "results": results})
