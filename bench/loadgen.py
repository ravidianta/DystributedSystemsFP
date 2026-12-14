"""Closed-loop load generator that sends signed transfers and times them.

Each simulated account has exactly one transaction outstanding at a time
(the per-account nonce forbids sending tx k+1 before tx k is committed), so
the number of accounts is the offered concurrency.

A transaction counts as committed when `quorum` replicas report the same
(height, block hash, ok) for it: quorum = f+1 for PBFT (at least one honest
replica vouches for the result), 1 for Raft and the central server, which
trust whoever answers.

Transactions are signed before the run and cached on disk so that client-side
signing does not steal CPU from the nodes during measurement.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ledger.transaction import Transaction
from node.common import account_id, account_key
from node.net import LINE_LIMIT

CACHE = Path(__file__).resolve().parent / ".cache"


@dataclass
class Record:
    account: int
    nonce: int
    t_send: float
    t_done: float | None = None
    ok: bool | None = None


def presigned(accounts: int, per_account: int) -> list[list[dict[str, Any]]]:
    """txs[i][k] = account i's k-th transfer (1 unit to account i+1), signed."""
    CACHE.mkdir(exist_ok=True)
    path = CACHE / f"presigned_{accounts}_{per_account}.json"
    if path.exists():
        return json.loads(path.read_text())
    out: list[list[dict[str, Any]]] = []
    for i in range(accounts):
        key, sender, recipient = account_key(i), account_id(i), account_id((i + 1) % accounts)
        out.append([Transaction(sender, recipient, 1, k).signed(key).to_dict()
                    for k in range(per_account)])
    path.write_text(json.dumps(out))
    return out


class Endpoint:
    def __init__(self, host: str, port: int, client: "LoadClient") -> None:
        self.host, self.port, self.client = host, port, client
        self.writer: asyncio.StreamWriter | None = None
        self.task = asyncio.create_task(self._run())

    def send(self, data: bytes) -> None:
        if self.writer is not None:
            try:
                self.writer.write(data)
            except (ConnectionError, RuntimeError):
                self.writer = None

    async def _run(self) -> None:
        while True:
            try:
                reader, writer = await asyncio.open_connection(self.host, self.port, limit=LINE_LIMIT)
            except OSError:
                await asyncio.sleep(0.3)
                continue
            self.writer = writer
            try:
                async for line in reader:
                    self.client.on_reply(json.loads(line))
            except (ConnectionError, OSError, ValueError):
                pass
            self.writer = None
            writer.close()
            await asyncio.sleep(0.3)


class LoadClient:
    def __init__(self, endpoints: list[tuple[str, int]], quorum: int) -> None:
        self.quorum = quorum
        self.endpoints = [Endpoint(h, p, self) for h, p in endpoints]
        self.futures: dict[str, asyncio.Future[bool]] = {}
        self.votes: dict[str, dict[tuple[int, str, bool], set[int]]] = {}
        self.conflicts = 0  # replies that disagree with the accepted result

    def on_reply(self, msg: dict[str, Any]) -> None:
        if msg.get("type") != "reply":
            return
        key_base = (msg["height"], msg["block"])
        for tid, ok in msg["results"]:
            fut = self.futures.get(tid)
            if fut is None or fut.done():
                continue
            votes = self.votes.setdefault(tid, {})
            voters = votes.setdefault((*key_base, bool(ok)), set())
            voters.add(msg["replica"])
            if len(votes) > 1:
                self.conflicts += 1
            if len(voters) >= self.quorum:
                fut.set_result(bool(ok))
                self.votes.pop(tid, None)

    async def submit(self, tx: dict[str, Any]) -> bool:
        tid = Transaction.from_dict(tx).tx_id().hex()
        fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self.futures[tid] = fut
        data = (json.dumps({"type": "request", "tx": tx}, separators=(",", ":")) + "\n").encode()
        for ep in self.endpoints:
            ep.send(data)
        try:
            return await fut
        finally:
            self.futures.pop(tid, None)

    async def wait_connected(self, timeout: float = 10.0, at_least: int | None = None) -> None:
        """Wait until every endpoint (or `at_least` of them) is connected."""
        need = len(self.endpoints) if at_least is None else at_least
        end = time.monotonic() + timeout
        while sum(ep.writer is not None for ep in self.endpoints) < need:
            if time.monotonic() > end:
                raise TimeoutError("could not connect to every endpoint")
            await asyncio.sleep(0.05)

    def close(self) -> None:
        for ep in self.endpoints:
            ep.task.cancel()
            if ep.writer is not None:
                ep.writer.close()


async def run_load(client: LoadClient, txs: list[list[dict[str, Any]]], duration: float,
                   accounts: list[int] | None = None) -> list[Record]:
    """Drive the accounts in a closed loop for `duration` seconds (wall clock).

    Times are time.time() so they can be lined up with node EVENT lines.
    """
    records: list[Record] = []
    deadline = time.monotonic() + duration
    ids = accounts if accounts is not None else list(range(len(txs)))

    async def account_loop(i: int) -> None:
        for k, tx in enumerate(txs[i]):
            if time.monotonic() >= deadline:
                return
            rec = Record(i, k, time.time())
            records.append(rec)
            try:
                rec.ok = await asyncio.wait_for(client.submit(tx), deadline - time.monotonic())
                rec.t_done = time.time()
            except asyncio.TimeoutError:
                return
            if not rec.ok:
                return  # a failed tx breaks this account's nonce sequence

    await asyncio.gather(*(account_loop(i) for i in ids))
    return records
