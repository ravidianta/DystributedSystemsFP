"""Baseline 1: a single centralized transaction server.

Same ledger code, same signed transactions, same batching rule and the same
client protocol as the replicated systems, but one process holds all state.
It is fast, and it is a single point of failure and a single point of trust:
if it crashes everything stops, and if its operator censors or edits records
nobody outside can tell.

Run:  python -m baselines.central_server     (env PORT, HOST, BATCH_SIZE, ...)
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
from typing import Any

from ledger.state import Ledger
from ledger.transaction import Transaction
from node.common import account_id, env_float, env_int, event, genesis_balances, log
from node.net import Conn, Network
from node.service import RequestPool


class CentralServer:
    def __init__(self) -> None:
        self.batch_size = env_int("BATCH_SIZE", 50)
        self.batch_timeout = env_float("BATCH_TIMEOUT_MS", 10.0) / 1000
        self.ledger = Ledger(genesis_balances())
        self.pool = RequestPool(0)
        self.silent = False
        self.wake = asyncio.Event()

    async def handle(self, msg: dict[str, Any], conn: Conn) -> None:
        kind = msg.get("type")
        if kind == "request":
            try:
                tx = Transaction.from_dict(msg["tx"])
            except (ValueError, KeyError, TypeError):
                return
            if not tx.has_valid_signature():
                return
            self.pool.add(tx, conn)
            if len(self.pool.pending) >= self.batch_size:
                self.wake.set()
        elif kind == "status":
            conn.send({"type": "status", "node": 0, "height": self.ledger.height,
                       "digest": self.ledger.state_digest().hex(), "leader": 0, "view": 0, "is_leader": True})
        elif kind == "ctl" and conn.remote_host == "127.0.0.1":
            self.control(msg)

    def control(self, msg: dict[str, Any]) -> None:
        """Attack injection for experiments (localhost only)."""
        cmd = msg.get("cmd")
        if cmd == "censor":
            self.pool.censored_accounts = {account_id(int(i)) for i in msg.get("accounts", [])}
            event("attack_censor", accounts=msg.get("accounts"))
        elif cmd == "silent":
            self.silent = True
            event("attack_silent")
        elif cmd == "tamper":
            # Operator edits a balance directly. Nothing in this design can notice.
            victim = account_id(int(msg.get("account", 0)))
            self.ledger.balances[victim] = self.ledger.balances.get(victim, 0) + 1_000_000
            event("attack_tamper", account=msg.get("account", 0))

    async def run_batches(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self.wake.wait(), self.batch_timeout)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()
            while self.pool.pending and not self.silent:
                batch = self.pool.take(self.batch_size, set())
                if not batch:
                    break
                valid, flags = self.ledger.filter_valid(batch)
                block = self.ledger.build_block(valid)
                self.ledger.apply_block(block)
                self.pool.executed(block, batch, flags)
                if len(self.pool.pending) < self.batch_size:
                    break
                await asyncio.sleep(0)  # let the server read more requests


async def main() -> None:
    port = env_int("PORT", 9000)
    host = os.environ.get("HOST", "127.0.0.1")
    srv = CentralServer()
    net = Network(0, [], srv.handle)
    server = await net.start(host, port)
    log(f"central server listening on {host}:{port}, batch {srv.batch_size}")
    event("ready", t0=time.time())
    async with server:
        await srv.run_batches()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
