"""Baseline 2: the same ledger replicated with Raft (PySyncObj library).

Raft tolerates crashes (n = 2f+1) but trusts the leader completely: a leader
that censors, stalls while still sending heartbeats, or edits its own records
is not detected. That is the point of comparison with PBFT.

Clients send each transaction to every node (same as for PBFT). Only the
leader proposes; when a new leader is elected it proposes whatever it still
has pending, so no client retry is needed after a leader crash.

Concurrency note: PySyncObj runs its own background thread. This is the one
place in the project where a thread is used, and only because the library
requires it; the replicated state machine (the Ledger) is touched only from
that thread (under a lock for status reads), and results are handed to the
asyncio loop with call_soon_threadsafe.

Run:  python -m baselines.raft_node   (env NODE_ID, PORT, PEERS, RAFT_PEERS, ...)
"""
from __future__ import annotations

import asyncio
import os
import sys
import threading
import time
from typing import Any

from pysyncobj import SyncObj, SyncObjConf, replicated

from ledger.block import Block
from ledger.state import Ledger
from ledger.transaction import Transaction
from node.common import account_id, env_float, env_int, event, genesis_balances, log
from node.net import Conn, Network
from node.service import RequestPool


class LedgerStateMachine(SyncObj):
    def __init__(self, self_addr: str, partners: list[str], node: "RaftNode") -> None:
        self._node = node
        self.ledger = Ledger(genesis_balances())
        self.lock = threading.Lock()
        conf = SyncObjConf(
            appendEntriesUseBatch=True,
            dynamicMembershipChange=False,
            # never snapshot during an experiment (the snapshot would pickle this object)
            logCompactionMinEntries=10**9,
            logCompactionMinTime=10**9,
            # PySyncObj defaults (0.1 s heartbeat, 0.05 s tick) add up to ~100 ms of
            # idle waiting per commit. We tuned them down so the baseline is not
            # handicapped; see bench/README for the tuning runs.
            appendEntriesPeriod=env_float("RAFT_AE_PERIOD", 0.01),
            autoTickPeriod=env_float("RAFT_TICK", 0.005),
        )
        super().__init__(self_addr, partners, conf)

    @replicated
    def apply_batch(self, batch: list[dict[str, Any]]) -> int:
        txs: list[Transaction] = []
        for d in batch:
            try:
                txs.append(Transaction.from_dict(d))
            except ValueError:
                pass
        with self.lock:
            valid, flags = self.ledger.filter_valid(txs)
            block = self.ledger.build_block(valid)
            self.ledger.apply_block(block)
        self._node.loop.call_soon_threadsafe(self._node.on_applied, block, txs, flags)
        return block.height


class RaftNode:
    def __init__(self, node_id: int, raft_peers: list[str]) -> None:
        self.id = node_id
        self.batch_size = env_int("BATCH_SIZE", 50)
        self.batch_timeout = env_float("BATCH_TIMEOUT_MS", 10.0) / 1000
        self.max_inflight = env_int("MAX_INFLIGHT", 8)
        self.loop = asyncio.get_running_loop()
        self.pool = RequestPool(node_id)
        self.assigned: set[str] = set()
        self.inflight = 0
        self.silent = False
        self.was_leader = False
        self.last_leader: Any = None
        self.wake = asyncio.Event()
        me = raft_peers[node_id]
        others = [p for j, p in enumerate(raft_peers) if j != node_id]
        self.sm = LedgerStateMachine(me, others, self)

    def on_applied(self, block: Block, txs: list[Transaction], flags: list[bool]) -> None:
        self.pool.executed(block, txs, flags)
        for t in txs:
            self.assigned.discard(t.tx_id().hex())

    def _proposed(self, ids: list[str], _res: Any, err: Any) -> None:
        self.inflight -= 1
        if err is not None:  # not committed (e.g. lost leadership): allow re-proposal
            for tid in ids:
                self.assigned.discard(tid)
        self.wake.set()

    async def handle(self, msg: dict[str, Any], conn: Conn) -> None:
        kind = msg.get("type")
        if kind == "request":
            try:
                tx = Transaction.from_dict(msg["tx"])
            except (ValueError, KeyError, TypeError):
                return
            self.pool.add(tx, conn)
            if len(self.pool.pending) - len(self.assigned) >= self.batch_size:
                self.wake.set()
        elif kind == "status":
            with self.sm.lock:
                h, d = self.sm.ledger.height, self.sm.ledger.state_digest().hex()
            leader = self.sm._getLeader()
            conn.send({"type": "status", "node": self.id, "height": h, "digest": d,
                       "is_leader": self.sm._isLeader(),
                       "leader": None if leader is None else str(leader),
                       "term": self.sm.raftCurrentTerm})
        elif kind == "ctl" and conn.remote_host == "127.0.0.1":
            self.control(msg)

    def control(self, msg: dict[str, Any]) -> None:
        cmd = msg.get("cmd")
        if cmd == "censor":
            self.pool.censored_accounts = {account_id(int(i)) for i in msg.get("accounts", [])}
            event("attack_censor", accounts=msg.get("accounts"))
        elif cmd == "silent":
            self.silent = True  # keeps sending Raft heartbeats, never proposes
            event("attack_silent")
        elif cmd == "tamper":
            victim = account_id(int(msg.get("account", 0)))
            with self.sm.lock:
                self.sm.ledger.balances[victim] = self.sm.ledger.balances.get(victim, 0) + 1_000_000
            event("attack_tamper", account=msg.get("account", 0))

    async def run(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self.wake.wait(), self.batch_timeout)
                full_only = True
            except asyncio.TimeoutError:
                full_only = False
            self.wake.clear()
            is_leader = self.sm._isLeader()
            leader = self.sm._getLeader()
            if leader != self.last_leader:
                self.last_leader = leader
                event("leader", leader=None if leader is None else str(leader),
                      me=is_leader, term=self.sm.raftCurrentTerm)
            if is_leader != self.was_leader:
                self.was_leader = is_leader
                self.assigned.clear()
                self.inflight = 0
                self.pool.restart_timers()
            if not is_leader or self.silent:
                continue
            while self.inflight < self.max_inflight:
                batch = self.pool.take(self.batch_size, self.assigned)
                if not batch or (full_only and len(batch) < self.batch_size):
                    break
                ids = [t.tx_id().hex() for t in batch]
                self.assigned.update(ids)
                self.inflight += 1
                self.sm.apply_batch(
                    [t.to_dict() for t in batch],
                    callback=lambda res, err, ids=ids: self.loop.call_soon_threadsafe(
                        self._proposed, ids, res, err))


async def main() -> None:
    node_id = env_int("NODE_ID", 0)
    port = env_int("PORT", 9000)
    host = os.environ.get("HOST", "127.0.0.1")
    raft_peers = [p for p in os.environ.get("RAFT_PEERS", "").split(",") if p]
    node = RaftNode(node_id, raft_peers)
    net = Network(node_id, [], node.handle)
    server = await net.start(host, port)
    log(f"raft node {node_id} on {host}:{port}, raft {raft_peers[node_id]}")
    event("ready", t0=time.time())
    async with server:
        await node.run()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
