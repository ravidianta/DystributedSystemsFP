"""PBFT replica (Castro & Liskov 1999, signature variant) on top of the Ledger.

Normal case     PRE-PREPARE (primary orders a batch) -> PREPARE -> COMMIT,
                execute in sequence order, reply to the client.
Batching        the primary puts up to BATCH_SIZE requests in one sequence
                number and keeps up to MAX_INFLIGHT sequence numbers in flight.
Checkpoints     every CKPT_INTERVAL sequence numbers replicas sign their state
                digest; 2f+1 matching signatures make a stable checkpoint
                (a signed tree head that auditors and lagging replicas trust).
                The log below it is garbage-collected.
View change     if any pending request waits longer than REQUEST_TIMEOUT
                (stalled or censoring primary), or a replica receives proof
                that the primary equivocated, replicas move to view v+1 whose
                primary is (v+1) mod n. Prepared batches survive the change.
State transfer  a replica that is behind a stable checkpoint, or whose own
                state disagrees with it (tampered), fetches blocks from a peer
                and checks the result against the 2f+1-signed digest.
Accountability  conflicting signed pre-prepares (equivocation) and checkpoint
                digests that disagree with a stable checkpoint are logged as
                EVIDENCE events; both are verifiable by anyone with the public
                keys. Ejecting the faulty replica is not implemented yet.

Every protocol message is signed with the sender's ECDSA key (PBFT's MAC
optimisation is not used; signatures are simpler and make evidence
transferable, at a CPU cost that shows up in the benchmarks).

Prototype simplifications (documented so they are not over-claimed):
- a replica that restarts adopts a higher view once f+1 replicas show it,
  instead of replaying the NEW-VIEW messages it missed;
- no client-request forwarding to the primary (clients broadcast instead);
- the log, checkpoints and keys live in memory only.
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any

from ledger.block import GENESIS_PREV, Block
from ledger.state import Ledger
from ledger.transaction import Transaction

from ledger import crypto, merkle

from .accountability import PP_SKIP, check_proof  # PP_SKIP: signature covers digest, not bodies
from .common import (account_id, batch_digest, env_float, env_int, event, genesis_balances,
                     log, parse_batch, sign_msg, verify_msg)
from .net import Conn, Network
from .service import RequestPool


@dataclass
class Entry:
    seq: int
    view: int
    digest: str | None = None
    batch: list[Transaction] | None = None
    ops: list[dict[str, Any]] = field(default_factory=list)  # ejection requests in this slot
    pp: dict[str, Any] | None = None             # signed pre-prepare header
    prepares: dict[int, dict[str, Any]] = field(default_factory=dict)
    commits: dict[int, dict[str, Any]] = field(default_factory=dict)
    sent_commit: bool = False
    committed: bool = False


class Replica:
    def __init__(self, node_id: int, peers: list[str]) -> None:
        self.id = node_id
        self.n = len(peers)
        self.f = (self.n - 1) // 3
        self.batch_size = env_int("BATCH_SIZE", 50)
        self.batch_timeout = env_float("BATCH_TIMEOUT_MS", 10.0) / 1000
        self.max_inflight = env_int("MAX_INFLIGHT", 8)
        self.K = env_int("CKPT_INTERVAL", 32)
        self.L = 4 * self.K                       # log window (high watermark = h + L)
        self.req_timeout = env_float("REQUEST_TIMEOUT", 2.0)
        self.vc_timeout = env_float("VIEW_CHANGE_TIMEOUT", 2.0)
        self.net = Network(node_id, peers, self.handle, env_float("DELAY_MS", 0.0))

        # KEY_EPOCH > 0 means this process is the replacement for an ejected node
        self.key_epoch = env_int("KEY_EPOCH", 0)
        # Membership a new node is told at start (slot:epoch,...), like the config a
        # real deployment hands a replacement. The replicated state overrides it
        # once the node has caught up; without it a replacement could not check
        # signatures of other replacements and would never catch up.
        self.boot_epochs = {int(k): int(v) for k, v in
                            (x.split(":") for x in os.environ.get("EPOCHS", "").split(",") if x)}
        self.ledger = Ledger(genesis_balances())
        self.leaves: list[bytes] = []             # block hashes = leaves of the transparency log
        self.certs: dict[int, list[dict[str, Any]]] = {}   # recent stable checkpoint certificates
        self.pending_ops: dict[tuple[str, int, int], tuple[dict[str, Any], float]] = {}
        self.ejected = False
        self.fork: dict[str, Any] | None = None   # "splitview" attack state
        self.pool = RequestPool(node_id)
        self.view = 0
        self.status = "normal"                    # or "viewchange"
        self.target_view = 0
        self.vc_deadline = 0.0
        self.vc_attempts = 0
        self.log: dict[int, Entry] = {}
        self.last_exec = 0
        self.next_seq = 1
        self.assigned: set[str] = set()           # tx ids already given a seq in this view
        self.assigned_ops: set[tuple[str, int, int]] = set()
        self.stable_seq = 0
        self.stable_digest = Ledger(genesis_balances()).state_digest().hex()
        self.stable_proof: list[dict[str, Any]] = []
        self.ckpt_votes: dict[int, dict[int, dict[str, Any]]] = {}
        self.my_ckpt: dict[int, str] = {}
        self.snapshots: dict[int, tuple[dict[str, int], dict[str, int], dict[str, Any]]] = {}
        self.vc_msgs: dict[int, dict[int, dict[str, Any]]] = {}
        self.newview_sent: set[int] = set()
        self.installed: set[int] = {0}
        self.vc_started = 0.0
        self.future: list[dict[str, Any]] = []    # messages for views we have not entered yet
        self.peer_views: dict[int, int] = {}
        self.fetching = False
        self.fetch_reset = False
        self.fetch_retry = False
        self.fetch_started = 0.0
        self.fetch_target: tuple[int, str] = (0, "")
        self.reported: set[tuple[str, int, int]] = set()
        self.byz: set[str] = set()                # attack modes switched on via ctl
        self.wake = asyncio.Event()
        self.view_changes = 0

    # ------------------------------------------------------------ helpers
    def epoch_of(self, j: int) -> int:
        """Current key epoch of replica slot j, from the replicated state."""
        if j == self.id:
            return self.key_epoch
        epochs = self.ledger.meta.get("epochs", {})
        return int(epochs[str(j)]) if str(j) in epochs else self.boot_epochs.get(j, 0)

    def sign(self, msg: dict[str, Any], skip: tuple[str, ...] = ("sig",)) -> dict[str, Any]:
        return sign_msg(self.id, msg, skip, self.key_epoch)

    def verify(self, j: int, msg: dict[str, Any], skip: tuple[str, ...] = ("sig",)) -> bool:
        return verify_msg(j, msg, skip, self.epoch_of(int(j)))

    def epochs(self) -> dict[int, int]:
        epochs = self.ledger.meta.get("epochs", {})
        return {j: int(epochs[str(j)]) if str(j) in epochs else self.boot_epochs.get(j, 0)
                for j in range(self.n)}

    def epoch_of_slot_in_state(self) -> int:
        return int(self.ledger.meta.get("epochs", {}).get(str(self.id), 0))

    # ------------------------------------------------------------ transparency log
    def root_at(self, size: int) -> bytes:
        """Merkle root (RFC 6962) over the first `size` block hashes."""
        if size > len(self.leaves):  # we do not hold that much history (yet): never cache
            return merkle.merkle_root(self.leaves[:size])
        cache = self.__dict__.setdefault("_roots", {})
        if size not in cache:
            if len(cache) > 256:
                cache.clear()
            cache[size] = merkle.merkle_root(self.leaves[:size])
        return cache[size]

    def fork_view(self, size: int) -> tuple[list[bytes], dict[int, Block]]:
        """ATTACK (splitview): the history this replica pretends to have. One
        transfer at height h0 is hidden and every later block is re-chained, so
        the forked log is internally consistent and its proofs verify."""
        assert self.fork is not None
        cache = self.fork.setdefault("cache", {})
        if size in cache:
            return cache[size]
        h0 = self.fork["h0"]
        leaves = list(self.leaves[:h0])
        prev = self.ledger.chain[h0 - 1].hash if h0 > 0 else GENESIS_PREV
        altered: dict[int, Block] = {}
        for h in range(h0, min(size, self.ledger.height)):
            txs = self.ledger.chain[h].transactions
            b = Block(h, prev, tuple(txs[1:] if h == h0 else txs))
            altered[h] = b
            leaves.append(b.hash)
            prev = b.hash
        cache.clear()
        cache[size] = (leaves, altered)
        return leaves, altered

    def sth_reply(self, size: Any) -> dict[str, Any]:
        """What an auditor gets: this replica's own signed tree head, plus the
        2f+1 checkpoint certificate for the same log size if we have it."""
        S = self.stable_seq if size is None else int(size)
        cert = self.certs.get(S)
        if S > len(self.leaves) or S <= 0:
            return {"type": "sth_reply", "size": S, "own": None, "cert": cert}
        if self.fork is not None and S > self.fork["h0"]:
            root = merkle.merkle_root(self.fork_view(S)[0][:S])
            cert = None  # withhold certificates that would expose the fork
        else:
            root = self.root_at(S)
        own = self.sign({"type": "sth", "s": S, "root": root.hex(), "from": self.id})
        return {"type": "sth_reply", "size": S, "own": own, "cert": cert}

    def proof_reply(self, size: int, height: int) -> dict[str, Any]:
        """Inclusion proof for one transaction of block `height` in the log of
        `size` blocks: tx -> block Merkle root -> block hash -> log root."""
        if not 0 <= height < size <= len(self.leaves):
            return {"type": "proof_reply", "error": "out of range"}
        leaves, block = self.leaves[:size], self.ledger.chain[height]
        if self.fork is not None and size > self.fork["h0"]:
            fl, altered = self.fork_view(size)
            leaves, block = fl[:size], altered.get(height, block)
        if not block.transactions:
            return {"type": "proof_reply", "error": "empty block"}
        k = random.randrange(len(block.transactions))
        ids = [t.tx_id() for t in block.transactions]
        return {"type": "proof_reply", "size": size, "height": height, "prev": block.prev_hash.hex(),
                "txroot": block.merkle_root.hex(), "ntx": len(ids), "index": k, "tx_id": ids[k].hex(),
                "tx_proof": [x.hex() for x in merkle.inclusion_proof(ids, k)],
                "log_proof": [x.hex() for x in merkle.inclusion_proof(leaves, height)]}

    def primary(self, v: int | None = None) -> int:
        return (self.view if v is None else v) % self.n

    @property
    def is_primary(self) -> bool:
        return self.primary() == self.id

    def entry(self, s: int) -> Entry:
        e = self.log.get(s)
        if e is None or e.view != self.view:
            e = Entry(s, self.view)
            self.log[s] = e
        return e

    def in_window(self, s: int) -> bool:
        return self.stable_seq < s <= self.stable_seq + self.L

    # ------------------------------------------------------------ dispatch
    async def handle(self, msg: dict[str, Any], conn: Conn) -> None:
        kind = msg.get("type")
        if self.ejected and kind not in ("status", "sth", "proof"):
            return  # an ejected replica stays up only to answer questions about itself
        try:
            if kind == "request":
                self.on_request(msg, conn)
            elif kind == "status":
                conn.send(self.status_msg())
            elif kind == "ctl":
                if conn.remote_host == "127.0.0.1":
                    self.control(msg)
            elif kind == "fetch":
                self.on_fetch(msg)
            elif kind == "state":
                self.on_state(msg)
            elif kind == "evidence":      # from replicas or outside auditors: self-verifying
                self.submit_proof(msg["proof"])
            elif kind == "sth":
                conn.send(self.sth_reply(msg.get("size")))
            elif kind == "proof":
                conn.send(self.proof_reply(int(msg["size"]), int(msg["height"])))
            elif kind in ("preprepare", "prepare", "commit", "checkpoint",
                          "viewchange", "newview"):
                self.on_protocol(msg)
        except (KeyError, TypeError, ValueError) as e:
            log(f"dropped malformed {kind}: {e!r}")

    def status_msg(self) -> dict[str, Any]:
        return {"type": "status", "node": self.id, "view": self.view, "status": self.status,
                "height": self.ledger.height, "digest": self.ledger.state_digest().hex(),
                "last_exec": self.last_exec, "stable": self.stable_seq,
                "is_leader": self.is_primary and not self.ejected, "view_changes": self.view_changes,
                "key_epoch": self.key_epoch, "ejected": self.ejected,
                "convicted": self.ledger.meta.get("convicted", []),
                "log_size": self.stable_seq, "log_root": self.root_at(self.stable_seq).hex()}

    def on_protocol(self, msg: dict[str, Any]) -> None:
        sender = int(msg["from"])
        if not 0 <= sender < self.n or sender == self.id:
            return
        kind = msg["type"]
        skip = PP_SKIP if kind == "preprepare" else ("sig",)
        if kind not in ("newview", "viewchange") and not self.verify(sender, msg, skip):
            return  # those two are verified inside their handlers
        if kind == "checkpoint":
            self.on_checkpoint(msg)
            return
        if kind == "viewchange":
            self.on_viewchange(msg)
            return
        if kind == "newview":
            self.on_newview(msg)
            return
        v = int(msg["v"])
        self.note_peer_view(sender, v)
        if v > self.view or (v == self.view and self.status != "normal"):
            if len(self.future) < 50_000:
                self.future.append(msg)
            return
        if v < self.view:
            return
        if kind == "preprepare":
            self.on_preprepare(msg)
        elif kind == "prepare":
            self.on_prepare(msg)
        elif kind == "commit":
            self.on_commit(msg)

    # ------------------------------------------------------------ requests
    def on_request(self, msg: dict[str, Any], conn: Conn) -> None:
        tx = Transaction.from_dict(msg["tx"])
        if not tx.has_valid_signature():
            return
        self.pool.add(tx, conn)
        if self.is_primary and len(self.pool.pending) - len(self.assigned) >= self.batch_size:
            self.wake.set()

    def propose(self, full_only: bool) -> None:
        if not self.is_primary or self.status != "normal" or "silent" in self.byz:
            return
        while (self.next_seq <= self.last_exec + self.max_inflight
               and self.in_window(self.next_seq)):
            batch = self.pool.take(self.batch_size, self.assigned)
            ops = [op for key, (op, _) in self.pending_ops.items() if key not in self.assigned_ops]
            if not batch and not ops:
                return
            if full_only and len(batch) < self.batch_size and not ops:
                return
            s = self.next_seq
            self.next_seq += 1
            self.assigned.update(t.tx_id().hex() for t in batch)
            self.assigned_ops.update(self.op_key(op) for op in ops)
            if "equivocate" in self.byz:
                self.equivocate(s, batch)
                continue
            pp = self.make_preprepare(self.view, s, batch, ops)
            e = self.entry(s)
            e.digest, e.batch, e.ops, e.pp = pp["d"], batch, ops, self.pp_header(pp)
            self.net.broadcast(pp)

    def make_preprepare(self, v: int, s: int, batch: list[Transaction],
                        ops: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        pp = {"type": "preprepare", "v": v, "s": s, "d": batch_digest(batch, ops), "from": self.id}
        self.sign(pp, PP_SKIP)
        pp["batch"] = [t.to_dict() for t in batch]
        if ops:
            pp["ops"] = ops
        return pp

    @staticmethod
    def pp_header(pp: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in pp.items() if k not in ("batch", "ops")}

    def equivocate(self, s: int, batch: list[Transaction]) -> None:
        """ATTACK: send one batch to half the backups and a different one to the rest."""
        other = batch[:-1] if len(batch) > 1 else []
        pa = self.make_preprepare(self.view, s, batch)
        pb = self.make_preprepare(self.view, s, other)
        e = self.entry(s)
        e.digest, e.batch, e.pp = pa["d"], batch, self.pp_header(pa)
        backups = [j for j in range(self.n) if j != self.id]
        for k, j in enumerate(backups):
            self.net.send(j, pa if k < len(backups) // 2 + 1 else pb)
        event("attack_equivocate", seq=s)

    # ------------------------------------------------------------ normal case
    def on_preprepare(self, msg: dict[str, Any]) -> None:
        s, v, d = int(msg["s"]), int(msg["v"]), str(msg["d"])
        if int(msg["from"]) != self.primary(v) or not self.in_window(s) or s <= self.last_exec:
            return
        e = self.entry(s)
        if e.pp is not None:
            if e.digest != d:
                self.report_equivocation(e.pp, self.pp_header(msg))
            return
        batch = parse_batch(msg["batch"])
        ops = msg.get("ops") or []
        if not isinstance(ops, list) or batch_digest(batch, ops) != d:
            return
        e.digest, e.batch, e.ops, e.pp = d, batch, ops, self.pp_header(msg)
        for t in batch:
            self.assigned.add(t.tx_id().hex())
        prep = self.sign({"type": "prepare", "v": v, "s": s, "d": d, "from": self.id,
                                  "pp": e.pp})
        e.prepares[self.id] = prep
        self.net.broadcast(prep)
        self.check_prepared(e)

    def on_prepare(self, msg: dict[str, Any]) -> None:
        s, sender = int(msg["s"]), int(msg["from"])
        # Prepares and commits for already-executed slots are still processed:
        # after a view change a slower replica may need our votes for them.
        if not self.in_window(s) or sender == self.primary():
            return
        e = self.entry(s)
        e.prepares[sender] = msg
        # Prepares carry the primary's signed pre-prepare header. If it differs
        # from ours, the primary signed two different batches for one slot.
        pp = msg.get("pp")
        if (e.pp is not None and isinstance(pp, dict) and pp.get("d") != e.digest
                and pp.get("s") == s and pp.get("v") == self.view):
            self.report_equivocation(e.pp, pp)
        self.check_prepared(e)

    def prepared(self, e: Entry) -> bool:
        if e.pp is None:
            return False
        ok = sum(1 for j, m in e.prepares.items() if m["d"] == e.digest and j != self.primary(e.view))
        return ok >= 2 * self.f

    def check_prepared(self, e: Entry) -> None:
        if e.sent_commit or not self.prepared(e):
            return
        e.sent_commit = True
        com = self.sign({"type": "commit", "v": e.view, "s": e.seq, "d": e.digest,
                                 "from": self.id})
        e.commits[self.id] = com
        self.net.broadcast(com)
        self.check_committed(e)

    def on_commit(self, msg: dict[str, Any]) -> None:
        s = int(msg["s"])
        if not self.in_window(s):
            return
        e = self.entry(s)
        e.commits[int(msg["from"])] = msg
        self.check_committed(e)

    def check_committed(self, e: Entry) -> None:
        if e.committed or not e.sent_commit:
            return
        if sum(1 for m in e.commits.values() if m["d"] == e.digest) >= 2 * self.f + 1:
            e.committed = True
            self.try_execute()

    def try_execute(self) -> None:
        while True:
            e = self.log.get(self.last_exec + 1)
            if e is None or not e.committed or e.batch is None:
                break
            self.execute(e.batch, e.ops)
            self.last_exec += 1
            if self.last_exec % self.K == 0:
                self.send_checkpoint(self.last_exec)
        self.wake.set()

    def execute(self, batch: list[Transaction], ops: list[dict[str, Any]] | None = None) -> None:
        valid, flags = self.ledger.filter_valid(batch)
        block = self.ledger.build_block(valid)
        self.ledger.apply_block(block)
        self.leaves.append(block.hash)
        self.pool.executed(block, batch, flags)
        for t in batch:
            self.assigned.discard(t.tx_id().hex())
        for op in ops or []:
            self.execute_op(op, block.height + 1)

    # ------------------------------------------------------------ accountability: ejection
    @staticmethod
    def op_key(op: dict[str, Any]) -> tuple[str, int, int]:
        return (str(op.get("proof", {}).get("kind")), int(op.get("accused", -1)), int(op.get("epoch", -1)))

    def execute_op(self, op: dict[str, Any], seq: int) -> None:
        """Runs at the same sequence number on every honest replica. The proof is
        re-checked here against the replicated membership, so the outcome is
        deterministic, and an op ordered by 2f+1 replicas (the prepare/commit
        quorum) is the vote that ejects the accused."""
        key = self.op_key(op)
        self.pending_ops.pop(key, None)
        self.assigned_ops.discard(key)
        if op.get("type") != "eject":
            return
        accused = check_proof(op.get("proof", {}), self.n, self.f, self.epochs())
        if accused is None or accused != int(op.get("accused", -1)):
            return
        meta = self.ledger.meta
        epochs = meta.setdefault("epochs", {})
        old = int(epochs.get(str(accused), 0))
        if old != int(op.get("epoch", -1)):
            return  # already ejected (duplicate request)
        epochs[str(accused)] = old + 1
        meta.setdefault("convicted", []).append(
            {"seq": seq, "accused": accused, "kind": op["proof"]["kind"], "new_epoch": old + 1,
             "proof": crypto.sha256(json.dumps(op["proof"], sort_keys=True).encode()).hex()[:16]})
        event("ejected", accused=accused, kind=op["proof"]["kind"], seq=seq, new_epoch=old + 1)
        log(f"replica {accused} EJECTED at seq {seq} ({op['proof']['kind']}); "
            f"its slot now needs key epoch {old + 1}")
        if accused == self.id:
            self.ejected = self.key_epoch < old + 1
        elif accused == self.primary() and self.status == "normal":
            asyncio.get_running_loop().call_soon(self.start_view_change, self.view + 1, "primary_ejected")

    def submit_proof(self, proof: dict[str, Any]) -> None:
        """Queue an ejection request if `proof` convicts a current member."""
        accused = check_proof(proof, self.n, self.f, self.epochs())
        if accused is None:
            return
        op = {"type": "eject", "accused": accused, "epoch": self.epochs()[accused], "proof": proof}
        key = self.op_key(op)
        if key in self.pending_ops:
            return
        self.pending_ops[key] = (op, time.monotonic())
        event("evidence_queued", accused=accused, kind=proof["kind"])
        self.net.broadcast({"type": "evidence", "proof": proof})
        self.wake.set()

    # ------------------------------------------------------------ checkpoints
    def send_checkpoint(self, s: int) -> None:
        d = self.ledger.state_digest().hex()
        self.my_ckpt[s] = d
        # keep balances/nonces at checkpoints so lagging replicas can fetch a snapshot
        self.snapshots[s] = (dict(self.ledger.balances), dict(self.ledger.nonces),
                             json.loads(json.dumps(self.ledger.meta)))
        for old in [k for k in self.snapshots if k < s - 4 * self.K]:
            del self.snapshots[old]
        msg = self.sign({"type": "checkpoint", "s": s, "d": d, "from": self.id,
                         "height": self.ledger.height, "tip": self.ledger.tip_hash.hex(),
                         "root": self.root_at(s).hex()})
        self.ckpt_votes.setdefault(s, {})[self.id] = msg
        self.net.broadcast(msg)
        self.check_stable(s)

    def on_checkpoint(self, msg: dict[str, Any]) -> None:
        s, sender = int(msg["s"]), int(msg["from"])
        if s == self.stable_seq and msg["d"] != self.stable_digest:
            self.report_divergence(sender, msg)
        if s <= self.stable_seq:
            return
        self.ckpt_votes.setdefault(s, {})[sender] = msg
        self.check_stable(s)

    def check_stable(self, s: int) -> None:
        votes = self.ckpt_votes.get(s, {})
        by_digest: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for m in votes.values():
            by_digest.setdefault((m["d"], m.get("root", "")), []).append(m)
        for (d, _root), msgs in by_digest.items():
            if len(msgs) >= 2 * self.f + 1 and s > self.stable_seq:
                self.make_stable(s, d, msgs[: 2 * self.f + 1])
                for m in votes.values():
                    if m["d"] != d:
                        self.report_divergence(int(m["from"]), m)
                return

    def make_stable(self, s: int, d: str, proof: list[dict[str, Any]]) -> None:
        self.stable_seq, self.stable_digest, self.stable_proof = s, d, proof
        self.certs[s] = proof  # the signed tree head certificate for log size s
        for old in [k for k in self.certs if k < s - 64 * self.K]:
            del self.certs[old]
        event("checkpoint", seq=s, digest=d[:16])
        for old in [k for k in self.log if k <= s]:
            del self.log[old]
        for old in [k for k in self.ckpt_votes if k < s]:
            del self.ckpt_votes[old]
        if self.status == "viewchange" and len(self.vc_msgs.get(self.target_view, {})) < self.f + 1:
            # 2f+1 replicas just certified progress and too few want a new view:
            # the suspicion was local (e.g. we were lagging), so drop it.
            self.status = "normal"
            self.target_view = self.view
            self.vc_attempts = 0
            self.pool.restart_timers()
            event("view_change_abandoned", view=self.view)
            self.replay_future()
        mine = self.my_ckpt.get(s)
        if mine is not None and mine != d:
            event("self_divergence", seq=s)
            log(f"my state at seq {s} disagrees with the 2f+1 checkpoint: re-syncing")
            self.start_fetch(reset=True)
        elif self.last_exec < s:
            self.start_fetch(reset=False)
        self.wake.set()

    # ------------------------------------------------------------ state transfer
    def start_fetch(self, reset: bool) -> None:
        if self.fetching:
            return
        self.fetching = True
        self.fetch_reset = reset
        self.fetch_target = (self.stable_seq, self.stable_digest)
        if not self.fetch_retry:  # measure from the first attempt, across retries
            self.fetch_started = time.time()
        self.fetch_retry = False
        signers = [int(m["from"]) for m in self.stable_proof if int(m["from"]) != self.id]
        from_h = 0 if reset else self.ledger.height
        for j in signers[:2]:
            self.net.send(j, {"type": "fetch", "from": self.id, "from_height": from_h,
                              "to_height": self.stable_seq})
        asyncio.get_running_loop().call_later(3.0, self._fetch_timeout)

    def _fetch_timeout(self) -> None:
        if self.fetching:
            self.fetching = False
            self.fetch_retry = True
            if self.last_exec < self.stable_seq or self.ledger.state_digest().hex() != self.stable_digest:
                self.start_fetch(self.fetch_reset)

    def on_fetch(self, msg: dict[str, Any]) -> None:
        """Send blocks [from_height, to_height) plus the balances/nonces snapshot
        at to_height. The requester checks it against the 2f+1-signed digest."""
        j = int(msg["from"])
        lo, hi = int(msg["from_height"]), int(msg["to_height"])
        snap = self.snapshots.get(hi)
        if snap is None or self.ledger.height < hi:
            return
        blocks = [[t.to_dict() for t in b.transactions] for b in self.ledger.chain[lo:hi]]
        self.net.send(j, {"type": "state", "from": self.id, "from_height": lo, "to_height": hi,
                          "blocks": blocks, "balances": snap[0], "nonces": snap[1], "meta": snap[2]})

    def on_state(self, msg: dict[str, Any]) -> None:
        """Install a snapshot without re-executing history: rebuild the hash chain
        from the received blocks, take balances/nonces from the snapshot, and accept
        only if the resulting state digest equals the 2f+1-signed checkpoint digest.
        (The digest covers height, chain tip, balances and nonces, so a faulty peer
        cannot alter any of them without the check failing.)"""
        if not self.fetching:
            return
        seq, digest = self.fetch_target
        lo = int(msg["from_height"])
        if int(msg["to_height"]) != seq or lo > self.ledger.height:
            return
        if self.fetch_reset and lo != 0:
            return
        new = Ledger({})
        new.chain = list(self.ledger.chain[:lo])
        try:
            for raw in msg["blocks"]:
                txs = parse_batch(raw)
                new.chain.append(Block(new.height, new.tip_hash, tuple(txs)))
            new.balances = {str(k): int(v) for k, v in msg["balances"].items()}
            new.nonces = {str(k): int(v) for k, v in msg["nonces"].items()}
            new.meta = msg.get("meta") or {}
            if not isinstance(new.meta, dict):
                return
        except (ValueError, TypeError, AttributeError):
            return  # garbage from a faulty peer; the timeout retries elsewhere
        if new.height != seq or new.state_digest().hex() != digest:
            return  # does not match the 2f+1-signed checkpoint: reject
        applied = new.chain[self.ledger.height if not self.fetch_reset else 0:]
        self.ledger = new
        self.leaves = [b.hash for b in new.chain]
        self.__dict__.pop("_roots", None)  # history was replaced: cached roots are stale
        if self.epoch_of_slot_in_state() > self.key_epoch:
            self.ejected = True
            event("i_am_ejected", key_epoch=self.key_epoch)
        for block in applied:
            txs = list(block.transactions)
            self.pool.executed(block, txs, [True] * len(txs))
            for t in txs:
                self.assigned.discard(t.tx_id().hex())
        self.last_exec = seq
        self.next_seq = max(self.next_seq, self.last_exec + 1)
        self.fetching = False
        self.pool.restart_timers()  # we were behind, not the primary: do not blame it
        event("state_transfer", seq=seq, blocks=len(applied),
              reset=self.fetch_reset, took=time.time() - self.fetch_started)
        if self.stable_seq > self.last_exec:  # the cluster moved on meanwhile
            self.start_fetch(reset=False)
        self.try_execute()

    # ------------------------------------------------------------ accountability
    def report_equivocation(self, a: dict[str, Any], b: dict[str, Any]) -> None:
        """Two pre-prepares for the same (view, seq), both signed by the primary."""
        p = self.primary(int(a["v"]))
        if not (self.verify(p, a, PP_SKIP) and self.verify(p, b, PP_SKIP)):
            return
        if a["s"] != b["s"] or a["v"] != b["v"] or a["d"] == b["d"]:
            return
        key = ("equivocation", p, int(a["v"]))
        if key in self.reported:
            return
        self.reported.add(key)
        event("evidence_equivocation", accused=p, view=a["v"], seq=a["s"])
        log(f"EVIDENCE: primary {p} signed two batches for seq {a['s']} in view {a['v']}")
        self.submit_proof({"kind": "equivocation", "a": a, "b": b})
        if int(a["v"]) == self.view:
            self.start_view_change(self.view + 1, "equivocation")

    def report_divergence(self, j: int, ckpt: dict[str, Any]) -> None:
        key = ("divergence", j, int(ckpt["s"]))
        if key in self.reported or j == self.id:
            return
        self.reported.add(key)
        event("evidence_divergence", accused=j, seq=ckpt["s"])
        log(f"EVIDENCE: replica {j} signed state digest {ckpt['d'][:12]} at seq {ckpt['s']}, "
            f"stable checkpoint says {self.stable_digest[:12]}")
        cert = self.certs.get(int(ckpt["s"]))
        if cert:
            self.submit_proof({"kind": "divergence", "ckpt": ckpt, "cert": cert})

    # ------------------------------------------------------------ view change
    def note_peer_view(self, j: int, v: int) -> None:
        """Liveness shortcut for restarted or partitioned replicas: if f+1
        replicas are in a higher view, at least one honest replica is, so move
        there (instead of replaying the NEW-VIEW we missed)."""
        if v > self.peer_views.get(j, -1):
            self.peer_views[j] = v
        if v <= self.view:
            return
        higher = sorted((pv for pv in self.peer_views.values() if pv > self.view), reverse=True)
        if len(higher) >= self.f + 1:
            cand = higher[self.f]
            if self.status == "normal" or cand >= self.target_view:
                event("view_adopted", view=cand)
                self.enter_view(cand)

    def start_view_change(self, new_v: int, reason: str) -> None:
        if new_v <= self.view or (self.status == "viewchange" and new_v <= self.target_view):
            return
        if self.status == "normal":
            self.vc_started = time.monotonic()
        self.status = "viewchange"
        self.target_view = new_v
        self.vc_attempts += 1
        self.vc_deadline = time.monotonic() + self.vc_timeout * (2 ** min(self.vc_attempts - 1, 4))
        event("view_change_start", new_view=new_v, reason=reason)
        P = []
        for s, e in sorted(self.log.items()):
            if s > self.stable_seq and e.batch is not None and self.prepared(e):
                P.append({"s": s, "v": e.view, "d": e.digest, "pp": e.pp,
                          "batch": [t.to_dict() for t in e.batch], "ops": e.ops,
                          "prepares": [m for j, m in e.prepares.items()
                                       if m["d"] == e.digest and j != self.primary(e.view)][: 2 * self.f]})
        vc = self.sign({"type": "viewchange", "v": new_v, "s": self.stable_seq,
                                "d": self.stable_digest, "C": self.stable_proof, "P": P,
                                "from": self.id})
        self.vc_msgs.setdefault(new_v, {})[self.id] = vc
        self.net.broadcast(vc)
        self.maybe_new_view(new_v)

    def valid_viewchange(self, vc: dict[str, Any]) -> bool:
        sender = int(vc["from"])
        if not self.verify(sender, vc):
            return False
        s = int(vc["s"])
        if s > 0:  # checkpoint certificate: 2f+1 signed, matching
            signers = {int(m["from"]) for m in vc["C"]
                       if m["s"] == s and m["d"] == vc["d"] and self.verify(int(m["from"]), m)}
            if len(signers) < 2 * self.f + 1:
                return False
        for p in vc["P"]:  # prepared certificates
            v, ps, d = int(p["v"]), int(p["s"]), p["d"]
            pp = p["pp"]
            if (pp["v"] != v or pp["s"] != ps or pp["d"] != d
                    or not self.verify(self.primary(v), pp, PP_SKIP)
                    or batch_digest(parse_batch(p["batch"]), p.get("ops") or []) != d):
                return False
            ok = {int(m["from"]) for m in p["prepares"]
                  if m["v"] == v and m["s"] == ps and m["d"] == d
                  and int(m["from"]) != self.primary(v) and self.verify(int(m["from"]), m)}
            if len(ok) < 2 * self.f:
                return False
        return True

    def on_viewchange(self, msg: dict[str, Any]) -> None:
        v, sender = int(msg["v"]), int(msg["from"])
        if v <= self.view or sender in self.vc_msgs.get(v, {}):
            return
        if not self.valid_viewchange(msg):
            return
        self.vc_msgs.setdefault(v, {})[sender] = msg
        # Join rule: f+1 replicas want a higher view -> at least one honest one does.
        others = {j for vv, ms in self.vc_msgs.items() if vv > max(self.view, self.target_view)
                  for j in ms}
        if len(others) >= self.f + 1:
            vmin = min(vv for vv, ms in self.vc_msgs.items()
                       if vv > max(self.view, self.target_view) and ms)
            self.start_view_change(vmin, "joined")
        self.maybe_new_view(v)

    def compute_O(self, v: int, V: list[dict[str, Any]]) -> tuple[int, list[tuple[int, str, list[dict[str, Any]], list[dict[str, Any]]]]]:
        min_s = max(int(m["s"]) for m in V)
        best: dict[int, dict[str, Any]] = {}
        for m in V:
            for p in m["P"]:
                s = int(p["s"])
                if s > min_s and (s not in best or int(p["v"]) > int(best[s]["v"])):
                    best[s] = p
        max_s = max(best) if best else min_s
        O = []
        for s in range(min_s + 1, max_s + 1):
            if s in best:
                O.append((s, best[s]["d"], best[s]["batch"], best[s].get("ops") or []))
            else:
                O.append((s, batch_digest([]), [], []))  # null request fills the gap
        return min_s, O

    def maybe_new_view(self, v: int) -> None:
        if self.primary(v) != self.id or v in self.newview_sent or v <= self.view:
            return
        if self.status != "viewchange" or self.target_view != v:
            return
        V = list(self.vc_msgs.get(v, {}).values())
        if len(V) < 2 * self.f + 1:
            return
        self.newview_sent.add(v)
        V = V[: 2 * self.f + 1]
        _, O = self.compute_O(v, V)
        pps = []
        for s, d, raw, ops in O:
            pp = {"type": "preprepare", "v": v, "s": s, "d": d, "from": self.id}
            self.sign(pp, PP_SKIP)
            pp["batch"] = raw
            if ops:
                pp["ops"] = ops
            pps.append(pp)
        nv = self.sign({"type": "newview", "v": v, "V": V, "O": pps, "from": self.id})
        self.net.broadcast(nv)
        self.install_new_view(nv)

    def on_newview(self, msg: dict[str, Any]) -> None:
        v = int(msg["v"])
        if (v < self.view or v in self.installed or int(msg["from"]) != self.primary(v)
                or not self.verify(int(msg["from"]), msg)):
            return
        V = msg["V"]
        senders = {int(m["from"]) for m in V if int(m["v"]) == v and self.valid_viewchange(m)}
        if len(senders) < 2 * self.f + 1:
            return
        _, O = self.compute_O(v, V)
        got = [(int(p["s"]), p["d"]) for p in msg["O"]]
        if got != [(s, d) for s, d, _, _ in O]:
            log(f"rejecting NEW-VIEW {v}: O does not match the view-change messages")
            return
        self.install_new_view(msg)

    def install_new_view(self, nv: dict[str, Any]) -> None:
        v = int(nv["v"])
        V = nv["V"]
        min_s, _ = self.compute_O(v, V)
        took = time.monotonic() - self.vc_started if self.status == "viewchange" else 0.0
        self.installed.add(v)
        self.enter_view(v)
        event("new_view", view=v, primary=self.primary(v), took=took)
        # Adopt the newest checkpoint certificate carried in V if it is ahead of ours.
        best = max(V, key=lambda m: int(m["s"]))
        if int(best["s"]) > self.stable_seq:
            self.make_stable(int(best["s"]), best["d"], best["C"])
        max_s = min_s
        for pp in nv["O"]:
            s = int(pp["s"])
            max_s = max(max_s, s)
            # Re-agree on every slot in O, including ones this replica already
            # executed (it will not execute them twice), so that replicas that
            # had not executed them yet can collect 2f+1 votes.
            batch = parse_batch(pp["batch"])
            ops = pp.get("ops") or []
            if batch_digest(batch, ops) != pp["d"]:
                continue
            e = self.entry(s)
            e.digest, e.batch, e.ops, e.pp = pp["d"], batch, ops, self.pp_header(pp)
            for op in ops:
                self.assigned_ops.add(self.op_key(op))
            if s > self.last_exec:
                for t in batch:
                    self.assigned.add(t.tx_id().hex())
            if not self.is_primary:
                prep = self.sign({"type": "prepare", "v": v, "s": s, "d": e.digest,
                                          "from": self.id, "pp": e.pp})
                e.prepares[self.id] = prep
                self.net.broadcast(prep)
        self.next_seq = max(max_s, self.last_exec) + 1
        self.replay_future()
        self.wake.set()

    def enter_view(self, v: int) -> None:
        if v < self.view:
            return
        if v > self.view:
            self.view_changes += 1
        self.view = v
        self.status = "normal"
        self.target_view = v
        self.vc_attempts = 0
        self.assigned.clear()
        self.assigned_ops.clear()
        now = time.monotonic()
        self.pending_ops = {k: (op, now) for k, (op, _) in self.pending_ops.items()}
        for s in [k for k, e in self.log.items() if e.view < v and not e.committed]:
            del self.log[s]
        self.next_seq = self.last_exec + 1
        self.pool.restart_timers()
        for old in [k for k in self.vc_msgs if k <= v]:
            del self.vc_msgs[old]
        self.replay_future()

    def replay_future(self) -> None:
        msgs, self.future = self.future, []
        for m in msgs:
            self.on_protocol(m)

    # ------------------------------------------------------------ attacks (experiments only)
    def control(self, msg: dict[str, Any]) -> None:
        cmd = msg.get("cmd")
        if cmd == "censor":
            self.pool.censored_accounts = {account_id(int(i)) for i in msg.get("accounts", [])}
            event("attack_censor", accounts=msg.get("accounts"))
        elif cmd in ("silent", "equivocate"):
            self.byz.add(cmd)
            event(f"attack_{cmd}")
        elif cmd == "tamper":
            victim = account_id(int(msg.get("account", 0)))
            self.ledger.balances[victim] = self.ledger.balances.get(victim, 0) + 1_000_000
            event("attack_tamper", account=msg.get("account", 0))
        elif cmd == "partition":
            self.net.blocked = {int(j) for j in msg.get("peers", [])}
            event("partition", blocked=sorted(self.net.blocked))
        elif cmd == "heal":
            self.net.blocked = set()
            event("heal")
        elif cmd == "splitview":
            # hide one transfer from the history shown to auditors (keeps
            # taking part in consensus honestly, so the cluster sees nothing)
            h0 = next((h for h in range(self.stable_seq - 1, -1, -1)
                       if self.ledger.chain[h].transactions), None)
            if h0 is not None:
                self.fork = {"h0": h0}
                event("attack_splitview", hidden_height=h0)

    # ------------------------------------------------------------ main loop
    async def run(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self.wake.wait(), self.batch_timeout)
                full_only = True
            except asyncio.TimeoutError:
                full_only = False
            self.wake.clear()
            now = time.monotonic()
            if self.ejected:
                continue
            if self.status == "normal":
                self.propose(full_only)
                op_age = max((now - t for _, t in self.pending_ops.values()), default=0.0)
                if self.pool.oldest_age() > self.req_timeout or op_age > self.req_timeout:
                    self.start_view_change(self.view + 1, "request_timeout")
            elif now > self.vc_deadline:
                self.start_view_change(self.target_view + 1, "view_change_timeout")
