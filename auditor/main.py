"""Outside auditor: checks the ledger's history without trusting any replica.

Each auditor watches ONE replica (as a real client would) and, every POLL
seconds:
  1. asks it for its signed tree head (STH: log size + Merkle root over all
     block hashes, signed by that replica) and the 2f+1 checkpoint certificate
     for the same size;
  2. verifies the certificate (2f+1 valid signatures, same root);
  3. asks for an inclusion proof of a random transaction and checks
     tx -> block Merkle root -> block hash -> log root, against the STH root;
  4. gossips everything it has verified to the other auditors.

A replica that shows its auditor a different history (a split view) can
withhold the certificate, so its auditor alone cannot tell. But it had to sign
its tree head, and another auditor holds the 2f+1-certified root for the same
size, so gossip exposes the conflict. The conflicting pair is a proof of
misbehaviour; the auditor sends it to every replica, which orders an ejection.

Env vars: AUDITOR_ID, PORT (gossip), WATCH (host:port of the replica to watch),
REPLICAS (all replica host:port, ordered by id), AUDITORS (other auditors'
host:port), POLL (seconds, default 0.5).
Run:  python -m auditor.main
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import sys
import time
from typing import Any

from ledger import crypto, merkle
from node.accountability import valid_certificate
from node.common import env_float, env_int, verify_msg

LINE_LIMIT = 64 * 1024 * 1024


def emit(name: str, /, **fields: Any) -> None:
    rec = {"t": time.time(), "node": f"auditor{os.environ.get('AUDITOR_ID', '?')}", "event": name, **fields}
    sys.stdout.write("EVENT " + json.dumps(rec) + "\n")
    sys.stdout.flush()


async def ask(addr: str, msg: dict[str, Any], timeout: float = 2.0) -> dict[str, Any] | None:
    host, port = addr.rsplit(":", 1)
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), limit=LINE_LIMIT), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        w.write((json.dumps(msg) + "\n").encode())
        await w.drain()
        if msg.get("type") in ("evidence", "gossip"):
            return {}
        line = await asyncio.wait_for(r.readline(), timeout)
        return json.loads(line) if line else None
    except (OSError, asyncio.TimeoutError, ValueError):
        return None
    finally:
        w.close()


class Auditor:
    def __init__(self) -> None:
        self.id = env_int("AUDITOR_ID", 0)
        self.watch = os.environ["WATCH"]
        self.replicas = [a for a in os.environ.get("REPLICAS", "").split(",") if a]
        self.peers = [a for a in os.environ.get("AUDITORS", "").split(",") if a]
        self.n = len(self.replicas)
        self.f = (self.n - 1) // 3
        self.poll = env_float("POLL", 0.5)
        self.epochs: dict[int, int] = {}
        self.certs: dict[int, list[dict[str, Any]]] = {}   # size -> verified certificate
        self.roots: dict[int, str] = {}                    # size -> certified root
        self.sths: dict[tuple[int, int], dict[str, Any]] = {}  # (replica, size) -> signed STH
        self.proofs_ok = 0
        self.proofs_bad = 0
        self.alarms: list[dict[str, Any]] = []
        self.reported: set[tuple[int, int]] = set()
        self.latest = 0

    # -------------------------------------------------- verification
    def add_cert(self, cert: Any) -> bool:
        ref = valid_certificate(cert, self.n, self.f, self.epochs)
        if not ref:
            return False
        s, root = int(ref["s"]), str(ref["root"])
        if s in self.roots and self.roots[s] != root:
            # two 2f+1 certificates disagree: more than f replicas are faulty
            self.alarm("conflicting_certificates", size=s)
            return False
        self.roots[s], self.certs[s] = root, cert
        self.latest = max(self.latest, s)
        for old in sorted(self.certs)[:-200]:
            del self.certs[old], self.roots[old]
        self.check_conflicts()
        return True

    def add_sth(self, sth: Any) -> bool:
        try:
            j, s = int(sth["from"]), int(sth["s"])
        except (KeyError, TypeError, ValueError):
            return False
        if sth.get("type") != "sth" or not verify_msg(j, sth, epoch=self.epochs.get(j, 0)):
            return False
        self.sths[(j, s)] = sth
        for old in sorted(self.sths, key=lambda k: k[1])[:-400]:
            del self.sths[old]
        self.check_conflicts()
        return True

    def check_conflicts(self) -> None:
        for (j, s), sth in list(self.sths.items()):
            root = self.roots.get(s)
            if root is not None and sth["root"] != root and (j, s) not in self.reported:
                self.reported.add((j, s))
                proof = {"kind": "sth_conflict", "sth": sth, "cert": self.certs[s]}
                self.alarm("split_view_detected", accused=j, size=s)
                for addr in self.replicas:
                    asyncio.create_task(ask(addr, {"type": "evidence", "proof": proof}))

    def alarm(self, kind: str, /, **fields: Any) -> None:
        rec = {"t": time.time(), "kind": kind, **fields}
        self.alarms.append(rec)
        emit(kind, **fields)

    def check_inclusion(self, p: dict[str, Any], root_hex: str) -> bool:
        try:
            ok_tx = merkle.verify_inclusion(bytes.fromhex(p["tx_id"]), int(p["index"]), int(p["ntx"]),
                                            [bytes.fromhex(x) for x in p["tx_proof"]],
                                            bytes.fromhex(p["txroot"]))
            header = int(p["height"]).to_bytes(8, "big") + bytes.fromhex(p["prev"]) + bytes.fromhex(p["txroot"])
            ok_log = merkle.verify_inclusion(crypto.sha256(header), int(p["height"]), int(p["size"]),
                                             [bytes.fromhex(x) for x in p["log_proof"]],
                                             bytes.fromhex(root_hex))
            return ok_tx and ok_log
        except (KeyError, TypeError, ValueError):
            return False

    # -------------------------------------------------- loops
    async def poll_loop(self) -> None:
        while True:
            await asyncio.sleep(self.poll)
            st = await ask(self.watch, {"type": "status"})
            if st and isinstance(st.get("convicted"), list):
                for c in st["convicted"]:  # follow membership changes (new key epochs)
                    self.epochs[int(c["accused"])] = max(self.epochs.get(int(c["accused"]), 0),
                                                         int(c["new_epoch"]))
            rep = await ask(self.watch, {"type": "sth"})
            if not rep or not rep.get("own"):
                continue
            if rep.get("cert"):
                self.add_cert(rep["cert"])
            sth = rep["own"]
            if not self.add_sth(sth):
                continue
            size = int(sth["s"])
            if size > 0:
                pr = await ask(self.watch, {"type": "proof", "size": size,
                                            "height": random.randrange(size)})
                if pr and "error" not in pr:
                    if self.check_inclusion(pr, sth["root"]):
                        self.proofs_ok += 1
                    else:
                        self.proofs_bad += 1
                        self.alarm("bad_inclusion_proof", replica=int(sth["from"]), size=size)

    async def gossip_loop(self) -> None:
        while True:
            await asyncio.sleep(self.poll)
            recent_c = {s: self.certs[s] for s in sorted(self.certs)[-8:]}
            recent_s = sorted(self.sths.values(), key=lambda x: int(x["s"]))[-8:]
            msg = {"type": "gossip", "from": self.id, "certs": recent_c, "sths": recent_s}
            for addr in self.peers:
                await ask(addr, msg)

    async def on_gossip(self, msg: dict[str, Any]) -> None:
        for cert in (msg.get("certs") or {}).values():
            self.add_cert(cert)
        for sth in msg.get("sths") or []:
            if self.add_sth(sth):
                s = int(sth["s"])
                if s not in self.roots:  # fetch the certificate for that size from our replica
                    rep = await ask(self.watch, {"type": "sth", "size": s})
                    if rep and rep.get("cert"):
                        self.add_cert(rep["cert"])

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async for line in reader:
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("type") == "gossip":
                    await self.on_gossip(msg)
                elif msg.get("type") == "status":
                    writer.write((json.dumps(self.status()) + "\n").encode())
                    await writer.drain()
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            writer.close()

    def status(self) -> dict[str, Any]:
        return {"type": "auditor_status", "id": self.id, "watch": self.watch,
                "verified_size": self.latest, "verified_root": self.roots.get(self.latest, ""),
                "certs": len(self.certs), "sths_seen": len(self.sths),
                "proofs_ok": self.proofs_ok, "proofs_bad": self.proofs_bad,
                "alarms": self.alarms[-10:]}


async def main() -> None:
    a = Auditor()
    port = env_int("PORT", 9500)
    server = await asyncio.start_server(a.serve, "127.0.0.1", port, limit=LINE_LIMIT)
    print(f"[auditor {a.id}] watching replica {a.watch}, gossip on {port}, peers {a.peers}", flush=True)
    emit("ready")
    async with server:
        await asyncio.gather(a.poll_loop(), a.gossip_loop())


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
