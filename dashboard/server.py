"""Demo dashboard: central server vs Raft vs PBFT, side by side, under attack.

  python -m dashboard                 # opens http://127.0.0.1:8080
  python -m dashboard -n 7 --port 8090 --base-port 20000

One command starts three systems at once, each with its own light load
(16 accounts, about 150 tx/s):
  - a centralized server (1 process)
  - a Raft cluster of n nodes (PySyncObj)
  - our PBFT cluster of n replicas
The page shows every node, throughput, which accounts are stuck, whether the
replicas still agree, and the EVENT feed. The same attack buttons work on each
system (or on all three at once), so the audience sees the central server and
Raft fail where PBFT recovers. Buttons that make no sense for a system
(e.g. "equivocate" for Raft) are disabled.

Standard library only (asyncio HTTP), no web framework. Binds to 127.0.0.1.
Ports: PBFT base-port.., Raft base-port+100.. (and +1100.. internally),
central base-port+200.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Any

from bench.cluster import Cluster
from bench.loadgen import LoadClient
from ledger.transaction import Transaction
from node.common import account_id, account_key

HERE = Path(__file__).resolve().parent
ACCOUNTS = 16
CENSORED = [0, 1]   # accounts the "censor" button targets
SEND_PAUSE = 0.1    # each account sends at most ~10 tx/s
SYSTEMS = ("central", "raft", "pbft")
APPLIES = {          # which attacks make sense on which system
    "central": {"kill_leader", "silent", "censor", "tamper"},
    "raft": {"kill_leader", "silent", "censor", "tamper"},
    "pbft": {"kill_leader", "silent", "censor", "tamper", "equivocate", "splitview"},
}


class Panel:
    """One running system with its own load and bookkeeping."""

    def __init__(self, system: str, n: int, base_port: int) -> None:
        self.system = system
        logdir = HERE / "logs" / system
        logdir.mkdir(parents=True, exist_ok=True)
        for old in logdir.glob("node*.log"):
            old.unlink()
        # PBFT also gets two outside auditors, and an orchestrator that replaces
        # ejected replicas automatically (what Docker/Kubernetes would do).
        self.cluster = Cluster(system, n, base_port, logdir,
                               {"ACCOUNTS": str(ACCOUNTS), "BATCH_SIZE": "20", "CKPT_INTERVAL": "16"},
                               auditors=2 if system == "pbft" else 0)
        self.auditors: list[dict[str, Any] | None] = []
        self.commits: deque[dict[str, Any]] = deque(maxlen=6)
        self.commit_times: deque[float] = deque(maxlen=5000)
        self.last_commit: dict[int, float] = {}
        self.rejected = 0
        self.down: set[int] = set()
        self.statuses: list[dict[str, Any] | None] = []
        self.notes: deque[dict[str, Any]] = deque(maxlen=10)  # dashboard actions
        self.client: LoadClient | None = None

    async def start(self) -> None:
        await self.cluster.start()
        self.client = LoadClient(self.cluster.endpoints, self.cluster.quorum)
        await self.client.wait_connected()
        for i in range(ACCOUNTS):
            asyncio.create_task(self.account_loop(i))
        asyncio.create_task(self.poll_loop())
        if self.system == "pbft":
            asyncio.create_task(self.cluster.auto_replace_loop(delay=1.0))

    async def account_loop(self, i: int) -> None:
        assert self.client is not None
        nonce = 0
        while True:
            tx = Transaction(account_id(i), account_id((i + 1) % ACCOUNTS), 1, nonce).signed(account_key(i))
            while True:  # resubmitting the same signed tx is safe: nodes dedupe by tx id
                try:
                    ok = await asyncio.wait_for(self.client.submit(tx.to_dict()), 5)
                    break
                except asyncio.TimeoutError:
                    continue
            now = time.time()
            if ok:
                self.commit_times.append(now)
                self.last_commit[i] = now
                self.commits.appendleft({"t": now, "from": i, "to": (i + 1) % ACCOUNTS, "nonce": nonce})
                nonce += 1
            else:
                # e.g. the central server restarted with an empty ledger and
                # no longer accepts this nonce. Count it, then start over at 0.
                self.rejected += 1
                nonce = 0
                await asyncio.sleep(1.0)
            await asyncio.sleep(SEND_PAUSE)

    async def poll_loop(self) -> None:
        while True:
            self.statuses = await self.cluster.statuses()
            if self.cluster.n_auditors:
                self.auditors = await self.cluster.auditor_statuses()
            await asyncio.sleep(0.5)

    def leader(self) -> int | None:
        return next((i for i, s in enumerate(self.statuses)
                     if s and s.get("is_leader") and not s.get("ejected")), None)

    def state(self, now: float) -> dict[str, Any]:
        nodes = [{"id": i, "up": s is not None, **(s or {})} for i, s in enumerate(self.statuses)]
        live = [s for s in self.statuses if s and not s.get("ejected")]
        # replicas compared at the same height; a lagging replica is not "diverged"
        by_height: dict[int, set[str]] = {}
        for s in live:
            by_height.setdefault(s["height"], set()).add(s["digest"])
        diverged = any(len(d) > 1 for d in by_height.values())
        events = [e for e in self.cluster.events() if e["event"] not in ("ready", "checkpoint")
                  and not (e["event"] == "leader" and not e.get("me"))]  # Raft: only the winner reports
        events += list(self.notes)
        events.sort(key=lambda e: e["t"])
        return {
            "system": self.system, "n": self.cluster.n,
            "tolerates": {"central": "no faults", "raft": f"{(self.cluster.n - 1) // 2} crash fault(s)",
                          "pbft": f"{self.cluster.f} Byzantine fault(s)"}[self.system],
            "applies": sorted(APPLIES[self.system]),
            "nodes": nodes,
            "agreement": None if len(live) < 2 else (not diverged),
            "tps": round(sum(1 for t in self.commit_times if t > now - 2) / 2, 1),
            "stuck": [i for i in range(ACCOUNTS) if now - self.last_commit.get(i, now) > 1.5],
            "rejected": self.rejected,
            "commits": list(self.commits),
            "events": events[-10:][::-1],
            "auditors": [None if a is None else
                         {**a, "watch_node": self.cluster.ports.index(int(a["watch"].rsplit(":", 1)[1]))}
                         for a in self.auditors],
            # longest record among live replicas (a fresh replacement may still be catching up)
            "convicted": max((s.get("convicted") or [] for s in live), key=len, default=[]),
            "replacements": len(self.cluster.replacements),
        }

    def note(self, text: str) -> None:
        self.notes.append({"t": time.time(), "node": "you", "event": text})

    async def action(self, kind: str, node: int | None) -> str:
        leader = self.leader()
        if kind not in APPLIES[self.system] and kind not in ("kill", "start"):
            return f"{self.system}: not applicable"
        if kind == "kill_leader":
            if leader is None:
                return f"{self.system}: no leader right now"
            kind, node = "kill", leader
        if kind == "kill" and node is not None:
            await self.cluster.kill(node)
            self.down.add(node)
            self.note(f"crashed node {node}")
            return f"{self.system}: node {node} crashed"
        if kind == "start" and node is not None:
            if node in self.down:
                await self.cluster.start_node(node)
                self.down.discard(node)
                self.note(f"restarted node {node}")
            return f"{self.system}: node {node} restarted"
        if leader is None:
            return f"{self.system}: no leader right now"
        if kind in ("silent", "equivocate"):
            await self.cluster.ctl(leader, cmd=kind)
            self.note(f"leader {leader}: {kind}")
            return f"{self.system}: leader {leader} {kind}"
        if kind == "censor":
            await self.cluster.ctl(leader, cmd="censor", accounts=CENSORED)
            self.note(f"leader {leader} censors accounts {CENSORED}")
            return f"{self.system}: leader {leader} censors accounts {CENSORED}"
        if kind == "splitview":
            target = 1 % self.cluster.n  # the replica auditor 0 watches
            await self.cluster.ctl(target, cmd="splitview")
            self.note(f"node {target} shows its auditor a forked history")
            return f"{self.system}: node {target} shows its auditor a forked history"
        if kind == "tamper":
            if node is None:  # default: a node that is not the leader (central: the server)
                node = leader if self.cluster.n == 1 else (leader + 1) % self.cluster.n
            await self.cluster.ctl(node, cmd="tamper", account=ACCOUNTS - 1)
            self.note(f"node {node} edited a balance")
            return f"{self.system}: node {node} edited a balance"
        return "unknown action"


class Dashboard:
    def __init__(self, n: int, base_port: int) -> None:
        self.panels = {
            "central": Panel("central", 1, base_port + 200),
            "raft": Panel("raft", n, base_port + 100),
            "pbft": Panel("pbft", n, base_port),
        }

    async def start(self) -> None:
        for name in SYSTEMS:
            print(f"  starting {name} ...", flush=True)
            await self.panels[name].start()

    def state(self) -> dict[str, Any]:
        now = time.time()
        return {"now": now, "censored": CENSORED,
                "systems": [self.panels[s].state(now) for s in SYSTEMS]}

    async def action(self, a: dict[str, Any]) -> str:
        kind, node, system = a.get("action"), a.get("node"), a.get("system", "all")
        node = None if node is None else int(node)
        targets = SYSTEMS if system == "all" else (system,)
        results = [await self.panels[s].action(str(kind), node) for s in targets if s in self.panels]
        return " | ".join(results)


async def serve_http(dash: Dashboard, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        method, path, _ = head.split(b"\r\n", 1)[0].decode().split(" ", 2)
        length = 0
        for h in head.split(b"\r\n")[1:]:
            if h.lower().startswith(b"content-length:"):
                length = int(h.split(b":", 1)[1])
        body = await reader.readexactly(length) if length else b""
        if method == "GET" and path in ("/", "/index.html"):
            status, ctype, out = 200, "text/html; charset=utf-8", (HERE / "index.html").read_bytes()
        elif method == "GET" and path == "/api/state":
            status, ctype, out = 200, "application/json", json.dumps(dash.state()).encode()
        elif method == "POST" and path == "/api/action":
            msg = await dash.action(json.loads(body or b"{}"))
            status, ctype, out = 200, "application/json", json.dumps({"result": msg}).encode()
        else:
            status, ctype, out = 404, "text/plain", b"not found"
        writer.write(f"HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(out)}\r\n"
                     f"Cache-Control: no-store\r\nConnection: close\r\n\r\n".encode() + out)
        await writer.drain()
    except (asyncio.IncompleteReadError, ValueError, ConnectionError, OSError):
        pass
    finally:
        writer.close()


async def main(args: argparse.Namespace) -> None:
    dash = Dashboard(args.nodes, args.base_port)
    print(f"starting central server, {args.nodes}-node Raft and {args.nodes}-node PBFT ...", flush=True)
    try:
        await dash.start()
        server = await asyncio.start_server(lambda r, w: serve_http(dash, r, w), "127.0.0.1", args.port)
        url = f"http://127.0.0.1:{args.port}"
        print(f"dashboard ready: {url}   (Ctrl+C to stop everything)", flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        async with server:
            await server.serve_forever()
    finally:
        for p in dash.panels.values():
            await p.cluster.stop()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Central vs Raft vs PBFT demo dashboard")
    p.add_argument("-n", "--nodes", type=int, default=4, help="nodes for Raft and PBFT (default 4)")
    p.add_argument("--port", type=int, default=8080, help="web page port (default 8080)")
    p.add_argument("--base-port", type=int, default=9000,
                   help="PBFT uses base-port.., Raft +100.. and +1100.., central +200")
    p.add_argument("--no-browser", action="store_true")
    return p.parse_args()


if __name__ == "__main__":
    try:
        asyncio.run(main(parse_args()))
    except KeyboardInterrupt:
        print("stopped")
