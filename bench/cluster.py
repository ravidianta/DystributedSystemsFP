"""Start and stop a whole system (central / raft / pbft) as local processes.

Used by the benchmark and attack scripts. Each node's output goes to its own
log file; EVENT lines in those files are parsed afterwards.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
MODULES = {"central": "baselines.central_server", "raft": "baselines.raft_node", "pbft": "node.main"}


async def query(port: int, msg: dict[str, Any], timeout: float = 1.0) -> dict[str, Any] | None:
    """Send one message to a node and return its first reply line (or None)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(HOST, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write((json.dumps(msg) + "\n").encode())
        await writer.drain()
        if msg.get("type") == "ctl":
            return {}
        line = await asyncio.wait_for(reader.readline(), timeout)
        return json.loads(line) if line else None
    except (OSError, asyncio.TimeoutError, ValueError):
        return None
    finally:
        writer.close()


class Cluster:
    def __init__(self, system: str, n: int, base_port: int, logdir: Path,
                 env: dict[str, str] | None = None, auditors: int = 0) -> None:
        self.system = system
        self.n = 1 if system == "central" else n
        self.base_port = base_port
        self.ports = [base_port + i for i in range(self.n)]
        self.logdir = logdir
        self.env = env or {}
        self.procs: dict[int, asyncio.subprocess.Process] = {}
        self.logs: dict[int, Any] = {}
        self.n_auditors = auditors if system == "pbft" else 0
        self.auditor_ports = [base_port + 500 + k for k in range(self.n_auditors)]
        self.auditor_procs: list[asyncio.subprocess.Process] = []
        self.key_epochs: dict[int, int] = {}
        self.replacements: list[dict[str, Any]] = []
        logdir.mkdir(parents=True, exist_ok=True)

    @property
    def f(self) -> int:
        return (self.n - 1) // 3

    @property
    def quorum(self) -> int:
        """Matching replies a client needs before it accepts a result."""
        return self.f + 1 if self.system == "pbft" else 1

    async def start_node(self, i: int) -> None:
        peers = ",".join(f"{HOST}:{p}" for p in self.ports)
        raft_peers = ",".join(f"{HOST}:{p + 1000}" for p in self.ports)
        env = dict(os.environ, NODE_ID=str(i), PORT=str(self.ports[i]), PEERS=peers,
                   RAFT_PEERS=raft_peers, HOST=HOST, PYTHONUNBUFFERED="1", **self.env)
        env["KEY_EPOCH"] = str(self.key_epochs.get(i, 0))
        env["EPOCHS"] = ",".join(f"{j}:{e}" for j, e in self.key_epochs.items() if e)
        fh = open(self.logdir / f"node{i}.log", "ab")
        self.logs[i] = fh
        self.procs[i] = await asyncio.create_subprocess_exec(
            sys.executable, "-m", MODULES[self.system], cwd=ROOT, env=env,
            stdout=fh, stderr=asyncio.subprocess.STDOUT)

    async def start(self, ready_timeout: float = 30.0) -> None:
        for i in range(self.n):
            await self.start_node(i)
        for k in range(self.n_auditors):
            await self.start_auditor(k)
        end = time.monotonic() + ready_timeout
        while time.monotonic() < end:
            st = await self.statuses()
            if all(s is not None for s in st) and (
                    self.system != "raft" or any(s.get("is_leader") for s in st)):
                return
            await asyncio.sleep(0.2)
        raise TimeoutError(f"{self.system} cluster not ready")

    async def start_auditor(self, k: int) -> None:
        """Auditor k watches replica (k+1) mod n, so the auditors see different replicas."""
        env = dict(os.environ, AUDITOR_ID=str(k), PORT=str(self.auditor_ports[k]),
                   WATCH=f"{HOST}:{self.ports[(k + 1) % self.n]}",
                   REPLICAS=",".join(f"{HOST}:{p}" for p in self.ports),
                   AUDITORS=",".join(f"{HOST}:{p}" for j, p in enumerate(self.auditor_ports) if j != k),
                   PYTHONUNBUFFERED="1")
        fh = open(self.logdir / f"node_auditor{k}.log", "ab")
        self.logs[1000 + k] = fh
        self.auditor_procs.append(await asyncio.create_subprocess_exec(
            sys.executable, "-m", "auditor.main", cwd=ROOT, env=env,
            stdout=fh, stderr=asyncio.subprocess.STDOUT))

    async def auditor_statuses(self) -> list[dict[str, Any] | None]:
        return list(await asyncio.gather(*(query(p, {"type": "status"}) for p in self.auditor_ports)))

    async def replace(self, i: int, epoch: int) -> None:
        """Self-healing: stop the ejected process for slot i and start a fresh
        replica holding the slot's new key (epoch). It joins empty and catches up
        by state transfer from the 2f+1-certified checkpoint."""
        await self.kill(i)
        self.key_epochs[i] = epoch
        await self.start_node(i)
        self.replacements.append({"t": time.time(), "slot": i, "epoch": epoch})

    async def auto_replace_loop(self, delay: float = 0.0) -> None:
        """Orchestrator: replace every ejected replica (what Docker/Kubernetes would do)."""
        done: set[tuple[int, int]] = set()
        while True:
            await asyncio.sleep(0.2)
            for e in self.events():
                if e["event"] == "ejected":
                    key = (int(e["accused"]), int(e["new_epoch"]))
                    if key not in done and self.key_epochs.get(key[0], 0) < key[1]:
                        done.add(key)
                        await asyncio.sleep(delay)
                        await self.replace(*key)

    async def statuses(self) -> list[dict[str, Any] | None]:
        return list(await asyncio.gather(*(query(p, {"type": "status"}) for p in self.ports)))

    async def ctl(self, i: int, **cmd: Any) -> None:
        await query(self.ports[i], {"type": "ctl", **cmd})

    async def kill(self, i: int) -> None:
        proc = self.procs.get(i)
        if proc and proc.returncode is None:
            proc.kill()
            await proc.wait()

    async def stop(self) -> None:
        for i in list(self.procs):
            await self.kill(i)
        for proc in self.auditor_procs:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        for fh in self.logs.values():
            fh.close()

    def events(self) -> list[dict[str, Any]]:
        out = []
        for path in sorted(self.logdir.glob("node*.log")):
            for line in path.read_text(errors="replace").splitlines():
                if line.startswith("EVENT "):
                    try:
                        out.append(json.loads(line[6:]))
                    except ValueError:
                        pass
        return sorted(out, key=lambda e: e["t"])

    @property
    def endpoints(self) -> list[tuple[str, int]]:
        return [(HOST, p) for p in self.ports]
