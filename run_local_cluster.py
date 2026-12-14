"""Run an n-node PBFT cluster as plain Python processes on localhost (no Docker).

Each node is a PBFT replica, `python -m node.main` with its own NODE_ID / PORT and a shared
PEERS list, exactly like docker-compose.yml but on 127.0.0.1 with one port per
node. Output from every node is merged into this terminal.

Examples:
  python run_local_cluster.py                      # 4 nodes, type commands
  python run_local_cluster.py -n 7                 # 7 nodes (f = 2)
  python run_local_cluster.py --crash 2 --crash-after 10 --restart-after 20 --duration 35

Interactive commands (type them and press Enter while the cluster runs):
  kill <id>     hard-kill node <id> (simulates a crash)
  start <id>    start node <id> again (simulates recovery)
  status        show which nodes are running
  quit          stop every node and exit        (Ctrl+C also works)

Works on Windows, macOS and Linux with only Python 3.10+ and requirements.txt.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"  # loopback only: no firewall prompt, nothing exposed on the LAN


def log(msg: str) -> None:
    print(f"[cluster] {msg}", flush=True)


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if os.name != "nt":
            # Ignore TIME_WAIT leftovers from a cluster that just stopped (Linux/macOS).
            # Not on Windows: there SO_REUSEADDR would allow binding over a live socket.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((HOST, port))
            return True
        except OSError:
            return False


class Cluster:
    def __init__(self, n: int, base_port: int) -> None:
        self.n = n
        self.ports = [base_port + i for i in range(n)]
        self.peers = ",".join(f"{HOST}:{p}" for p in self.ports)
        self.procs: dict[int, asyncio.subprocess.Process] = {}
        self.pumps: dict[int, asyncio.Task[None]] = {}

    def running(self, node_id: int) -> bool:
        proc = self.procs.get(node_id)
        return proc is not None and proc.returncode is None

    async def start(self, node_id: int) -> None:
        if not 0 <= node_id < self.n:
            log(f"no node {node_id} (valid ids: 0..{self.n - 1})")
            return
        if self.running(node_id):
            log(f"node {node_id} is already running")
            return
        env = dict(os.environ,
                   NODE_ID=str(node_id), PORT=str(self.ports[node_id]),
                   PEERS=self.peers, HOST=HOST, PYTHONUNBUFFERED="1")
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "node.main",
            cwd=ROOT, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        self.procs[node_id] = proc
        self.pumps[node_id] = asyncio.create_task(self._pump(node_id, proc))
        log(f"started node {node_id} (pid {proc.pid}, port {self.ports[node_id]})")

    async def _pump(self, node_id: int, proc: asyncio.subprocess.Process) -> None:
        """Copy a node's output to our terminal; report if it dies on its own."""
        assert proc.stdout is not None
        async for raw in proc.stdout:
            print(raw.decode(errors="replace").rstrip(), flush=True)
        code = await proc.wait()
        if self.procs.get(node_id) is proc and not getattr(proc, "killed_by_us", False):
            log(f"node {node_id} exited by itself with code {code}")

    async def kill(self, node_id: int) -> None:
        if not 0 <= node_id < self.n:
            log(f"no node {node_id} (valid ids: 0..{self.n - 1})")
            return
        if not self.running(node_id):
            log(f"node {node_id} is not running")
            return
        proc = self.procs[node_id]
        proc.killed_by_us = True  # type: ignore[attr-defined]
        proc.kill()  # SIGKILL on Linux/macOS, TerminateProcess on Windows: a hard crash
        await proc.wait()
        log(f"killed node {node_id} (crash simulated)")

    def status(self) -> None:
        up = [i for i in range(self.n) if self.running(i)]
        down = [i for i in range(self.n) if not self.running(i)]
        f = (self.n - 1) // 3
        log(f"running: {up}  stopped: {down}  "
            f"(n={self.n}, tolerates f={f} Byzantine; quorum 2f+1={2 * f + 1})")

    async def stop_all(self) -> None:
        for i in range(self.n):
            if self.running(i):
                self.procs[i].killed_by_us = True  # type: ignore[attr-defined]
                self.procs[i].kill()
        for proc in self.procs.values():
            await proc.wait()
        for task in self.pumps.values():
            task.cancel()
        log("all nodes stopped")


def start_stdin_reader(loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[str]) -> None:
    """Read typed commands. asyncio cannot read the Windows console directly, so a
    single daemon thread does the blocking readline. This thread lives only in the
    launcher; the node processes stay pure asyncio."""
    def reader() -> None:
        for line in sys.stdin:
            loop.call_soon_threadsafe(queue.put_nowait, line.strip())
        loop.call_soon_threadsafe(queue.put_nowait, "quit")  # stdin closed
    threading.Thread(target=reader, daemon=True).start()


async def command_loop(cluster: Cluster, queue: asyncio.Queue[str]) -> None:
    while True:
        parts = (await queue.get()).split()
        if not parts:
            continue
        cmd, args = parts[0].lower(), parts[1:]
        try:
            if cmd in ("quit", "exit", "q"):
                return
            elif cmd == "status":
                cluster.status()
            elif cmd in ("kill", "start") and len(args) == 1:
                node_id = int(args[0])
                await (cluster.kill(node_id) if cmd == "kill" else cluster.start(node_id))
            else:
                log("commands: kill <id> | start <id> | status | quit")
        except ValueError:
            log("node id must be a number")


async def scripted_crash(cluster: Cluster, node_id: int,
                         crash_after: float, restart_after: float | None) -> None:
    await asyncio.sleep(crash_after)
    await cluster.kill(node_id)
    cluster.status()
    if restart_after is not None:
        await asyncio.sleep(max(0.0, restart_after - crash_after))
        await cluster.start(node_id)
        cluster.status()


async def main(args: argparse.Namespace) -> int:
    cluster = Cluster(args.nodes, args.base_port)
    busy = [p for p in cluster.ports if not port_is_free(p)]
    if busy:
        log(f"port(s) {busy} already in use. Is another cluster still running? "
            f"Try --base-port {args.base_port + 100}")
        return 1

    for i in range(cluster.n):
        await cluster.start(i)
    cluster.status()

    waiters: list[asyncio.Task[None]] = []
    if args.crash is not None:
        asyncio.create_task(scripted_crash(cluster, args.crash, args.crash_after,
                                           args.restart_after))
    if args.duration is not None:
        waiters.append(asyncio.create_task(asyncio.sleep(args.duration)))
    if not args.no_input:
        queue: asyncio.Queue[str] = asyncio.Queue()
        start_stdin_reader(asyncio.get_running_loop(), queue)
        log("type: kill <id> | start <id> | status | quit")
        waiters.append(asyncio.create_task(command_loop(cluster, queue)))
    if not waiters:  # no stop condition: run until Ctrl+C
        waiters.append(asyncio.create_task(asyncio.Event().wait()))

    try:
        await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for w in waiters:
            w.cancel()
        await cluster.stop_all()
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-n", "--nodes", type=int, default=4, help="number of nodes (default 4)")
    p.add_argument("--base-port", type=int, default=9000,
                   help="node i listens on base-port + i (default 9000)")
    p.add_argument("--crash", type=int, metavar="ID", help="node to kill automatically")
    p.add_argument("--crash-after", type=float, default=10.0, metavar="SEC",
                   help="seconds before the automatic kill (default 10)")
    p.add_argument("--restart-after", type=float, metavar="SEC",
                   help="seconds from launch before restarting the crashed node")
    p.add_argument("--duration", type=float, metavar="SEC",
                   help="stop everything after this many seconds")
    p.add_argument("--no-input", action="store_true",
                   help="do not read commands from the keyboard (for scripts/CI)")
    args = p.parse_args()
    if args.nodes < 1:
        p.error("--nodes must be at least 1")
    if args.crash is not None and not 0 <= args.crash < args.nodes:
        p.error(f"--crash must be between 0 and {args.nodes - 1}")
    return args


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main(parse_args())))
    except KeyboardInterrupt:
        # Ctrl+C reaches the child processes too (same console), so they exit as well.
        print("\n[cluster] interrupted", flush=True)
        sys.exit(130)
