"""asyncio networking shared by all node types.

Every node runs one TCP server. Replicas and clients both connect to it and
send newline-delimited JSON. A replica opens one persistent outgoing link per
peer, so messages to a peer arrive in the order they were sent.

Two knobs exist only for experiments, because `tc netem` is not available on
Windows:
  DELAY_MS   extra one-way delay added to every replica-to-replica message
  partition  `ctl` messages (accepted from 127.0.0.1 only) can block links to
             chosen peers, which simulates a network partition in code.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from typing import Any, Awaitable, Callable

LINE_LIMIT = 64 * 1024 * 1024  # big batches are one JSON line each
CONNECT_RETRY = 0.2


class Conn:
    """One inbound connection (from a peer replica or a client)."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self.writer = writer
        self.peer_id: int | None = None  # set when a replica says hello
        peer = writer.get_extra_info("peername")
        self.remote_host: str = peer[0] if peer else ""
        self.closed = False

    def send(self, msg: dict[str, Any]) -> None:
        if self.closed:
            return
        try:
            self.writer.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
        except (ConnectionError, RuntimeError):
            self.closed = True


Handler = Callable[[dict[str, Any], Conn], Awaitable[None] | None]


class PeerLink:
    """Persistent, ordered, reconnecting link to one peer replica."""

    def __init__(self, my_id: int, peer_id: int, addr: str, delay: float) -> None:
        self.my_id, self.peer_id = my_id, peer_id
        self.host, port = addr.rsplit(":", 1)
        self.port = int(port)
        self.delay = delay
        self.queue: deque[tuple[float, bytes]] = deque()
        self.wakeup = asyncio.Event()
        self.task = asyncio.create_task(self._run())

    def send(self, data: bytes) -> None:
        self.queue.append((time.monotonic() + self.delay, data))
        self.wakeup.set()

    async def _run(self) -> None:
        hello = (json.dumps({"type": "hello", "from": self.my_id}) + "\n").encode()
        while True:
            try:
                _, writer = await asyncio.open_connection(self.host, self.port, limit=LINE_LIMIT)
            except OSError:
                # Peer down: drop what is queued (a crashed replica loses messages,
                # it catches up later through state transfer) and retry.
                self.queue.clear()
                await asyncio.sleep(CONNECT_RETRY)
                continue
            try:
                writer.write(hello)
                while True:
                    if not self.queue:
                        self.wakeup.clear()
                        await self.wakeup.wait()
                    due, data = self.queue[0]
                    wait = due - time.monotonic()
                    if wait > 0:
                        await asyncio.sleep(wait)
                    self.queue.popleft()
                    writer.write(data)
                    if not self.queue:
                        await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
            await asyncio.sleep(CONNECT_RETRY)


class Network:
    def __init__(self, my_id: int, peers: list[str], handler: Handler, delay_ms: float = 0.0) -> None:
        self.my_id = my_id
        self.peers = peers
        self.handler = handler
        self.delay = delay_ms / 1000.0
        self.links: dict[int, PeerLink] = {}
        self.blocked: set[int] = set()  # simulated partition

    async def start(self, host: str, port: int) -> asyncio.base_events.Server:
        server = await asyncio.start_server(self._serve, host, port, limit=LINE_LIMIT)
        for j, addr in enumerate(self.peers):
            if j != self.my_id:
                self.links[j] = PeerLink(self.my_id, j, addr, self.delay)
        return server

    def send(self, j: int, msg: dict[str, Any]) -> None:
        if j == self.my_id or j in self.blocked or j not in self.links:
            return
        self.links[j].send((json.dumps(msg, separators=(",", ":")) + "\n").encode())

    def broadcast(self, msg: dict[str, Any]) -> None:
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        for j, link in self.links.items():
            if j not in self.blocked:
                link.send(data)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = Conn(writer)
        try:
            async for line in reader:
                try:
                    msg = json.loads(line)
                    if not isinstance(msg, dict):
                        continue
                except ValueError:
                    continue  # malformed input never crashes a node
                if msg.get("type") == "hello":
                    conn.peer_id = msg.get("from")
                    continue
                if conn.peer_id is not None and conn.peer_id in self.blocked:
                    continue
                res = self.handler(msg, conn)
                if asyncio.iscoroutine(res):
                    await res
        except (ConnectionError, OSError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            conn.closed = True
            writer.close()
