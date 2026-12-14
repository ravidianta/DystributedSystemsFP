"""PBFT replica process. One process per replica.

Env vars (same as before, so run_local_cluster.py and Docker keep working):
  NODE_ID  integer id of this replica (0..n-1)
  PEERS    comma-separated host:port list of ALL replicas, ordered by id
  PORT     port to listen on (default 9000)
  HOST     interface to bind (default 0.0.0.0; the local launcher uses 127.0.0.1)
Tuning (optional): BATCH_SIZE, BATCH_TIMEOUT_MS, MAX_INFLIGHT, CKPT_INTERVAL,
  REQUEST_TIMEOUT, VIEW_CHANGE_TIMEOUT, DELAY_MS, ACCOUNTS. See node/pbft.py.
"""
import asyncio
import os
import sys
import time

from node.common import env_int, event, log
from node.pbft import Replica


async def main() -> None:
    node_id = env_int("NODE_ID", 0)
    peers = [p for p in os.environ.get("PEERS", "").split(",") if p]
    port = env_int("PORT", 9000)
    host = os.environ.get("HOST", "0.0.0.0")
    if not peers:
        sys.exit("PEERS is empty: give the host:port of every replica, ordered by id")
    replica = Replica(node_id, peers)
    server = await replica.net.start(host, port)
    log(f"PBFT replica {node_id}/{replica.n} (f={replica.f}) on {host}:{port}, "
        f"batch {replica.batch_size}")
    event("ready", t0=time.time())
    async with server:
        await replica.run()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
