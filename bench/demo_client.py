"""Send a few signed transfers to a running cluster and print what comes back.

Start a cluster first (python run_local_cluster.py), then in a second terminal:
  python -m bench.demo_client                 # 5 transfers to a 4-node cluster
  python -m bench.demo_client -n 7 --count 20
"""
from __future__ import annotations

import argparse
import asyncio
import time

from bench.loadgen import LoadClient
from ledger.transaction import Transaction
from node.common import account_id, account_key


async def main(args: argparse.Namespace) -> None:
    f = (args.nodes - 1) // 3
    client = LoadClient([("127.0.0.1", args.base_port + i) for i in range(args.nodes)], f + 1)
    await client.wait_connected(at_least=2 * f + 1)  # works with up to f replicas down
    await asyncio.sleep(0.5)  # give the rest a moment to connect too
    nonce = args.start_nonce
    for k in range(args.count):
        tx = Transaction(account_id(0), account_id(1), 1, nonce + k).signed(account_key(0))
        t = time.perf_counter()
        ok = await asyncio.wait_for(client.submit(tx.to_dict()), 30)
        print(f"tx {k}: {'committed' if ok else 'REJECTED'} by {f + 1} matching replicas "
              f"in {(time.perf_counter() - t) * 1000:.1f} ms")
    client.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("-n", "--nodes", type=int, default=4)
    p.add_argument("--base-port", type=int, default=9000)
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--start-nonce", type=int, default=0,
                   help="use 5 on the second run against the same cluster, and so on")
    asyncio.run(main(p.parse_args()))
