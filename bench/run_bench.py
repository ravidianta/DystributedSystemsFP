"""Throughput / latency sweep: central vs Raft vs PBFT.

For every (system, n, batch size) the sweep starts a fresh cluster, runs a
closed-loop load of ACCOUNTS concurrent clients for WARMUP + MEASURE seconds,
and keeps only transactions that complete inside the measurement window.

  python -m bench.run_bench --runs 5                  -> results/bench.csv
  python -m bench.run_bench --runs 1 --systems pbft --nodes 4 --batches 50
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import platform
import shutil
import statistics
import time
from pathlib import Path
from typing import Any

from .cluster import Cluster
from .loadgen import LoadClient, presigned, run_load

RESULTS = Path(__file__).resolve().parent.parent / "results"


def pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


async def one_run(system: str, n: int, batch: int, run: int, args: argparse.Namespace,
                  txs: list, port: int) -> dict[str, Any]:
    logdir = RESULTS / "bench_logs" / f"{system}_n{n}_b{batch}_r{run}"
    shutil.rmtree(logdir, ignore_errors=True)
    env = {"BATCH_SIZE": str(batch), "ACCOUNTS": str(args.accounts)}
    c = Cluster(system, n, port, logdir, env)
    await c.start()
    await asyncio.sleep(0.5)
    client = LoadClient(c.endpoints, c.quorum)
    await client.wait_connected()
    t0 = time.time()
    recs = await run_load(client, txs, args.warmup + args.measure)
    lo, hi = t0 + args.warmup, t0 + args.warmup + args.measure
    await asyncio.sleep(1.0)
    final = await c.statuses()
    client.close()
    await c.stop()
    events = c.events()
    win = [r for r in recs if r.t_done is not None and lo <= r.t_done < hi]
    lat = [(r.t_done - r.t_send) * 1000 for r in win]  # type: ignore[operator]
    live = [s for s in final if s]
    return {
        "system": system, "n": c.n,
        # faults tolerated: PBFT f Byzantine (n >= 3f+1), Raft f crash-only (n >= 2f+1)
        "faults_tolerated": {"central": "0", "raft": f"{(c.n - 1) // 2} crash",
                             "pbft": f"{c.f} Byzantine"}[system],
        "batch": batch,
        "run": run, "accounts": args.accounts, "measure_s": args.measure,
        "committed": len(win), "failed": sum(1 for r in win if not r.ok),
        "throughput_tps": round(len(win) / args.measure, 1),
        "lat_mean_ms": round(statistics.mean(lat), 2) if lat else None,
        "lat_p50_ms": round(pct(lat, 0.50), 2) if lat else None,
        "lat_p95_ms": round(pct(lat, 0.95), 2) if lat else None,
        "lat_p99_ms": round(pct(lat, 0.99), 2) if lat else None,
        "view_or_leader_changes": sum(1 for e in events if e["event"] in ("new_view", "view_change_start"))
        + max(0, sum(1 for e in events if e["event"] == "leader" and e.get("me")) - 1),
        "client_conflicting_replies": client.conflicts,
        "replicas_agree_at_end": len({s["digest"] for s in live}) == 1,
    }


async def main(args: argparse.Namespace) -> None:
    RESULTS.mkdir(exist_ok=True)
    txs = presigned(args.accounts, args.per_account)
    plan: list[tuple[str, int, int]] = []
    for system in args.systems.split(","):
        for batch in [int(b) for b in args.batches.split(",")]:
            sizes = [1] if system == "central" else [int(x) for x in args.nodes.split(",")]
            for n in sizes:
                plan.append((system, n, batch))
    out = RESULTS / args.out
    rows: list[dict[str, Any]] = []
    port = 25000
    t_start = time.time()
    for run in range(1, args.runs + 1):          # runs outermost: spreads drift over configs
        for system, n, batch in plan:
            port = 25000 + (port - 25000 + 20) % 4000
            row = await one_run(system, n, batch, run, args, txs, port)
            rows.append(row)
            print(json.dumps(row), flush=True)
            with out.open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
    meta = {"python": platform.python_version(), "platform": platform.platform(),
            "processor": platform.processor(), "elapsed_s": round(time.time() - t_start),
            "args": vars(args)}
    (RESULTS / args.out.replace(".csv", "_meta.json")).write_text(json.dumps(meta, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--systems", default="central,raft,pbft")
    p.add_argument("--nodes", default="4,7,10")
    p.add_argument("--batches", default="10,50,100")
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--accounts", type=int, default=256)
    p.add_argument("--per-account", type=int, default=400)
    p.add_argument("--warmup", type=float, default=2.0)
    p.add_argument("--measure", type=float, default=8.0)
    p.add_argument("--out", default="bench.csv")
    asyncio.run(main(p.parse_args()))
