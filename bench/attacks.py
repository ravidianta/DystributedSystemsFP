"""Attack scenarios: run the same fault against central / Raft / PBFT and measure.

Every run: start a fresh cluster, drive a closed-loop load, inject the fault at
INJECT seconds, keep the load running until DURATION, then read every node's
state digest and the EVENT lines from the node logs.

  python -m bench.attacks --runs 5                 # full matrix -> results/attacks.csv
  python -m bench.attacks --only pbft:crash_leader --runs 1

Scenarios that a system cannot express are skipped and reported as
"not applicable" in the summary, never as a pass.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import shutil
import statistics
import time
from pathlib import Path
from typing import Any

from .cluster import Cluster
from .loadgen import LoadClient, Record, presigned, run_load

RESULTS = Path(__file__).resolve().parent.parent / "results"
ACCOUNTS = 128
PER_ACCOUNT = 1500
CENSORED = list(range(8))  # accounts 0..7 are the censorship victims
DURATION = 15.0
INJECT = 5.0
N = 4

SCENARIOS: dict[str, list[str]] = {
    "central": ["crash_leader", "silent_leader", "censor", "tamper"],
    "raft": ["crash_backup", "crash_leader", "silent_leader", "censor", "tamper", "crash_restart"],
    "pbft": ["crash_backup", "crash_leader", "silent_leader", "censor", "equivocate", "tamper",
             "partition", "crash_restart", "splitview"],
}


async def leader_and_follower(c: Cluster) -> tuple[int, int]:
    st = await c.statuses()
    leader = next((i for i, s in enumerate(st) if s and s.get("is_leader")), 0)
    follower = max(i for i in range(c.n) if i != leader) if c.n > 1 else 0
    return leader, follower


async def inject(c: Cluster, scenario: str, leader: int, follower: int) -> dict[str, Any]:
    """Apply the fault; return what was done (for the log)."""
    info: dict[str, Any] = {"t_inject": time.time()}
    if scenario == "crash_backup":
        await c.kill(follower); info["target"] = follower
    elif scenario == "crash_leader":
        await c.kill(leader); info["target"] = leader
    elif scenario == "silent_leader":
        await c.ctl(leader, cmd="silent"); info["target"] = leader
    elif scenario == "censor":
        await c.ctl(leader, cmd="censor", accounts=CENSORED); info["target"] = leader
    elif scenario == "equivocate":
        await c.ctl(leader, cmd="equivocate"); info["target"] = leader
    elif scenario == "tamper":
        await c.ctl(follower, cmd="tamper", account=ACCOUNTS - 1); info["target"] = follower
    elif scenario == "partition":
        # cut the primary off from every other replica (clients still reach it)
        others = [j for j in range(c.n) if j != leader]
        await c.ctl(leader, cmd="partition", peers=others)
        for j in others:
            await c.ctl(j, cmd="partition", peers=[leader])
        info["target"] = leader
    elif scenario == "crash_restart":
        await c.kill(follower); info["target"] = follower
    elif scenario == "splitview":
        # replica 1 (watched by auditor 0) shows its auditor a forked history
        await c.ctl(1, cmd="splitview"); info["target"] = 1
    return info


async def after_inject(c: Cluster, scenario: str, info: dict[str, Any]) -> None:
    """Second step for scenarios that have one (heal / restart) at INJECT + 4 s."""
    if scenario not in ("partition", "crash_restart"):
        return
    await asyncio.sleep(4.0)
    info["t_second"] = time.time()
    if scenario == "partition":
        for j in range(c.n):
            await c.ctl(j, cmd="heal")
    else:
        await c.start_node(info["target"])


def summarize(system: str, scenario: str, run: int, recs: list[Record], t0: float,
              info: dict[str, Any], events: list[dict[str, Any]],
              final: list[dict[str, Any] | None], conflicts: int) -> dict[str, Any]:
    ti = info["t_inject"]
    end = t0 + DURATION
    done = sorted(r.t_done for r in recs if r.t_done is not None)
    before = [t for t in done if t0 + 1.0 <= t < ti]
    after_win = [t for t in done if end - 3.0 <= t < end]
    # longest stretch without any commit, starting at or after the injection
    gaps, prev = [], ti
    for t in done:
        if t >= ti:
            gaps.append(t - prev)
            prev = t
    gaps.append(end - prev)
    max_gap = max(gaps)
    first_after = next((t - ti for t in done if t >= ti + 0.001), None)
    cens = [r for r in recs if r.account in CENSORED and r.t_send >= ti]
    cens_done = [r for r in cens if r.t_done is not None]
    # detection: first evidence / divergence / view-change event from a non-target node
    target = str(info.get("target"))
    det = [e for e in events if e["t"] >= ti and e["node"] != target
           and e["event"] in ("evidence_equivocation", "evidence_divergence", "view_change_start",
                              "split_view_detected")]
    ejected = [e for e in events if e["event"] == "ejected" and e["t"] >= ti and e["node"] != target]
    repl = [r for r in info.get("replacements", []) if r["t"] >= ti]
    synced = [e for e in events if repl and e["event"] == "state_transfer" and e["node"] == target
              and e["t"] >= repl[0]["t"]]
    ev_kinds = sorted({e["event"] for e in events if e["t"] >= ti and e["node"] != target and
                       e["event"].startswith("evidence")})
    healed = [e for e in events if e["event"] in ("state_transfer",) and e["t"] >= ti]
    live = [s for s in final if s is not None]
    # Compare replicas at the same height: a PBFT replica that was cut off
    # catches up in checkpoint-sized steps, so it may trail by < CKPT_INTERVAL.
    top = max((s["height"] for s in live), default=0)
    at_top = [s for s in live if s["height"] == top]
    others = [s for s in live if str(s.get("node")) != target]
    tgt = next((s for s in live if str(s.get("node")) == target), None)
    target_lag = None if tgt is None or not others else \
        max(s["height"] for s in others) - tgt["height"]
    return {
        "system": system, "scenario": scenario, "run": run,
        "tput_before": round(len(before) / max(ti - t0 - 1.0, 1e-9), 1),
        "tput_last3s": round(len(after_win) / 3.0, 1),
        "max_commit_gap_s": round(max_gap, 3),
        "first_commit_after_s": None if first_after is None else round(first_after, 3),
        "censored_sent": len(cens), "censored_committed": len(cens_done),
        "censored_mean_latency_s": round(statistics.mean(r.t_done - r.t_send for r in cens_done), 3)
        if cens_done else None,
        "censored_max_latency_s": round(max(r.t_done - r.t_send for r in cens_done), 3)
        if cens_done else None,
        "censored_never_committed": sum(1 for r in recs if r.account in CENSORED and r.t_done is None
                                        and r.t_send <= end - 3.0),
        "detected_after_s": round(det[0]["t"] - ti, 3) if det else None,
        "detection_event": det[0]["event"] if det else None,
        "evidence_kinds": "|".join(ev_kinds),
        "state_transfer_s": round(healed[0]["took"], 3) if healed else None,
        "ejected_after_s": round(ejected[0]["t"] - ti, 3) if ejected else None,
        "ejected_kind": ejected[0]["kind"] if ejected else None,
        "replacement_synced_after_s": round(synced[0]["t"] - ti, 3) if synced else None,
        "view_or_leader_changes": len({e.get("view") for e in events
                                       if e["event"] == "new_view" and e["t"] >= ti}
                                      | {e.get("leader") for e in events if e["event"] == "leader"
                                         and e["t"] >= ti and e.get("leader")}),
        "live_nodes_end": len(live),
        "agree_at_top_height": len({s["digest"] for s in at_top}) == 1 if at_top else None,
        "honest_agree_end": len({s["digest"] for s in others if s["height"] == top}) <= 1,
        "target_height_lag_end": target_lag,
        "target_agrees_end": None if tgt is None else
        (tgt["digest"] in {s["digest"] for s in others if s["height"] == tgt["height"]}
         if any(s["height"] == tgt["height"] for s in others) else None),
        "client_conflicting_replies": conflicts,
    }


async def run_one(system: str, scenario: str, run: int, port: int, txs: list) -> tuple[dict, list]:
    logdir = RESULTS / "attack_logs" / f"{system}_{scenario}_{run}"
    shutil.rmtree(logdir, ignore_errors=True)
    env = {"BATCH_SIZE": "50", "ACCOUNTS": str(ACCOUNTS)}
    c = Cluster(system, N, port, logdir, env, auditors=2 if system == "pbft" else 0)
    await c.start()
    replacer = asyncio.create_task(c.auto_replace_loop()) if system == "pbft" else None
    await asyncio.sleep(0.5)
    client = LoadClient(c.endpoints, c.quorum)
    await client.wait_connected(at_least=c.n - c.f)
    leader, follower = await leader_and_follower(c)
    t0 = time.time()
    load = asyncio.create_task(run_load(client, txs, DURATION))
    await asyncio.sleep(INJECT)
    info = await inject(c, scenario, leader, follower)
    await after_inject(c, scenario, info)
    recs = await load
    await asyncio.sleep(2.5)  # let replicas settle (checkpoints, state transfer)
    final = await c.statuses()
    info["replacements"] = list(c.replacements)
    if replacer:
        replacer.cancel()
    client.close()
    await c.stop()
    row = summarize(system, scenario, run, recs, t0, info, c.events(), final, client.conflicts)
    # per-100 ms commit timeline for charts
    timeline = [round(r.t_done - t0, 3) for r in recs if r.t_done is not None]
    return row, timeline


async def main(args: argparse.Namespace) -> None:
    RESULTS.mkdir(exist_ok=True)
    txs = presigned(ACCOUNTS, PER_ACCOUNT)
    plan = [(s, sc) for s, scs in SCENARIOS.items() for sc in scs]
    if args.only:
        plan = [tuple(x.split(":")) for x in args.only.split(",")]  # type: ignore[misc]
    out = RESULTS / args.out
    rows: list[dict[str, Any]] = []
    timelines: dict[str, list[float]] = {}
    port = 23000
    for system, scenario in plan:
        for run in range(1, args.runs + 1):
            port = 23000 + (port - 23000 + 50) % 2000
            row, tl = await run_one(system, scenario, run, port, txs)
            rows.append(row)
            if run == 1:
                timelines[f"{system}:{scenario}"] = tl
            print(json.dumps(row), flush=True)
            with out.open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
    (RESULTS / args.out.replace(".csv", "_timelines.json")).write_text(
        json.dumps({"inject_at": INJECT, "duration": DURATION, "timelines": timelines}))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--only", help="comma list of system:scenario")
    p.add_argument("--out", default="attacks.csv")
    asyncio.run(main(p.parse_args()))
