"""Charts and summary tables from results/bench.csv and results/attacks.csv.

  python -m bench.plot       -> results/charts/*.png, results/summary_*.csv
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
CHARTS = RESULTS / "charts"
COLORS = {"central": "#257de0", "raft": "#f47230", "pbft": "#00b894"}
LABELS = {"central": "Central server", "raft": "Raft (PySyncObj)", "pbft": "PBFT (ours)"}
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.size": 11, "axes.edgecolor": MUTED, "axes.labelcolor": TEXT, "xtick.color": MUTED,
    "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "figure.dpi": 150, "savefig.bbox": "tight", "legend.frameon": False,
})


def read(name: str) -> list[dict[str, str]]:
    with (RESULTS / name).open() as fh:
        return list(csv.DictReader(fh))


def agg(rows: list[dict[str, str]], key: str) -> dict[tuple[str, int, int], tuple[float, float, int]]:
    groups: dict[tuple[str, int, int], list[float]] = defaultdict(list)
    for r in rows:
        if r[key] not in ("", "None"):
            groups[(r["system"], int(r["n"]), int(r["batch"]))].append(float(r[key]))
    return {k: (statistics.mean(v), statistics.stdev(v) if len(v) > 1 else 0.0, len(v))
            for k, v in groups.items()}


def summary_table(rows: list[dict[str, str]]) -> None:
    keys = ["throughput_tps", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms"]
    aggs = {k: agg(rows, k) for k in keys}
    out = RESULTS / "summary_bench.csv"
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["system", "n", "batch", "runs", "tps_mean", "tps_sd", "p50_ms_mean",
                    "p95_ms_mean", "p99_ms_mean", "view_or_leader_changes_total", "all_runs_agree"])
        for (system, n, batch) in sorted(aggs["throughput_tps"]):
            sel = [r for r in rows if r["system"] == system and int(r["n"]) == n and int(r["batch"]) == batch]
            t = aggs["throughput_tps"][(system, n, batch)]
            w.writerow([system, n, batch, t[2], round(t[0], 1), round(t[1], 1),
                        round(aggs["lat_p50_ms"][(system, n, batch)][0], 1),
                        round(aggs["lat_p95_ms"][(system, n, batch)][0], 1),
                        round(aggs["lat_p99_ms"][(system, n, batch)][0], 1),
                        sum(int(r["view_or_leader_changes"]) for r in sel),
                        all(r["replicas_agree_at_end"] == "True" for r in sel)])


def by_nodes(rows: list[dict[str, str]], key: str, batch: int, ylabel: str, fname: str, title: str) -> None:
    a = agg(rows, key)
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    ns = [4, 7, 10]
    last = {sy: a[(sy, 10, batch)][0] for sy in ("raft", "pbft") if (sy, 10, batch) in a}
    top = max(last, key=last.get) if last else "raft"
    for system in ("raft", "pbft"):
        pts = [(n, *a[(system, n, batch)][:2]) for n in ns if (system, n, batch) in a]
        if not pts:
            continue
        xs, ys, es = zip(*pts)
        ax.errorbar(xs, ys, yerr=es, color=COLORS[system], lw=2, marker="o", ms=8,
                    capsize=4, mec="white", mew=2)
        # end labels: the higher line's label goes up, the other down, so they never collide
        ax.annotate(LABELS[system], (xs[-1], ys[-1]), xytext=(10, 9 if system == top else -9),
                    textcoords="offset points", va="center", color=TEXT)
    if ("central", 1, batch) in a:
        y = a[("central", 1, batch)][0]
        ax.axhline(y, color=COLORS["central"], lw=2, ls="--")
        ax.annotate(f"{LABELS['central']} (1 node, no replication)", (ns[-1], y), xytext=(0, -14),
                    textcoords="offset points", color=TEXT, ha="right")
    ax.set_xticks(ns)
    ax.set_xlim(3.5, 12.5)
    ax.set_ylim(0, ax.get_ylim()[1] * 1.08)
    ax.set_xlabel("Replicas (n)")
    ax.set_ylabel(ylabel)
    ax.set_title(title, loc="left", color=TEXT, fontsize=12)
    fig.text(0.01, -0.04, f"Batch size {batch}, 256 closed-loop clients, mean of 5 runs, "
             "bars = 1 SD. All nodes on one 4-vCPU VM.", color=MUTED, fontsize=8.5)
    fig.savefig(CHARTS / fname)
    plt.close(fig)


def by_batch(rows: list[dict[str, str]], n: int) -> None:
    a = agg(rows, "throughput_tps")
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    for system in ("central", "raft", "pbft"):
        nn = 1 if system == "central" else n
        pts = sorted((b, *a[(s, m, b)][:2]) for (s, m, b) in a if s == system and m == nn)
        if not pts:
            continue
        xs, ys, es = zip(*pts)
        ax.errorbar(xs, ys, yerr=es, color=COLORS[system], lw=2, marker="o", ms=8, capsize=4,
                    mec="white", mew=2)
        ax.annotate(LABELS[system], (xs[-1], ys[-1]), xytext=(8, 0), textcoords="offset points",
                    va="center", color=TEXT)
    ax.set_xscale("log")
    xs_all = sorted({int(r["batch"]) for r in rows})
    ax.set_xticks(xs_all, [str(x) for x in xs_all])
    ax.minorticks_off()
    ax.set_xlim(xs_all[0] * 0.8, xs_all[-1] * 3)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("Batch size (transactions per block)")
    ax.set_ylabel("Throughput (tx/s)")
    ax.set_title(f"Throughput vs batch size (n = {n}; central = 1 node)", loc="left",
                 color=TEXT, fontsize=12)
    fig.text(0.01, -0.04, "Mean of 5 runs, bars = 1 SD. All nodes on one 4-vCPU VM.",
             color=MUTED, fontsize=8.5)
    fig.savefig(CHARTS / f"throughput_vs_batch_n{n}.png")
    plt.close(fig)


def timelines() -> None:
    path = RESULTS / "attacks_timelines.json"
    if not path.exists():
        return
    data = json.loads(path.read_text())
    tl, inject, dur = data["timelines"], data["inject_at"], data["duration"]
    scen = [("crash_leader", "Leader / primary crashes"), ("silent_leader", "Leader stalls (alive, proposes nothing)"),
            ("censor", "Leader censors 8 of 128 accounts (total throughput hides it; see table)"), ("tamper", "One node edits a balance")]
    fig, axes = plt.subplots(len(scen), 1, figsize=(7.5, 8.8), sharex=True)
    width = 0.25
    bins = [i * width for i in range(int(dur / width) + 1)]
    for ax, (sc, title) in zip(axes, scen):
        for system in ("central", "raft", "pbft"):
            ts = tl.get(f"{system}:{sc}")
            if ts is None:
                continue
            counts = [0] * len(bins)
            for t in ts:
                k = int(t / width)
                if 0 <= k < len(bins):
                    counts[k] += 1
            ax.plot(bins[:-1], [c / width for c in counts[:-1]], color=COLORS[system], lw=2,
                    label=LABELS[system])
        ax.axvline(inject, color=MUTED, lw=1, ls=":")
        ax.set_title(title, loc="left", color=TEXT, fontsize=11)
        ax.set_ylabel("tx/s")
        ax.set_ylim(bottom=0)
    axes[0].annotate("fault injected", (inject, axes[0].get_ylim()[1] * 0.92), xytext=(4, 0),
                     textcoords="offset points", color=MUTED, fontsize=9)
    axes[0].legend(loc="upper right", ncol=3, fontsize=9, bbox_to_anchor=(1, 1.35))
    axes[-1].set_xlabel("Time since load start (s)")
    fig.text(0.01, -0.01, "Committed transactions per 0.25 s, run 1 of 5, n = 4 (central: 1 node). "
             "Throughput stays up under 'tamper' for every system;\nthe difference is detection "
             "(see the attack table).", color=MUTED, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(CHARTS / "attack_timelines.png")
    plt.close(fig)

    # PBFT-only faults
    fig, axes = plt.subplots(4, 1, figsize=(7.5, 8.6), sharex=True)
    for ax, (sc, title) in zip(axes, [("equivocate", "PBFT: primary equivocates (ejected and replaced)"),
                                     ("splitview", "PBFT: a replica shows its auditor a forked history (ejected and replaced)"),
                                     ("partition", "PBFT: primary partitioned (healed after 4 s)"),
                                     ("crash_restart", "PBFT: backup crashes, restarts after 4 s")]):
        ts = tl.get(f"pbft:{sc}", [])
        counts = [0] * len(bins)
        for t in ts:
            k = int(t / width)
            if 0 <= k < len(bins):
                counts[k] += 1
        ax.plot(bins[:-1], [c / width for c in counts[:-1]], color=COLORS["pbft"], lw=2)
        ax.axvline(inject, color=MUTED, lw=1, ls=":")
        if sc in ("partition", "crash_restart"):
            ax.axvline(inject + 4, color=MUTED, lw=1, ls=":")
        ax.set_title(title, loc="left", color=TEXT, fontsize=11)
        ax.set_ylabel("tx/s")
        ax.set_ylim(bottom=0)
    axes[-1].set_xlabel("Time since load start (s)")
    fig.tight_layout()
    fig.savefig(CHARTS / "pbft_fault_timelines.png")
    plt.close(fig)


def attack_summary() -> None:
    path = RESULTS / "attacks.csv"
    if not path.exists():
        return
    rows = read("attacks.csv")
    groups: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for r in rows:
        groups[(r["system"], r["scenario"])].append(r)

    def m(vals: list[str]) -> str:
        xs = [float(v) for v in vals if v not in ("", "None")]
        if not xs:
            return ""
        return f"{statistics.mean(xs):.3f}" + (f" ± {statistics.stdev(xs):.3f}" if len(xs) > 1 else "")

    out = RESULTS / "summary_attacks.csv"
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["system", "scenario", "runs", "tput_before", "tput_last3s", "max_commit_gap_s",
                    "censored_never_committed_total", "censored_max_latency_s", "detected_runs",
                    "detected_after_s", "detection_event", "state_transfer_s", "honest_agree_all_runs",
                    "target_agrees_end_runs"])
        for (system, sc), rs in groups.items():
            w.writerow([system, sc, len(rs), m([r["tput_before"] for r in rs]),
                        m([r["tput_last3s"] for r in rs]), m([r["max_commit_gap_s"] for r in rs]),
                        sum(int(r["censored_never_committed"]) for r in rs),
                        m([r["censored_max_latency_s"] for r in rs]),
                        sum(1 for r in rs if r["detected_after_s"] not in ("", "None")),
                        m([r["detected_after_s"] for r in rs]),
                        "|".join(sorted({r["detection_event"] for r in rs if r["detection_event"]})),
                        m([r["state_transfer_s"] for r in rs]),
                        all(r["honest_agree_end"] == "True" for r in rs),
                        "n/a" if all(r["target_agrees_end"] in ("", "None") for r in rs) else
                        f"{sum(1 for r in rs if r['target_agrees_end'] == 'True')}/{len(rs)}"])


def main() -> None:
    CHARTS.mkdir(parents=True, exist_ok=True)
    if (RESULTS / "bench.csv").exists():
        rows = read("bench.csv")
        summary_table(rows)
        by_nodes(rows, "throughput_tps", 50, "Throughput (tx/s)", "throughput_vs_nodes.png",
                 "Throughput vs cluster size")
        by_nodes(rows, "lat_p50_ms", 50, "Median latency (ms)", "latency_vs_nodes.png",
                 "Median commit latency vs cluster size")
        for n in (4, 10):
            by_batch(rows, n)
    timelines()
    attack_summary()


if __name__ == "__main__":
    main()
