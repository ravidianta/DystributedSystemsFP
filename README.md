# Auditable BFT Ledger (COMP6705001 Final Project)

A small, reproducible Byzantine fault-tolerant transaction ledger, compared
against a centralized server and a Raft cluster running the same ledger code,
the same signed transactions and the same client protocol.

## What is implemented
| Part | Where | Status |
|---|---|---|
| Ledger primitives: ECDSA P-256 signatures, signed transfers with nonces, RFC 6962 Merkle tree + inclusion proofs, hash-chained blocks, atomic state | `ledger/` | done, unit tested |
| PBFT replica: pre-prepare / prepare / commit, batching, pipelining, checkpoints (2f+1-signed state digests), garbage collection, view change with prepared certificates and NEW-VIEW validation | `node/pbft.py` | done |
| Censorship / stalled-leader handling: clients broadcast to all replicas, per-request timers trigger a view change | `node/pbft.py` | done |
| Accountability: proofs of misbehaviour (equivocation, checkpoint divergence, split view), ordered through consensus as an ejection request, recorded on the ledger; the slot moves to a new key epoch | `node/accountability.py`, `node/pbft.py` | done |
| Replacement: an orchestrator starts a fresh replica with the slot's new key; it catches up by state transfer | `bench/cluster.py` (`auto_replace_loop`) | done |
| Transparency: signed tree heads (Merkle root over all block hashes) in every checkpoint, inclusion proofs (tx -> block -> log) served to anyone | `node/pbft.py` | done |
| Outside auditors: verify tree heads and inclusion proofs, gossip with each other, detect split views, send the proof to the replicas | `auditor/main.py` | done |
| Self-healing: snapshot state transfer verified against the 2f+1-signed checkpoint, for crashed, partitioned or tampered replicas | `node/pbft.py` | done |
| Baseline 1: centralized server | `baselines/central_server.py` | done |
| Baseline 2: Raft via PySyncObj | `baselines/raft_node.py` | done |
| Load generator, benchmark sweep, attack matrix, charts | `bench/` | done |
| Web dashboard for the demo (stdlib only, no framework) | `dashboard/` | done |
| Docker / `tc netem` latency experiments | `Dockerfile`, `docker-compose.yml` | files exist; experiments not run |

## Layout
- `ledger/` core primitives (no networking).
- `node/` the PBFT replica (`main.py` entry point, `pbft.py` protocol,
  `net.py` asyncio transport, `service.py` client bookkeeping, `common.py` keys/signing).
- `auditor/` outside auditor process (`python -m auditor.main`).
- `baselines/` centralized server and Raft node.
- `bench/` load generator (`loadgen.py`), cluster launcher (`cluster.py`),
  throughput sweep (`run_bench.py`), attack scenarios (`attacks.py`), charts (`plot.py`),
  demo client (`demo_client.py`).
- `dashboard/` live web dashboard (`python -m dashboard`).
- `results/` CSVs, charts and `RESULTS.md` (numbers, machine, caveats).
- `tests/` unit tests (`ledger/`, helpers) and cluster integration tests.
- `run_local_cluster.py` interactive n-node PBFT cluster on localhost (no Docker).

## Requirements
Python 3.10 or newer (3.12 recommended). No Docker or WSL needed.

## Run on Windows (PowerShell)
These steps have been run on Linux only so far. They use nothing Windows-specific,
but please tell us if a step fails on Windows.

1. Install Python 3.12 from https://www.python.org/downloads/ and tick
   **"Add python.exe to PATH"**. Check with `py --version`.
2. Unzip the project, open PowerShell in the `auditable-ledger` folder
   (Shift + right-click the folder > "Open in Terminal").
3. Create a virtual environment and install dependencies:
   ```powershell
   py -m venv .venv
   .venv\Scripts\python -m pip install -r requirements.txt
   ```
4. Run the tests. Fast unit tests only (about 1 s, expect `48 passed`):
   ```powershell
   .venv\Scripts\python -m pytest -q -m "not cluster"
   ```
   Everything including real 4-node clusters and auditors (about 40 s, expect `54 passed`):
   ```powershell
   .venv\Scripts\python -m pytest -q
   ```
5. Demo: start a 4-replica PBFT cluster, then send transfers from a second terminal.
   ```powershell
   .venv\Scripts\python run_local_cluster.py
   ```
   In a second PowerShell window in the same folder:
   ```powershell
   .venv\Scripts\python -m bench.demo_client
   ```
   Back in the first window type `kill 0` (crash the primary), then run the demo
   client again with `--start-nonce 5`. The first transfer takes about 2 s
   (request timeout, then view change to replica 1) and the rest are fast again.
   The cluster window prints `view_change_start` and `new_view` events.
6. **Web dashboard: central vs Raft vs PBFT side by side (best for the defense demo):**
   ```powershell
   .venv\Scripts\python -m dashboard
   ```
   Wait about 20 s. It starts all three systems at once (a central server, a
   4-node Raft cluster and a 4-node PBFT cluster with 2 outside auditors), each with its own light load
   (16 accounts, about 150 tx/s), and opens http://127.0.0.1:8080. Each column
   shows a verdict (Working / STALLED / DIVERGED / accounts not getting through),
   committed tx/s, whether the replicas still hold the same state, every node,
   and an event feed.
   - The top row, **Attack all three at once**, hits every system with the same fault.
   - Each column also has its own buttons, plus **Crash / Restart / Tamper** per node.

   | Button | Central | Raft | PBFT |
   |---|---|---|---|
   | Crash leader | stops for good (restart loses its in-memory history) | new leader in about 1-2 s | new primary in about 2 s |
   | Stall leader (alive, proposes nothing) | stops | stops for good (heartbeats continue, no election) | new primary in about 2 s |
   | Censor accounts 0 and 1 | stuck for good | stuck for good | stuck about 2 s, then view change |
   | Tamper (one node edits a balance) | undetectable (one copy) | replicas silently disagree | detected at the next checkpoint, node ejected and replaced |
   | Equivocate | disabled (n/a) | disabled (n/a) | signed evidence, view change, leader ejected and replaced |
   | Split view (a node shows auditors a forked history) | disabled (n/a) | disabled (n/a) | auditors' gossip catches it, node ejected and replaced |

   In the PBFT column a tampering, equivocating or forking node is also
   **ejected** (badge EJECTED, entry in the accountability record) and a fresh
   **replacement** node with a new key takes its slot about 1 s later. Two
   outside auditors are shown with their verified log size, inclusion-proof
   counts and alarms.

   Ctrl+C in PowerShell stops everything. Options: `-n 7` for 7-node Raft and
   PBFT, `--port 8090` if 8080 is busy, `--base-port 20000` if ports 9000-10400
   are reserved (PBFT uses base+0.., auditors base+500.., Raft base+100.. and base+1100.., central base+200).
7. Reproduce the measurements (takes about 1 hour, keep the laptop plugged in
   and close other programs):
   ```powershell
   .venv\Scripts\python -m bench.run_bench --runs 5
   .venv\Scripts\python -m bench.attacks --runs 5
   .venv\Scripts\python -m bench.plot
   ```
   Results land in `results/` (CSV) and `results/charts/` (PNG).

On macOS/Linux use `python3` and `.venv/bin/python` instead.

### If something goes wrong on Windows
- `port(s) [...] already in use` or `WinError 10013`: Hyper-V/WSL reserve some
  port ranges. Use `--base-port 20000` for `run_local_cluster.py` and
  `demo_client`. The benchmark scripts use ports 23000-29000; see
  `netsh interface ipv4 show excludedportrange protocol=tcp`.
- A firewall prompt should not appear (everything binds to 127.0.0.1).

## Design rules
- Ordering comes from consensus sequence numbers, never wall-clock time.
- Replica state changes only through `Ledger.apply_block` (all-or-nothing);
  invalid transactions in an ordered batch are filtered deterministically
  (`Ledger.filter_valid`), so a faulty leader cannot make honest replicas diverge.
- `node/` uses asyncio only. The single exception is the Raft baseline, because
  the PySyncObj library runs its own thread (see `baselines/raft_node.py`).

## Prototype shortcuts (do not claim these as features)
- Replica and account keys are derived from a public seed so every process can
  compute public keys without a setup step. Anyone can forge them. Real
  deployments need per-node key generation and out-of-band key distribution.
- Replacing an ejected replica is done by an orchestrator in `bench/cluster.py`
  (it kills the old process and starts a new one with the slot's next key
  epoch). The protocol decides *who* is ejected; starting the new machine is
  the operator's or orchestrator's job, as in any real deployment.
- Auditors only compare tree heads of the same size. Consistency proofs
  between different sizes (RFC 6962 section 2.1.2) are not implemented.
- Attack injection (`ctl` messages) is unauthenticated and accepted only from
  127.0.0.1. It exists for experiments.
- Everything is in memory; a restarted replica recovers from its peers.
- A restarted replica adopts a higher view when f+1 replicas show it, instead
  of replaying missed NEW-VIEW messages.
#   D y s t r i b u t e d S y s t e m s F P  
 