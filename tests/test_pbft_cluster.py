"""Integration tests: real 4-replica PBFT clusters on localhost (about 40 s total).

Skip them with:  python -m pytest -q -m "not cluster"
"""
import asyncio
import time
from pathlib import Path

import pytest

from bench.cluster import Cluster
from bench.loadgen import LoadClient
from ledger.transaction import Transaction
from node.common import account_id, account_key

pytestmark = pytest.mark.cluster


def signed(i: int, nonce: int) -> dict:
    return Transaction(account_id(i), account_id(i + 1), 1, nonce).signed(account_key(i)).to_dict()


async def with_cluster(tmp: Path, port: int, body, env: dict | None = None, auditors: int = 0):
    c = Cluster("pbft", 4, port, tmp, {"ACCOUNTS": "16", "BATCH_SIZE": "4", "CKPT_INTERVAL": "4",
                                       "REQUEST_TIMEOUT": "1.0", **(env or {})}, auditors=auditors)
    await c.start()
    client = LoadClient(c.endpoints, c.quorum)
    try:
        await client.wait_connected()
        return await body(c, client)
    finally:
        client.close()
        await c.stop()


def test_normal_case_commits_and_replicas_agree(tmp_path):
    async def body(c, client):
        oks = await asyncio.wait_for(asyncio.gather(*(client.submit(signed(i, 0)) for i in range(8))), 20)
        assert all(oks)
        await asyncio.sleep(0.5)
        st = await c.statuses()
        assert len({s["digest"] for s in st}) == 1
        assert client.conflicts == 0
    asyncio.run(with_cluster(tmp_path, 31000, body))


def test_silent_primary_triggers_view_change(tmp_path):
    async def body(c, client):
        await c.ctl(0, cmd="silent")
        t = time.time()
        ok = await asyncio.wait_for(client.submit(signed(0, 0)), 20)
        assert ok and time.time() - t >= 0.9  # needed a request timeout
        st = await c.statuses()
        assert all(s["view"] >= 1 for s in st)
        assert any(e["event"] == "new_view" for e in c.events())
    asyncio.run(with_cluster(tmp_path, 31100, body))


def test_crashed_primary_is_replaced(tmp_path):
    async def body(c, client):
        assert await asyncio.wait_for(client.submit(signed(0, 0)), 20)
        await c.kill(0)
        assert await asyncio.wait_for(client.submit(signed(0, 1)), 20)
    asyncio.run(with_cluster(tmp_path, 31200, body))


def test_tampered_replica_is_ejected_and_replaced(tmp_path):
    async def body(c, client):
        rep = asyncio.create_task(c.auto_replace_loop())
        await c.ctl(3, cmd="tamper", account=15)
        for k in range(10):  # drive past a few checkpoints
            await asyncio.wait_for(asyncio.gather(*(client.submit(signed(i, k)) for i in range(8))), 20)
        await asyncio.sleep(1.0)
        rep.cancel()
        ev = c.events()
        assert any(e["event"] == "evidence_divergence" and e["accused"] == 3 for e in ev)
        assert any(e["event"] == "ejected" and e["accused"] == 3 for e in ev)
        assert c.key_epochs.get(3) == 1  # a replacement with a fresh key took the slot
        st = await c.statuses()
        assert st[3] is not None and st[3]["key_epoch"] == 1 and not st[3]["ejected"]
        top = max(s["height"] for s in st)
        assert len({s["digest"] for s in st if s["height"] == top}) == 1
    asyncio.run(with_cluster(tmp_path, 31300, body))


def test_equivocating_primary_produces_evidence(tmp_path):
    async def body(c, client):
        await c.ctl(0, cmd="equivocate")
        oks = await asyncio.wait_for(asyncio.gather(*(client.submit(signed(i, 0)) for i in range(8))), 30)
        assert all(oks)
        assert client.conflicts == 0
        await asyncio.sleep(0.5)
        ev = c.events()
        assert any(e["event"] == "evidence_equivocation" and e["accused"] == 0 for e in ev)
        assert any(e["event"] == "ejected" and e["accused"] == 0 for e in ev)
        st = await c.statuses()
        assert st[0]["ejected"]  # the old process is out: its key no longer verifies
    asyncio.run(with_cluster(tmp_path, 31400, body))


def test_auditors_detect_split_view_and_replica_is_ejected(tmp_path):
    async def body(c, client):
        for k in range(10):  # build some history and a few certified tree heads
            await asyncio.wait_for(asyncio.gather(*(client.submit(signed(i, k)) for i in range(8))), 20)
        await c.ctl(1, cmd="splitview")  # replica 1 is the one auditor 0 watches
        for k in range(10, 16):
            await asyncio.wait_for(asyncio.gather(*(client.submit(signed(i, k)) for i in range(8))), 20)
        for _ in range(40):
            ev = c.events()
            if any(e["event"] == "ejected" and e["accused"] == 1 for e in ev):
                break
            await asyncio.sleep(0.25)
        assert any(e["event"] == "split_view_detected" and e["accused"] == 1 for e in ev)
        assert any(e["event"] == "ejected" and e["accused"] == 1 and e["kind"] == "sth_conflict" for e in ev)
        aud = await c.auditor_statuses()
        assert all(a and a["proofs_ok"] > 0 for a in aud)
    asyncio.run(with_cluster(tmp_path, 31500, body, auditors=2))
