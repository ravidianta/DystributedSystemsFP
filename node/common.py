"""Shared helpers for every node type (PBFT replica, Raft baseline, central server).

- deterministic demo keys for replicas and client accounts
- the genesis balances every system starts from
- signing / verifying protocol messages
- structured EVENT lines that the benchmark harness parses from stdout

PROTOTYPE ONLY: keys are derived from a public seed so that every process can
compute everyone's public key without a key-distribution step. Anyone who
reads this file can forge signatures. A real deployment would generate keys
per node and distribute public keys out of band.
"""
from __future__ import annotations

import json
import os
import sys
import time
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ledger import crypto
from ledger.transaction import Transaction

SEED = b"comp6705-auditable-ledger-demo-seed"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GENESIS_BALANCE = 10**12
DEFAULT_ACCOUNTS = int(os.environ.get("ACCOUNTS", "256"))


def _derive(label: bytes, i: int) -> ec.EllipticCurvePrivateKey:
    h = int.from_bytes(crypto.sha256(SEED + label + i.to_bytes(4, "big")), "big")
    return ec.derive_private_key(h % (P256_ORDER - 1) + 1, crypto.CURVE)


@lru_cache(maxsize=None)
def replica_key(i: int, epoch: int = 0) -> ec.EllipticCurvePrivateKey:
    """Key of replica slot i. `epoch` counts replacements: when slot i is ejected,
    the replicated state moves it to epoch+1 and only the replacement node, which
    holds the new key, can sign for that slot again."""
    return _derive(b"replica" + epoch.to_bytes(4, "big"), i) if epoch else _derive(b"replica", i)


@lru_cache(maxsize=None)
def replica_pub(i: int, epoch: int = 0) -> ec.EllipticCurvePublicKey:
    return replica_key(i, epoch).public_key()


@lru_cache(maxsize=None)
def account_key(i: int) -> ec.EllipticCurvePrivateKey:
    return _derive(b"account", i)


@lru_cache(maxsize=None)
def account_id(i: int) -> str:
    return crypto.public_key_hex(account_key(i))


def genesis_balances(accounts: int = DEFAULT_ACCOUNTS) -> dict[str, int]:
    return {account_id(i): GENESIS_BALANCE for i in range(accounts)}


# ---------------------------------------------------------------- messages

def canonical(msg: dict[str, Any], skip: tuple[str, ...] = ("sig",)) -> bytes:
    body = {k: v for k, v in msg.items() if k not in skip}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign_msg(i: int, msg: dict[str, Any], skip: tuple[str, ...] = ("sig",),
             epoch: int = 0) -> dict[str, Any]:
    """Add replica i's ECDSA signature over every field except those in `skip`."""
    msg["sig"] = replica_key(i, epoch).sign(canonical(msg, skip), ec.ECDSA(hashes.SHA256())).hex()
    return msg


def verify_msg(i: int, msg: dict[str, Any], skip: tuple[str, ...] = ("sig",),
               epoch: int = 0) -> bool:
    """True only if `msg` carries a valid signature by replica i (key epoch `epoch`).
    Never raises."""
    try:
        replica_pub(int(i), int(epoch)).verify(bytes.fromhex(msg["sig"]), canonical(msg, skip),
                                               ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def batch_digest(txs: list[Transaction], ops: list[dict[str, Any]] | None = None) -> str:
    """Digest of an ordered batch: its transactions plus any accountability ops
    (ejection requests). Without ops the digest is the same as before ops existed."""
    body = b"".join(t.tx_id() for t in txs)
    if ops:
        body += json.dumps(ops, sort_keys=True, separators=(",", ":")).encode()
    return crypto.sha256(body).hex()


def parse_batch(raw: Any) -> list[Transaction]:
    if not isinstance(raw, list):
        raise ValueError("batch must be a list")
    return [Transaction.from_dict(d) for d in raw]


# ---------------------------------------------------------------- logging

_NODE_LABEL = os.environ.get("NODE_ID", "?")


def log(msg: str) -> None:
    print(f"[node {_NODE_LABEL}] {msg}", flush=True)


def event(name: str, /, **fields: Any) -> None:
    """Machine-readable line for the benchmark harness (same host, so time.time()
    is comparable across processes)."""
    rec = {"t": time.time(), "node": _NODE_LABEL, "event": name, **fields}
    sys.stdout.write("EVENT " + json.dumps(rec) + "\n")
    sys.stdout.flush()


def env_float(name: str, default: float) -> float:
    return float(os.environ.get(name, str(default)))


def env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, str(default)))
