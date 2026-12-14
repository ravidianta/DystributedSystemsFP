"""Proofs of misbehaviour, and how they are checked.

A proof is a small bundle of messages that the accused replica signed itself,
which together are impossible for an honest replica to produce. Anyone with the
public keys can check a proof; no trust in the accuser is needed. All checks
here are pure functions, so every honest replica reaches the same verdict when
it executes an ejection request at the same sequence number.

Kinds of proof:
  equivocation  two PRE-PREPAREs for the same (view, seq) with different
                digests, both signed by that view's primary
  divergence    a CHECKPOINT signed by the accused whose state digest differs
                from a stable checkpoint certificate (2f+1 signatures) for the
                same sequence number
  sth_conflict  a signed tree head (STH) the accused gave to an auditor whose
                log root differs from the 2f+1-certified root for the same
                tree size: a split view, caught by auditor gossip
"""
from __future__ import annotations

from typing import Any

from .common import verify_msg

PP_SKIP = ("sig", "batch", "ops")


def valid_certificate(cert: list[dict[str, Any]], n: int, f: int, epochs: dict[int, int],
                      fields: tuple[str, ...] = ("s", "d", "root")) -> dict[str, Any] | None:
    """2f+1 checkpoint messages from distinct replicas agreeing on `fields`.
    Returns the agreed values, or None."""
    if not isinstance(cert, list) or not cert:
        return None
    ref = {k: cert[0].get(k) for k in fields}
    signers = set()
    for m in cert:
        try:
            j = int(m["from"])
        except (KeyError, TypeError, ValueError):
            return None
        if m.get("type") != "checkpoint" or any(m.get(k) != ref[k] for k in fields):
            return None
        if 0 <= j < n and verify_msg(j, m, epoch=epochs.get(j, 0)):
            signers.add(j)
    return ref if len(signers) >= 2 * f + 1 else None


def check_proof(proof: dict[str, Any], n: int, f: int, epochs: dict[int, int]) -> int | None:
    """Return the id of the replica the proof convicts, or None if it is not a proof."""
    try:
        kind = proof["kind"]
        if kind == "equivocation":
            a, b = proof["a"], proof["b"]
            p = int(a["v"]) % n
            if (a["type"] == b["type"] == "preprepare" and a["v"] == b["v"] and a["s"] == b["s"]
                    and a["d"] != b["d"] and int(a["from"]) == int(b["from"]) == p
                    and verify_msg(p, a, PP_SKIP, epochs.get(p, 0))
                    and verify_msg(p, b, PP_SKIP, epochs.get(p, 0))):
                return p
        elif kind == "divergence":
            ck, cert = proof["ckpt"], proof["cert"]
            j = int(ck["from"])
            ref = valid_certificate(cert, n, f, epochs, ("s", "d"))
            if (ref and ck.get("type") == "checkpoint" and ck["s"] == ref["s"] and ck["d"] != ref["d"]
                    and verify_msg(j, ck, epoch=epochs.get(j, 0))):
                return j
        elif kind == "sth_conflict":
            sth, cert = proof["sth"], proof["cert"]
            j = int(sth["from"])
            ref = valid_certificate(cert, n, f, epochs)
            if (ref and sth.get("type") == "sth" and sth["s"] == ref["s"]
                    and sth["root"] != ref["root"] and verify_msg(j, sth, epoch=epochs.get(j, 0))):
                return j
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return None
