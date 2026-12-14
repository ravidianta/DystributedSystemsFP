"""Unit tests for the helpers added with PBFT (no networking)."""
from ledger.state import Ledger
from ledger.transaction import Transaction
from node.accountability import PP_SKIP, check_proof
from node.common import (account_id, account_key, batch_digest, genesis_balances, sign_msg,
                         verify_msg)


def tx(i: int, j: int, amount: int, nonce: int) -> Transaction:
    return Transaction(account_id(i), account_id(j), amount, nonce).signed(account_key(i))


def test_filter_valid_keeps_valid_subset_in_order():
    led = Ledger(genesis_balances(4))
    batch = [tx(0, 1, 5, 0), tx(0, 1, 5, 0), tx(1, 2, 5, 1), tx(2, 3, 5, 0)]
    valid, flags = led.filter_valid(batch)
    assert flags == [True, False, False, True]  # duplicate nonce, nonce gap
    assert valid == [batch[0], batch[3]]
    led.apply_block(led.build_block(valid))  # the subset is a valid block


def test_filter_valid_is_deterministic_across_replicas():
    a, b = Ledger(genesis_balances(4)), Ledger(genesis_balances(4))
    batch = [tx(0, 1, 5, 0), tx(1, 0, 3, 0), tx(0, 2, 1, 1)]
    for led in (a, b):
        valid, _ = led.filter_valid(batch)
        led.apply_block(led.build_block(valid))
    assert a.state_digest() == b.state_digest()


def test_state_digest_changes_when_a_balance_is_edited():
    led = Ledger(genesis_balances(4))
    before = led.state_digest()
    led.balances[account_id(3)] += 1
    assert led.state_digest() != before


def test_signed_message_roundtrip_and_tamper():
    msg = sign_msg(2, {"type": "prepare", "v": 0, "s": 1, "d": "ab", "from": 2})
    assert verify_msg(2, msg)
    assert not verify_msg(1, msg)          # wrong signer
    msg["d"] = "cd"
    assert not verify_msg(2, msg)          # altered content


def test_batch_digest_depends_on_order():
    t1, t2 = tx(0, 1, 1, 0), tx(1, 2, 1, 0)
    assert batch_digest([t1, t2]) != batch_digest([t2, t1])


def _pp(v, s, d, frm=0, epoch=0):
    return sign_msg(frm, {"type": "preprepare", "v": v, "s": s, "d": d, "from": frm}, PP_SKIP, epoch)


def test_equivocation_proof_convicts_primary_only():
    a, b = _pp(0, 5, "aa"), _pp(0, 5, "bb")
    assert check_proof({"kind": "equivocation", "a": a, "b": b}, 4, 1, {}) == 0
    assert check_proof({"kind": "equivocation", "a": a, "b": a}, 4, 1, {}) is None  # same digest
    c = _pp(0, 6, "bb")
    assert check_proof({"kind": "equivocation", "a": a, "b": c}, 4, 1, {}) is None  # other slot
    # after ejection the slot has a new key epoch; old signatures no longer count
    assert check_proof({"kind": "equivocation", "a": a, "b": b}, 4, 1, {0: 1}) is None


def _ck(j, s, d, root="r"):
    return sign_msg(j, {"type": "checkpoint", "s": s, "d": d, "root": root, "from": j})


def test_divergence_and_split_view_proofs():
    cert = [_ck(j, 32, "good") for j in (0, 1, 2)]
    bad = _ck(3, 32, "evil")
    assert check_proof({"kind": "divergence", "ckpt": bad, "cert": cert}, 4, 1, {}) == 3
    assert check_proof({"kind": "divergence", "ckpt": bad, "cert": cert[:2]}, 4, 1, {}) is None  # < 2f+1
    sth = sign_msg(2, {"type": "sth", "s": 32, "root": "forked", "from": 2})
    assert check_proof({"kind": "sth_conflict", "sth": sth, "cert": cert}, 4, 1, {}) == 2
    honest = sign_msg(2, {"type": "sth", "s": 32, "root": "r", "from": 2})
    assert check_proof({"kind": "sth_conflict", "sth": honest, "cert": cert}, 4, 1, {}) is None
