from dataclasses import replace

import pytest

from ledger import crypto, merkle
from ledger.block import Block
from ledger.state import InvalidBlock, InvalidTransaction, Ledger
from ledger.transaction import Transaction


@pytest.fixture
def world():
    keys = [crypto.generate_keypair() for _ in range(3)]
    pubs = [crypto.public_key_hex(k) for k in keys]
    ledger = Ledger({pubs[0]: 100, pubs[1]: 50})
    return keys, pubs, ledger


def pay(keys, pubs, frm, to, amount, nonce):
    return Transaction(pubs[frm], pubs[to], amount, nonce).signed(keys[frm])


def test_valid_block_updates_balances_and_nonces(world):
    keys, pubs, ledger = world
    block = ledger.build_block([pay(keys, pubs, 0, 1, 30, 0), pay(keys, pubs, 0, 2, 20, 1)])
    ledger.apply_block(block)
    assert ledger.balances[pubs[0]] == 50
    assert ledger.balances[pubs[1]] == 80
    assert ledger.balances[pubs[2]] == 20
    assert ledger.nonces[pubs[0]] == 2
    assert ledger.height == 1


def test_double_spend_in_one_block_is_rejected(world):
    keys, pubs, ledger = world
    t1 = pay(keys, pubs, 0, 1, 80, 0)
    t2 = pay(keys, pubs, 0, 2, 80, 1)  # 100 balance cannot cover both
    with pytest.raises(InvalidTransaction):
        ledger.build_block([t1, t2])


def test_replay_is_rejected(world):
    keys, pubs, ledger = world
    t = pay(keys, pubs, 0, 1, 10, 0)
    ledger.apply_block(ledger.build_block([t]))
    with pytest.raises(InvalidTransaction):
        ledger.validate_transaction(t)  # same nonce again


def test_nonce_gap_is_rejected(world):
    keys, pubs, ledger = world
    with pytest.raises(InvalidTransaction):
        ledger.validate_transaction(pay(keys, pubs, 0, 1, 10, 5))


def test_bad_signature_and_bad_amounts_rejected(world):
    keys, pubs, ledger = world
    good = pay(keys, pubs, 0, 1, 10, 0)
    with pytest.raises(InvalidTransaction):
        ledger.validate_transaction(replace(good, amount=11))  # signature no longer matches
    with pytest.raises(InvalidTransaction):
        ledger.validate_transaction(pay(keys, pubs, 0, 1, 0, 0))
    with pytest.raises(InvalidTransaction):
        ledger.validate_transaction(pay(keys, pubs, 0, 1, -5, 0))


def test_invalid_block_changes_nothing(world):
    keys, pubs, ledger = world
    good = pay(keys, pubs, 0, 1, 10, 0)
    bad = pay(keys, pubs, 2, 1, 10, 0)  # account 2 has no funds
    bad_block = Block(0, ledger.tip_hash, (good, bad))
    with pytest.raises(InvalidBlock):
        ledger.apply_block(bad_block)
    assert ledger.height == 0
    assert ledger.balances[pubs[0]] == 100  # the good transaction was not applied either


def test_wrong_height_and_wrong_prev_hash_rejected(world):
    keys, pubs, ledger = world
    t = pay(keys, pubs, 0, 1, 10, 0)
    with pytest.raises(InvalidBlock):
        ledger.apply_block(Block(1, ledger.tip_hash, (t,)))
    with pytest.raises(InvalidBlock):
        ledger.apply_block(Block(0, b"\x11" * 32, (t,)))


def test_two_replicas_reach_identical_state(world):
    keys, pubs, ledger_a = world
    ledger_b = Ledger({pubs[0]: 100, pubs[1]: 50})
    blocks = []
    for n in range(3):
        b = ledger_a.build_block([pay(keys, pubs, 0, 1, 5, n)])
        ledger_a.apply_block(b)
        blocks.append(b)
    for b in blocks:
        ledger_b.apply_block(b)
    assert ledger_a.tip_hash == ledger_b.tip_hash
    assert ledger_a.balances == ledger_b.balances


def test_altering_history_changes_block_hash(world):
    keys, pubs, ledger = world
    b0 = ledger.build_block([pay(keys, pubs, 0, 1, 10, 0)])
    altered = Block(b0.height, b0.prev_hash, (pay(keys, pubs, 0, 2, 10, 0),))
    assert altered.hash != b0.hash


def test_auditor_can_verify_inclusion_from_block_header_only(world):
    keys, pubs, ledger = world
    txs = [pay(keys, pubs, 0, 1, 1, n) for n in range(5)]
    block = ledger.build_block(txs)
    ledger.apply_block(block)
    i = 3
    proof = block.inclusion_proof(i)
    # The auditor only knows the signed root, the tx it cares about, and the proof.
    assert merkle.verify_inclusion(txs[i].tx_id(), i, len(txs), proof, block.merkle_root)
