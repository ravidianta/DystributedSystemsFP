from dataclasses import replace

import pytest

from ledger import crypto
from ledger.transaction import Transaction


def make_keys(n=2):
    keys = [crypto.generate_keypair() for _ in range(n)]
    return keys, [crypto.public_key_hex(k) for k in keys]


def test_sign_and_verify():
    (k,), (pub,) = make_keys(1)
    sig = crypto.sign(k, b"hello")
    assert crypto.verify(pub, b"hello", sig)
    assert not crypto.verify(pub, b"tampered", sig)


def test_verify_never_raises_on_garbage():
    assert not crypto.verify("zz", b"x", "00")
    assert not crypto.verify("", b"x", "")


def test_valid_transaction_signature():
    keys, pubs = make_keys()
    tx = Transaction(pubs[0], pubs[1], 10, 0).signed(keys[0])
    assert tx.has_valid_signature()


def test_tampered_transaction_is_rejected():
    keys, pubs = make_keys()
    tx = Transaction(pubs[0], pubs[1], 10, 0).signed(keys[0])
    assert not replace(tx, amount=1000).has_valid_signature()
    assert not replace(tx, recipient=pubs[0]).has_valid_signature()


def test_signature_from_wrong_key_is_rejected():
    keys, pubs = make_keys()
    forged = Transaction(pubs[0], pubs[1], 10, 0).signed(keys[1])  # signed by the wrong person
    assert not forged.has_valid_signature()


def test_unsigned_transaction_is_rejected():
    _, pubs = make_keys()
    assert not Transaction(pubs[0], pubs[1], 10, 0).has_valid_signature()


def test_dict_roundtrip():
    keys, pubs = make_keys()
    tx = Transaction(pubs[0], pubs[1], 10, 0).signed(keys[0])
    assert Transaction.from_dict(tx.to_dict()) == tx


@pytest.mark.parametrize("field,value", [
    ("amount", "10"), ("amount", 10.5), ("amount", True), ("nonce", None),
    ("signature", "not-hex"), ("signature", 123), ("sender", None),
])
def test_from_dict_rejects_malformed_network_input(field, value):
    keys, pubs = make_keys()
    d = Transaction(pubs[0], pubs[1], 10, 0).signed(keys[0]).to_dict()
    d[field] = value
    with pytest.raises(ValueError):
        Transaction.from_dict(d)


def test_from_dict_rejects_missing_fields():
    with pytest.raises(ValueError):
        Transaction.from_dict({"sender": "ab"})
