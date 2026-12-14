import pytest

from ledger import merkle


def leaves(n):
    return [f"tx{i}".encode() for i in range(n)]


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17])
def test_every_leaf_has_a_valid_proof(n):
    ls = leaves(n)
    root = merkle.merkle_root(ls)
    for i in range(n):
        proof = merkle.inclusion_proof(ls, i)
        assert merkle.verify_inclusion(ls[i], i, n, proof, root)


def test_wrong_leaf_fails():
    ls = leaves(5)
    root = merkle.merkle_root(ls)
    proof = merkle.inclusion_proof(ls, 2)
    assert not merkle.verify_inclusion(b"forged", 2, 5, proof, root)


def test_wrong_index_fails():
    ls = leaves(8)
    root = merkle.merkle_root(ls)
    proof = merkle.inclusion_proof(ls, 3)
    assert not merkle.verify_inclusion(ls[3], 4, 8, proof, root)


def test_wrong_root_fails():
    ls = leaves(6)
    other = merkle.merkle_root(leaves(7))
    proof = merkle.inclusion_proof(ls, 1)
    assert not merkle.verify_inclusion(ls[1], 1, 6, proof, other)


def test_proof_length_is_logarithmic():
    ls = leaves(1024)
    assert len(merkle.inclusion_proof(ls, 500)) == 10


def test_changing_any_leaf_changes_root():
    ls = leaves(9)
    root = merkle.merkle_root(ls)
    for i in range(9):
        changed = list(ls)
        changed[i] = b"x"
        assert merkle.merkle_root(changed) != root


def test_empty_tree_and_bad_index():
    assert merkle.merkle_root([]) == merkle.EMPTY_ROOT
    with pytest.raises(IndexError):
        merkle.inclusion_proof(leaves(3), 3)
