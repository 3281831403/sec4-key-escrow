"""Public acceptance tests for the key escrow helpers."""

import pytest

from escrow import (
    check_distinct,
    check_share,
    escrow_batch,
    recover,
    split,
)

MASTER_A = b"primary escrow material for alice and her trustees"
MASTER_B = b"secondary escrow material for the backup signing key"
HOLDERS = ["alice", "bob", "carol"]
POLICY = {"threshold": 2, "holders": HOLDERS, "audit": True}


def _env(master=MASTER_A, threshold=2):
    return split(master, HOLDERS, threshold)


def test_public_split_returns_bound_threshold_shares():
    envelope = _env(threshold=3)

    assert envelope["threshold"] == 3
    assert envelope["holders"] == HOLDERS
    assert envelope["key_id"]
    assert len(envelope["shares"]) == 3
    assert [share["holder"] for share in envelope["shares"]] == HOLDERS
    assert all(
        share.get("key_id") == envelope["key_id"]
        for share in envelope["shares"]
    )
    assert envelope["shares"][0]["y"] != envelope["shares"][1]["y"]

    with pytest.raises(ValueError):
        recover(envelope["shares"][:1], 1, envelope["key_id"])


def test_public_check_share_rejects_bad_holder_key_and_payload():
    envelope = _env()
    share = envelope["shares"][0]

    assert check_share(share, "alice", envelope["key_id"]) is True
    assert check_share(share, "bob", envelope["key_id"]) is False
    assert check_share(share, "alice", "kid-other") is False

    altered = dict(share)
    altered["y"] = bytes([share["y"][0] ^ 0xFF]) + share["y"][1:]
    assert check_share(altered, "alice", envelope["key_id"]) is False


def test_public_check_distinct_rejects_repeated_holder():
    envelope = _env()
    share = envelope["shares"][0]

    assert check_distinct(envelope["shares"]) is True
    assert check_distinct([share, share]) is False


def test_public_recover_requires_policy_threshold():
    envelope = _env(threshold=3)

    assert recover(envelope["shares"][:3], 3, envelope["key_id"]) == MASTER_A
    with pytest.raises(ValueError):
        recover(envelope["shares"][:2], 1, envelope["key_id"])


def test_public_batch_keeps_two_keys_independent():
    requests = [
        {"master": MASTER_A, "holders": HOLDERS, "threshold": 2},
        {"master": MASTER_B, "holders": HOLDERS, "threshold": 2},
    ]

    batch = escrow_batch(requests, POLICY)
    results = batch["results"]

    assert len(results) == 2
    assert results[0]["key_id"] != results[1]["key_id"]
    assert recover(results[0]["shares"][:2], 2, results[0]["key_id"]) == MASTER_A
    assert recover(results[1]["shares"][:2], 2, results[1]["key_id"]) == MASTER_B