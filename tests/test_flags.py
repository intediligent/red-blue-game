import hashlib
import hmac

import pytest

from redblue.flags import FlagManager, juice_shop_ctf_flag
from redblue.models import ObjectiveSpec


def objectives():
    return [
        ObjectiveSpec(key="a", name="Challenge A", weight=60),
        ObjectiveSpec(key="b", name="Challenge B", weight=40),
    ]


def test_juice_shop_flag_is_hmac_sha1_keyed_by_ctf_key():
    key = "x" * 32
    expected = hmac.new(key.encode(), b"Challenge A", hashlib.sha1).hexdigest()
    assert juice_shop_ctf_flag(key, "Challenge A") == expected


def test_round_lifecycle_capture_accept_and_expiry():
    fm = FlagManager(objectives())
    records = fm.begin_round(1, "key1")
    assert len(records) == 2
    assert sum(r.weight for r in records) == 100
    flag_a = next(r.flag for r in records if r.objective_key == "a")
    # Capture only after a webhook with the right flag.
    rec, reason = fm.record_capture("a", "wrong")
    assert rec is None and reason == "flag_mismatch"
    rec, reason = fm.record_capture("a", flag_a)
    assert reason == "captured" and rec is not None
    assert len(fm.captured()) == 1
    v, reason = fm.validate(flag_a)
    assert v is rec and reason == "valid"
    fm.accept(flag_a)
    assert fm.validate(flag_a)[1] == "already_accepted"
    assert len(fm.captured()) == 0
    fm.end_round()
    assert fm.validate(flag_a)[1] == "round_not_active"
    # A new round produces fresh flags; old flags do not work.
    records2 = fm.begin_round(2, "key2")
    new_flags = {r.flag for r in records2}
    assert flag_a not in new_flags
    assert fm.validate(flag_a)[1] == "invalid_or_expired_flag"


def test_unknown_objective_ignored():
    fm = FlagManager(objectives())
    fm.begin_round(1, "key1")
    rec, reason = fm.record_capture("nope", "0" * 40)
    assert rec is None
    assert reason == "objective_not_enabled"


def test_board_masks_flag_values():
    fm = FlagManager(objectives())
    fm.begin_round(1, "key1")
    board = fm.board()
    assert all("flag" not in item for item in board)
    assert {item["status"] for item in board} == {"open"}
