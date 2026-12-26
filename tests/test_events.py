import json
from pathlib import Path

from redblue.events import EventStore, read_events


def test_event_log_is_hash_chained_and_persisted(tmp_path: Path):
    store = EventStore("m1", tmp_path)
    e1 = store.emit("round.started", round_number=1, payload={"a": 1})
    e2 = store.emit("flag.accepted", round_number=1, payload={"weight": 25})
    assert e1["seq"] == 1 and e2["seq"] == 2
    assert e1["prev_hash"] == "0" * 64
    assert e2["prev_hash"] == e1["hash"]
    assert store.verify_chain()
    lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["event_id"] == "m1:000001"
    loaded = read_events(tmp_path, after_seq=1)
    assert len(loaded) == 1 and loaded[0]["type"] == "flag.accepted"


def test_tampered_event_breaks_verification(tmp_path: Path):
    store = EventStore("m2", tmp_path)
    store.emit("x")
    store.emit("y")
    store._events_mem[0]["payload"]["evil"] = True
    assert not store.verify_chain()
