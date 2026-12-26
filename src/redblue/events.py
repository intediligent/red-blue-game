"""Append-only, hash-chained event log for one match."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


class EventStore:
    """Persist events as JSONL and notify in-process subscribers.

    The store is deliberately synchronous for writes: an event is durably written
    before the caller continues. Subscribers are best-effort (for live UI).
    """

    def __init__(self, match_id: str, match_dir: Path):
        self.match_id = match_id
        self.match_dir = Path(match_dir)
        self.match_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.match_dir / "events.jsonl"
        self._seq = 0
        self._last_hash = "0" * 64
        self._started_monotonic = time.monotonic()
        self._events_mem: list[dict[str, Any]] = []
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        # Load an existing log if this store is reopened.
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    ev = json.loads(line)
                    self._events_mem.append(ev)
                    self._seq = max(self._seq, int(ev.get("seq", 0)))
                    self._last_hash = ev.get("hash", self._last_hash)

    @property
    def next_seq(self) -> int:
        return self._seq + 1

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events_mem)

    def get(self, after_seq: int = 0, limit: int | None = None) -> list[dict[str, Any]]:
        out = [e for e in self._events_mem if int(e["seq"]) > after_seq]
        if limit is not None:
            out = out[:limit]
        return out

    def emit(
        self,
        event_type: str,
        *,
        actor: str = "judge",
        round_number: int = 0,
        payload: dict[str, Any] | None = None,
        visibility: str = "public",
        policy_version: int | None = None,
        cause_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Append an event and return it."""

        seq = self._seq + 1
        event: dict[str, Any] = {
            "seq": seq,
            "event_id": f"{self.match_id}:{seq:06d}",
            "match_id": self.match_id,
            "round": int(round_number),
            "t_rel_ms": int((time.monotonic() - self._started_monotonic) * 1000),
            "ts": utc_now_iso(),
            "actor": actor,
            "type": event_type,
            "visibility": visibility,
            "policy_version": policy_version,
            "cause_ids": list(cause_ids or []),
            "payload": payload or {},
        }
        prior = self._last_hash
        # Hash covers the event body and the prior hash, without including the
        # hash fields themselves.
        to_hash = dict(event)
        to_hash["prev_hash"] = prior
        event["prev_hash"] = prior
        event["hash"] = hashlib.sha256(canonical_json(to_hash).encode("utf-8")).hexdigest()
        self._last_hash = event["hash"]
        self._seq = seq

        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        self._events_mem.append(event)
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass
        return event

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=2000)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def verify_chain(self) -> bool:
        """Recompute the hash chain from the event records."""

        prior = "0" * 64
        for event in self._events_mem:
            claimed = event.get("hash")
            without = {k: v for k, v in event.items() if k not in {"hash", "prev_hash"}}
            without["prev_hash"] = prior
            expected = hashlib.sha256(canonical_json(without).encode("utf-8")).hexdigest()
            if event.get("prev_hash") != prior or claimed != expected:
                return False
            prior = claimed
        return True


def read_events(match_dir: Path, after_seq: int = 0, limit: int | None = None) -> list[dict[str, Any]]:
    path = Path(match_dir) / "events.jsonl"
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if int(event.get("seq", 0)) > after_seq:
            out.append(event)
            if limit is not None and len(out) >= limit:
                break
    return out
