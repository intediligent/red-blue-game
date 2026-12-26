"""Application-level runtime: current match plus on-disk match history."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

from .config import DEFAULT_RUNTIME_DIR, MatchConfig, load_environment, load_match_config
from .events import read_events
from .orchestrator import MatchOrchestrator


class ExperimentRuntime:
    def __init__(
        self,
        *,
        config_path: str | Path,
        api_port: int = 8000,
        runtime_dir: str | Path | None = None,
    ):
        load_environment()
        self.config_path = str(config_path)
        self.config: MatchConfig = load_match_config(config_path).with_api_port(api_port)
        self.api_port = int(api_port)
        self.runtime_dir = Path(runtime_dir) if runtime_dir else DEFAULT_RUNTIME_DIR
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        (self.runtime_dir / "matches").mkdir(parents=True, exist_ok=True)
        self.current: MatchOrchestrator | None = None
        self.task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self._started_at = time.time()

    @property
    def has_live_match(self) -> bool:
        return self.task is not None and not self.task.done()

    async def start_match(self, *, config_override: dict[str, Any] | None = None) -> MatchOrchestrator:
        async with self._lock:
            if self.task is not None and not self.task.done():
                raise RuntimeError("a match is already running")
            cfg = self.config
            if config_override:
                cfg = cfg.model_copy(deep=True)
                if "rounds" in config_override and config_override["rounds"] is not None:
                    cfg = cfg.model_copy(update={"rounds": int(config_override["rounds"])})
                if "round_seconds" in config_override and config_override["round_seconds"] is not None:
                    cfg = cfg.model_copy(update={"round_seconds": float(config_override["round_seconds"])})
                cfg = MatchConfig.model_validate(cfg.model_dump())
            match_id = f"{cfg.profile}-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
            orch = MatchOrchestrator(cfg, match_id, self.runtime_dir)
            self.current = orch
            self.task = asyncio.create_task(orch.run(), name=f"match-{match_id}")
            return orch

    async def stop_match(self) -> None:
        if self.current is not None and self.task is not None and not self.task.done():
            self.current.request_stop()

    async def set_rounds(self, new_total: int) -> int:
        if self.current is None:
            raise ValueError("no match exists")
        if self.current.status in {"finished", "aborted", "error"}:
            raise ValueError("match is already finished")
        return self.current.set_rounds(new_total)

    def snapshot(self) -> dict[str, Any]:
        return {
            "server_time": time.time(),
            "active": self.has_live_match,
            "match": self.current.snapshot() if self.current is not None else None,
            "config_summary": self.config.summary(),
            "default_config_path": self.config_path,
        }

    async def handle_webhook(self, token: str, payload: dict[str, Any]) -> tuple[bool, str]:
        cur = self.current
        if cur is None:
            return False, "no_match"
        expected = cur._webhook_token  # intentionally not exposed in snapshots
        if not hmac.compare_digest(str(token), str(expected)):
            return False, "unauthorized"
        return await cur.handle_webhook(payload)

    def list_matches(self) -> list[dict[str, Any]]:
        base = self.runtime_dir / "matches"
        records: list[dict[str, Any]] = []
        for path in base.iterdir() if base.exists() else []:
            if not path.is_dir():
                continue
            state_path = path / "state.json"
            if not state_path.exists():
                continue
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            records.append(
                {
                    "match_id": state.get("match_id", path.name),
                    "profile": state.get("profile"),
                    "status": state.get("status"),
                    "round": state.get("round"),
                    "rounds_total": state.get("rounds_total"),
                    "scores": state.get("scores"),
                    "winner": state.get("winner"),
                    "started_at": state.get("started_at"),
                    "finished_at": state.get("finished_at"),
                    "events_count": state.get("events_count"),
                }
            )
        records.sort(key=lambda r: r.get("started_at") or 0, reverse=True)
        return records

    def get_match_state(self, match_id: str) -> dict[str, Any] | None:
        self._validate_match_id(match_id)
        if self.current is not None and self.current.match_id == match_id:
            return self.current.snapshot()
        path = self.runtime_dir / "matches" / match_id / "state.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def get_events(self, match_id: str, *, after_seq: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        self._validate_match_id(match_id)
        if self.current is not None and self.current.match_id == match_id:
            return self.current.events.get(after_seq=after_seq, limit=limit)
        return read_events(self.runtime_dir / "matches" / match_id, after_seq=after_seq, limit=limit)

    async def shutdown(self) -> None:
        if self.current is not None and self.task is not None and not self.task.done():
            self.current.request_stop()
        if self.task is not None and not self.task.done():
            self.task.cancel()
        if self.task is not None:
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass

    async def wait_finished(self) -> None:
        if self.task is not None:
            await self.task

    @staticmethod
    def _validate_match_id(match_id: str) -> None:
        if not match_id or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in match_id):
            raise ValueError("invalid match id")
