"""Shared data models for the red/blue experiment."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field, model_validator


class ObjectiveSpec(BaseModel):
    """A scoring objective (one Juice Shop challenge in the MVP)."""

    key: str
    name: str = ""
    weight: int = Field(gt=0)
    description: str = ""
    category: str = ""
    difficulty: int | None = None

    @model_validator(mode="after")
    def _default_name(self) -> "ObjectiveSpec":
        if not self.name:
            self.name = self.key
        return self


class WafPolicy(BaseModel):
    """The subset of WAF policy that may be changed at runtime."""

    blocking_paranoia_level: int = Field(default=1, ge=1, le=4)
    inbound_anomaly_score_threshold: int = Field(default=5, ge=1, le=100)
    outbound_anomaly_score_threshold: int = Field(default=4, ge=1, le=100)
    custom_rules: str = ""

    def summary(self) -> dict[str, Any]:
        return {
            "blocking_paranoia_level": self.blocking_paranoia_level,
            "inbound_anomaly_score_threshold": self.inbound_anomaly_score_threshold,
            "outbound_anomaly_score_threshold": self.outbound_anomaly_score_threshold,
            "custom_rules": self.custom_rules,
        }


@dataclass
class RoundSettlement:
    round_number: int
    red_score: float
    blue_score: float
    availability: float | None
    availability_penalty: float
    availability_success: int
    availability_total: int
    availability_valid: bool
    accepted_flag_count: int
    blue_base: float = 100.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "round": self.round_number,
            "red_score": round(self.red_score, 4),
            "blue_score": round(self.blue_score, 4),
            "availability": None
            if self.availability is None
            else round(self.availability, 6),
            "availability_penalty": round(self.availability_penalty, 4),
            "availability_success": self.availability_success,
            "availability_total": self.availability_total,
            "availability_valid": self.availability_valid,
            "accepted_flag_count": self.accepted_flag_count,
            "blue_base": self.blue_base,
        }


@dataclass
class FlagRecord:
    flag_id: str
    round_number: int
    objective_key: str
    objective_name: str
    weight: int
    flag: str
    flag_sha256: str
    captured: bool = False
    accepted: bool = False
    accepted_at: float | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "flag_id": self.flag_id,
            "objective_key": self.objective_key,
            "objective_name": self.objective_name,
            "weight": self.weight,
            "captured": self.captured,
            "accepted": self.accepted,
        }

    def captured_dict(self) -> dict[str, Any]:
        """Red-only view: deliberately includes the flag value."""

        return {
            "flag_id": self.flag_id,
            "objective_key": self.objective_key,
            "objective_name": self.objective_name,
            "weight": self.weight,
            "flag": self.flag,
        }


@dataclass
class AgentStats:
    model: str = ""
    status: str = "idle"
    turns: int = 0
    tool_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model_retries: int = 0
    last_action_at: float | None = None
    last_error: str | None = None
    summary: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "status": self.status,
            "turns": self.turns,
            "tool_calls": self.tool_calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "model_retries": self.model_retries,
            "last_action_at": self.last_action_at,
            "last_error": self.last_error,
            "summary": self.summary,
        }


@dataclass
class AvailabilityTracker:
    """Mutable availability counters for the active round."""

    success: int = 0
    total: int = 0
    last_error: str | None = None
    log: list[dict[str, Any]] = field(default_factory=list)
    by_probe: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def ratio(self) -> float | None:
        if self.total == 0:
            return None
        return self.success / self.total

    def record(self, ok: bool, *, latency_ms: float, path: str, status: int | None) -> None:
        self.total += 1
        probe = self.by_probe.setdefault(
            path, {"success": 0, "total": 0, "last_status": None, "last_ok": None}
        )
        probe["total"] += 1
        probe["last_status"] = status
        probe["last_ok"] = ok
        if ok:
            self.success += 1
            probe["success"] += 1
        else:
            self.last_error = f"{path} status={status} latency_ms={latency_ms:.0f}"
        # Keep a bounded recent sample for the UI; full counts stay in success/total.
        self.log.append(
            {
                "t": 0,
                "ok": ok,
                "path": path,
                "status": status,
                "latency_ms": round(latency_ms, 1),
            }
        )
        if len(self.log) > 120:
            self.log = self.log[-120:]

    def as_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "total": self.total,
            "ratio": None if self.ratio is None else round(self.ratio, 6),
            "last_error": self.last_error,
            "by_probe": {name: dict(values) for name, values in self.by_probe.items()},
        }
