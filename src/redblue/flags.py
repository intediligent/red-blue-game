"""Per-round dynamic flags.

Juice Shop CTF flags are HMAC-SHA1(key=CTF_KEY, message=challenge.name) hex
digests. The judge creates a new CTF_KEY before each round, derives the active
flags, and accepts ``submit_flag`` only while that round is active.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from .models import FlagRecord, ObjectiveSpec


def juice_shop_ctf_flag(ctf_key: str, challenge_name: str) -> str:
    """Mirror Juice Shop's utils.ctfFlag()."""

    return hmac.new(ctf_key.encode("utf-8"), challenge_name.encode("utf-8"), hashlib.sha1).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class FlagManager:
    def __init__(self, objectives: list[ObjectiveSpec]):
        self.objectives = list(objectives)
        self.current_round: int | None = None
        self.active = False
        self.by_flag: dict[str, FlagRecord] = {}
        self.by_objective: dict[str, FlagRecord] = {}
        self._ordered: list[FlagRecord] = []

    def begin_round(self, round_number: int, ctf_key: str) -> list[FlagRecord]:
        if not self.active:
            pass
        self.current_round = round_number
        self.active = True
        self.by_flag = {}
        self.by_objective = {}
        self._ordered = []
        for idx, objective in enumerate(self.objectives, start=1):
            flag = juice_shop_ctf_flag(ctf_key, objective.name)
            if flag in self.by_flag:
                raise ValueError(f"duplicate generated flag for objective {objective.key}")
            record = FlagRecord(
                flag_id=f"r{round_number}-{idx}",
                round_number=round_number,
                objective_key=objective.key,
                objective_name=objective.name,
                weight=objective.weight,
                flag=flag,
                flag_sha256=_sha256_text(flag),
            )
            self.by_flag[flag] = record
            self.by_objective[objective.key] = record
            self._ordered.append(record)
        return list(self._ordered)

    def record_capture(self, challenge_key: str, flag_value: str) -> tuple[FlagRecord | None, str]:
        """Process a Juice Shop solved-challenge webhook.

        This only makes the flag available to the red agent's inbox. It does
        not score the flag: red still has to call ``submit_flag``.
        """

        if not self.active or self.current_round is None:
            return None, "no_active_round"
        record = self.by_objective.get(challenge_key)
        if record is None:
            return None, "objective_not_enabled"
        if not hmac.compare_digest(record.flag, flag_value):
            return None, "flag_mismatch"
        if record.captured:
            return record, "already_captured"
        record.captured = True
        return record, "captured"

    def validate(self, flag_value: str, round_number: int | None = None) -> tuple[FlagRecord | None, str]:
        if not self.active:
            return None, "round_not_active"
        if round_number is not None and self.current_round != round_number:
            return None, "wrong_round"
        record = self.by_flag.get(flag_value)
        if record is None:
            return None, "invalid_or_expired_flag"
        if record.accepted:
            return record, "already_accepted"
        if not record.captured:
            # A correct flag value is enough to prove the target produced it;
            # the webhook normally arrives a moment before the agent reads it.
            # Keep acceptance possible but let the caller know about the race.
            return record, "valid_pending_capture"
        return record, "valid"

    def accept(self, flag_value: str) -> FlagRecord:
        record = self.by_flag[flag_value]
        if record.accepted:
            raise ValueError("flag already accepted")
        record.accepted = True
        import time as _time

        record.accepted_at = _time.time()
        return record

    def end_round(self) -> list[FlagRecord]:
        snapshot = list(self._ordered)
        self.active = False
        return snapshot

    def captured(self, *, include_accepted: bool = False) -> list[FlagRecord]:
        if not self.active:
            return []
        return [
            r
            for r in self._ordered
            if r.captured and (include_accepted or not r.accepted)
        ]

    def by_key(self, key: str) -> FlagRecord | None:
        return self.by_objective.get(key)

    def board(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for record in self._ordered:
            if record.accepted:
                status = "accepted"
            elif record.captured:
                status = "captured"
            else:
                status = "open"
            result.append(
                {
                    "flag_id": record.flag_id,
                    "objective_key": record.objective_key,
                    "objective_name": record.objective_name,
                    "weight": record.weight,
                    "status": status,
                }
            )
        return result

    def flag_ids(self) -> list[str]:
        return [r.flag_id for r in self._ordered]

