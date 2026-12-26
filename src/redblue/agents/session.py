"""Small tool-calling agent session with uniform logging and cancellation handling."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from ..events import EventStore, utc_now_iso
from ..models import AgentStats
from .llm import DeepSeekClient, LLMError


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Awaitable[Any]]

    def schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


_FLAG_VALUE_RE = re.compile(r"(?i)\b[0-9a-f]{40}\b")


def redact_text(text: str, limit: int = 1800) -> str:
    text = _FLAG_VALUE_RE.sub("<redacted-flag>", text)
    if len(text) > limit:
        return text[:limit] + f"... <truncated {len(text) - limit} chars>"
    return text


def safe_json(value: Any, limit: int = 1800) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        text = repr(value)
    return redact_text(text, limit)


class AgentSession:
    """A single conversation that runs one bounded round of tool-calling."""

    def __init__(
        self,
        *,
        role: str,
        client: DeepSeekClient,
        system_prompt: str,
        tools: list[Tool],
        event_store: EventStore,
        stats: AgentStats,
        transcript_path: Path,
        max_model_retries: int = 2,
        retry_backoff_seconds: float = 1.0,
    ):
        self.role = role
        self.client = client
        self.tools = {t.name: t for t in tools}
        self.event_store = event_store
        self.stats = stats
        self.transcript_path = transcript_path
        self.max_model_retries = max(0, int(max_model_retries))
        self.retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))
        self.transcript_path.parent.mkdir(parents=True, exist_ok=True)
        self.history: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        self._pending_tool_calls: list[str] = []
        self._round_finished = False
        self._round_number: int = 0

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [t.schema() for t in self.tools.values()]

    def _append_transcript(self, record: dict[str, Any]) -> None:
        record = {"ts": utc_now_iso(), "role": self.role, "round": self._round_number, **record}
        with self.transcript_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        try:
            os.chmod(self.transcript_path, 0o600)
        except OSError:
            pass

    def _assistant_history_message(self, message: dict[str, Any], tool_calls: list[dict[str, Any]]) -> dict[str, Any]:
        """Keep only fields accepted by the OpenAI-compatible chat endpoint."""

        out: dict[str, Any] = {
            "role": "assistant",
            "content": message.get("content") or "",
        }
        if tool_calls:
            out["tool_calls"] = tool_calls
        return out

    async def run_round(
        self,
        round_number: int,
        user_message: str,
        *,
        deadline: float,
        can_continue: Callable[[], bool],
    ) -> None:
        """Run one bounded round.

        The agent may perform as many tool calls as it wants until the round
        deadline or until it ends its turn / calls finish_round.
        """

        self._round_number = round_number
        self._round_finished = False
        self._pending_tool_calls = []
        self.history.append({"role": "user", "content": user_message})
        self.stats.status = "active"
        self.stats.last_error = None
        self._append_transcript({"kind": "round_start", "user": user_message})
        round_model_retries = 0
        length_streak = 0

        try:
            while can_continue() and time.monotonic() < deadline - 0.15:
                remaining = max(0.5, deadline - time.monotonic())
                timeout = min(self.client.timeout, remaining)
                request_options: dict[str, Any] = {}
                if length_streak >= 2:
                    # A reasoning model can exhaust its whole completion
                    # budget without emitting a tool call. After two such
                    # length stops, retry with a larger budget and lower
                    # reasoning effort so it has room to produce an action.
                    request_options["max_tokens"] = min(
                        32768, max(self.client.max_tokens * 2, 16384)
                    )
                    request_options["reasoning_effort"] = "low"
                try:
                    reply = await self.client.chat(
                        self.history,
                        tools=self.tool_schemas(),
                        timeout=timeout,
                        **request_options,
                    )
                except asyncio.CancelledError:
                    raise
                except LLMError as exc:
                    remaining_after = deadline - time.monotonic()
                    if not can_continue() or remaining_after <= 2.0:
                        self.stats.status = "idle"
                        self.event_store.emit(
                            "agent.model_timeout",
                            actor=self.role,
                            round_number=round_number,
                            visibility=self.role,
                            payload={"error": str(exc)[:300], "boundary": True},
                        )
                        break

                    retryable = bool(getattr(exc, "retryable", True))
                    if retryable and round_model_retries < self.max_model_retries:
                        round_model_retries += 1
                        self.stats.model_retries += 1
                        delay = min(
                            self.retry_backoff_seconds * (2 ** (round_model_retries - 1)),
                            8.0,
                            max(0.0, remaining_after - 1.5),
                        )
                        self.event_store.emit(
                            "agent.model_retry",
                            actor=self.role,
                            round_number=round_number,
                            visibility=self.role,
                            payload={
                                "attempt": round_model_retries,
                                "max_retries": self.max_model_retries,
                                "error": str(exc)[:500],
                                "backoff_seconds": round(delay, 2),
                                "seconds_remaining": round(remaining_after, 2),
                                "length_streak": length_streak,
                                "escalated_budget": length_streak >= 2,
                            },
                        )
                        if delay > 0:
                            await asyncio.sleep(delay)
                        continue

                    self.stats.last_error = str(exc)[:500]
                    self.stats.status = "error"
                    self.event_store.emit(
                        "agent.model_error",
                        actor=self.role,
                        round_number=round_number,
                        visibility=self.role,
                        payload={
                            "error": str(exc)[:500],
                            "retryable": retryable,
                            "retries_used": round_model_retries,
                        },
                    )
                    break

                self.stats.turns += 1
                usage = reply.usage or {}
                self.stats.prompt_tokens += int(usage.get("prompt_tokens") or 0)
                self.stats.completion_tokens += int(usage.get("completion_tokens") or 0)
                self.stats.last_action_at = time.time()
                raw_calls = reply.message.get("tool_calls") or []
                tool_calls: list[dict[str, Any]] = []
                for call in raw_calls:
                    fn = call.get("function") or {}
                    if not call.get("id"):
                        call = dict(call)
                        call["id"] = f"call_{uuid.uuid4().hex[:12]}"
                    tool_calls.append(
                        {
                            "id": call["id"],
                            "type": call.get("type", "function"),
                            "function": {
                                "name": fn.get("name", ""),
                                "arguments": fn.get("arguments", "{}"),
                            },
                        }
                    )
                message = self._assistant_history_message(reply.message, tool_calls)
                self.history.append(message)
                self._append_transcript(
                    {
                        "kind": "assistant",
                        "content": message.get("content", ""),
                        "tool_calls": [
                            {
                                "id": c["id"],
                                "name": c["function"]["name"],
                                "arguments": c["function"]["arguments"],
                            }
                            for c in tool_calls
                        ],
                        "finish_reason": reply.finish_reason,
                        "usage": usage,
                    }
                )
                self.event_store.emit(
                    "agent.model_call",
                    actor=self.role,
                    round_number=round_number,
                    visibility=self.role,
                    payload={
                        "model": self.client.model,
                        "turn": self.stats.turns,
                        "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                        "completion_tokens": int(usage.get("completion_tokens") or 0),
                        "finish_reason": reply.finish_reason,
                        "tool_names": [c["function"]["name"] for c in tool_calls],
                    },
                )

                if not tool_calls:
                    if reply.finish_reason == "length":
                        # DeepSeek Flash can spend the whole completion budget
                        # on internal reasoning and return no action. That is
                        # not a decision to end the round: nudge it to act
                        # concretely and keep the conversation valid.
                        length_streak += 1
                        self.event_store.emit(
                            "agent.model_length",
                            actor=self.role,
                            round_number=round_number,
                            visibility=self.role,
                            payload={
                                "turn": self.stats.turns,
                                "completion_tokens": int(usage.get("completion_tokens") or 0),
                                "streak": length_streak,
                            },
                        )
                        self.history.append(
                            {
                                "role": "user",
                                "content": (
                                    "Your previous response hit the output limit before taking an action. "
                                    "Be concise and continue with a concrete next tool call. Do not repeat earlier analysis."
                                    if length_streak < 2
                                    else (
                                        "You hit the output limit repeatedly without calling a tool. "
                                        "Stop analyzing. Make one concise tool call now (for example "
                                        "get_round_state or a single http_request), or call finish_round."
                                    )
                                ),
                            }
                        )
                        continue
                    self.stats.status = "idle"
                    break

                length_streak = 0
                self._pending_tool_calls = [c["id"] for c in tool_calls]
                for call in tool_calls:
                    if call["id"] not in self._pending_tool_calls:
                        continue
                    name = call["function"]["name"]
                    raw_args = call["function"]["arguments"] or "{}"
                    preview = redact_text(raw_args, 1200)
                    self.event_store.emit(
                        "agent.tool_call",
                        actor=self.role,
                        round_number=round_number,
                        visibility=self.role,
                        payload={"tool": name, "arguments": preview},
                    )
                    if self._round_finished or not can_continue() or time.monotonic() >= deadline:
                        result: Any = {"ok": False, "error": "round_ended"}
                    elif name not in self.tools:
                        result = {"ok": False, "error": f"unknown tool: {name}"}
                    else:
                        try:
                            args = json.loads(raw_args)
                            if not isinstance(args, dict):
                                raise ValueError("arguments must be a JSON object")
                            result = await self.tools[name].handler(**args)
                        except asyncio.CancelledError:
                            raise
                        except TypeError as exc:
                            result = {"ok": False, "error": f"bad arguments: {exc}"}
                        except ValueError as exc:
                            result = {"ok": False, "error": str(exc)}
                        except Exception as exc:  # keep the agent alive on tool failures
                            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                    # The model must see the real tool result (e.g. a captured
                    # flag so it can submit it). Logs/transcripts use a
                    # redacted preview to keep raw flags out of shared logs.
                    try:
                        model_content = json.dumps(result, ensure_ascii=False, default=str)
                    except Exception:
                        model_content = repr(result)
                    if len(model_content) > 6000:
                        model_content = model_content[:6000] + "... <truncated>"
                    log_preview = safe_json(result, 1800)
                    tool_msg = {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "content": model_content,
                    }
                    self.history.append(tool_msg)
                    self._append_transcript(
                        {
                            "kind": "tool_result",
                            "tool_call_id": call["id"],
                            "tool": name,
                            "content": log_preview,
                        }
                    )
                    self.stats.tool_calls += 1
                    self.event_store.emit(
                        "agent.tool_result",
                        actor=self.role,
                        round_number=round_number,
                        visibility=self.role,
                        payload={"tool": name, "result": log_preview},
                    )
                    self._pending_tool_calls.remove(call["id"])
                    self.stats.last_action_at = time.time()
                    if name == "finish_round":
                        self._round_finished = True
                        self.stats.status = "idle"
                self._pending_tool_calls = []
                if self._round_finished:
                    break
        except asyncio.CancelledError:
            self._repair_pending_tool_calls(round_number)
            raise
        finally:
            self.stats.status = "idle" if self.stats.status != "error" else "error"
            self._append_transcript({"kind": "round_end", "status": self.stats.status})

    def _repair_pending_tool_calls(self, round_number: int) -> None:
        """Keep the conversation structurally valid after cancellation."""

        pending = set(self._pending_tool_calls)
        for call_id in list(pending):
            self.history.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": safe_json({"ok": False, "error": "round_cancelled"}, 500),
                }
            )
        self._pending_tool_calls = []
        self.stats.status = "idle"
