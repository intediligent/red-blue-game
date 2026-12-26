import time
from pathlib import Path

from redblue.agents.llm import LLMError, LLMReply
from redblue.agents.session import AgentSession
from redblue.events import EventStore
from redblue.models import AgentStats


class RetryClient:
    model = "fake-model"
    timeout = 5.0
    max_tokens = 16384

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    async def chat(self, messages, *, tools=None, timeout=None, **kwargs):
        self.calls.append({"messages": list(messages), "kwargs": dict(kwargs)})
        outcome = self.script.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def make_session(tmp_path: Path, client, **kwargs):
    store = EventStore("retry-test", tmp_path)
    stats = AgentStats()
    session = AgentSession(
        role="red",
        client=client,
        system_prompt="You are RED.",
        tools=[],
        event_store=store,
        stats=stats,
        transcript_path=tmp_path / "red.jsonl",
        retry_backoff_seconds=0.001,
        **kwargs,
    )
    return session, store, stats


def stop_reply():
    return LLMReply(
        message={"role": "assistant", "content": "done"},
        finish_reason="stop",
        usage={"prompt_tokens": 10, "completion_tokens": 2},
        raw_usage={},
    )


def length_reply():
    return LLMReply(
        message={"role": "assistant", "content": ""},
        finish_reason="length",
        usage={"prompt_tokens": 10, "completion_tokens": 16384},
        raw_usage={},
    )


async def test_retryable_model_error_is_retried_without_ending_round(tmp_path: Path):
    client = RetryClient([LLMError("model request timed out after 60.0s"), stop_reply()])
    session, store, stats = make_session(tmp_path, client)
    await session.run_round(1, "start", deadline=time.monotonic() + 5, can_continue=lambda: True)
    assert len(client.calls) == 2
    assert stats.model_retries == 1
    assert stats.status == "idle"
    types = [e["type"] for e in store.events]
    assert types.count("agent.model_retry") == 1
    assert types.count("agent.model_error") == 0


async def test_non_retryable_model_error_ends_as_error(tmp_path: Path):
    client = RetryClient([LLMError("model HTTP 401: invalid key", retryable=False)])
    session, store, stats = make_session(tmp_path, client)
    await session.run_round(1, "start", deadline=time.monotonic() + 5, can_continue=lambda: True)
    assert len(client.calls) == 1
    assert stats.status == "error"
    assert "401" in (stats.last_error or "")
    assert any(e["type"] == "agent.model_error" for e in store.events)


async def test_repeated_length_output_escalates_budget_and_reasoning_effort(tmp_path: Path):
    client = RetryClient([length_reply(), length_reply(), stop_reply()])
    session, store, stats = make_session(tmp_path, client)
    await session.run_round(1, "start", deadline=time.monotonic() + 5, can_continue=lambda: True)
    assert len(client.calls) == 3
    assert "max_tokens" not in client.calls[0]["kwargs"]
    assert "max_tokens" not in client.calls[1]["kwargs"]
    assert client.calls[2]["kwargs"]["max_tokens"] == 32768
    assert client.calls[2]["kwargs"]["reasoning_effort"] == "low"
    assert stats.status == "idle"
    assert sum(1 for e in store.events if e["type"] == "agent.model_length") == 2
