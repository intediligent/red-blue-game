import json
import time
from pathlib import Path

from redblue.agents.llm import LLMReply
from redblue.agents.session import AgentSession, Tool
from redblue.events import EventStore
from redblue.models import AgentStats


class FakeClient:
    model = "fake-model"
    timeout = 5.0

    def __init__(self):
        self.calls = []

    async def chat(self, messages, *, tools=None, timeout=None):
        self.calls.append(messages)
        # First turn: ask for the captured flag. Second: submit it. Third: finish.
        if len(messages) == 2:
            calls = [{"id": "c1", "type": "function", "function": {"name": "get_captured_flags", "arguments": "{}"}}]
        elif len(messages) == 4:
            flag = "a" * 40
            calls = [{"id": "c2", "type": "function", "function": {"name": "submit_flag", "arguments": json.dumps({"flag": flag})}}]
        else:
            calls = [{"id": "c3", "type": "function", "function": {"name": "finish_round", "arguments": json.dumps({"summary": "done"})}}]
        return LLMReply(
            message={"role": "assistant", "content": "", "tool_calls": calls},
            finish_reason="tool_calls",
            usage={"prompt_tokens": 10, "completion_tokens": 5},
            raw_usage={},
        )


async def test_session_keeps_real_tool_value_for_model_but_redacts_logs(tmp_path: Path):
    store = EventStore("s", tmp_path)
    flag = "a" * 40

    async def get_flags(wait_seconds: float = 1.0):
        return {"ok": True, "flags": [{"flag": flag, "weight": 25}]}

    async def submit_flag(flag: str = ""):
        return {"ok": flag == "a" * 40, "accepted": flag == "a" * 40}

    async def finished(summary: str = ""):
        return {"ok": True}

    tools = [
        Tool("get_captured_flags", "get", {"type": "object", "properties": {}, "additionalProperties": False}, get_flags),
        Tool("submit_flag", "submit", {"type": "object", "properties": {"flag": {"type": "string"}}, "required": ["flag"], "additionalProperties": False}, submit_flag),
        Tool("finish_round", "finish", {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"], "additionalProperties": False}, finished),
    ]
    client = FakeClient()
    stats = AgentStats()
    session = AgentSession(
        role="red",
        client=client,
        system_prompt="You are RED.",
        tools=tools,
        event_store=store,
        stats=stats,
        transcript_path=tmp_path / "red.jsonl",
    )
    await session.run_round(1, "start", deadline=time.monotonic() + 5, can_continue=lambda: True)
    # The tool message sent to the model has the real flag.
    tool_messages = [m for m in session.history if m.get("role") == "tool"]
    assert any("a" * 40 in m["content"] for m in tool_messages)
    # No shared event carries the raw flag.
    for event in store.events:
        assert "a" * 40 not in json.dumps(event)
    # Call logging used a redacted preview.
    for event in store.events:
        if event["type"] == "agent.tool_call":
            assert "a" * 40 not in event["payload"].get("arguments", "")
    # The sequence ends with an assistant tool_call and its tool response.
    assert session.history[-1]["role"] == "tool"
    assert stats.turns == 3
