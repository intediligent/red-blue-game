"""Minimal OpenAI-compatible DeepSeek client used by both agents."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

import httpx


class LLMError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        status_code: int | None = None,
    ):
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code


@dataclass
class LLMReply:
    message: dict[str, Any]
    finish_reason: str | None
    usage: dict[str, Any]
    raw_usage: dict[str, Any]


class DeepSeekClient:
    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        temperature: float = 0.2,
        max_tokens: int = 4096,
        timeout: float = 90.0,
        reasoning_effort: str | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout),
            trust_env=True,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        timeout: float | None = None,
        max_tokens: int | None = None,
        reasoning_effort: str | None = None,
    ) -> LLMReply:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": int(max_tokens or self.max_tokens),
            "stream": False,
        }
        effort = reasoning_effort or self.reasoning_effort
        if effort:
            payload["reasoning_effort"] = effort
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        request_timeout = float(timeout or self.timeout)
        try:
            response = await self._client.post(
                "/chat/completions",
                json=payload,
                headers={"Authorization": f"Bearer {self._api_key}"},
                timeout=request_timeout,
            )
        except httpx.TimeoutException as exc:
            raise LLMError(
                f"model request timed out after {request_timeout:.1f}s", retryable=True
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMError(
                f"model request error: {type(exc).__name__}: {exc}", retryable=True
            ) from exc
        if response.status_code >= 400:
            detail = response.text[:600].replace("\n", " ")
            status_code = response.status_code
            raise LLMError(
                f"model HTTP {status_code}: {detail}",
                retryable=status_code in {408, 409, 425, 429} or status_code >= 500,
                status_code=status_code,
            )
        try:
            data = response.json()
            choice = data["choices"][0]
            message = choice["message"]
        except Exception as exc:
            raise LLMError(
                f"malformed model response: {response.text[:300]}", retryable=True
            ) from exc
        usage = data.get("usage") or {}
        return LLMReply(
            message=message,
            finish_reason=choice.get("finish_reason"),
            usage=usage,
            raw_usage=usage,
        )
