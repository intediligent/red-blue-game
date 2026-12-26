"""Legitimate business traffic used to measure availability.

The MVP uses a small built-in async generator so that the platform has one
fewer moving part. Its interface is deliberately isolated so Locust can be
adopted later without changing scoring or the orchestrator.
"""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any

import httpx

from ..config import BenignConfig, BenignProbe
from ..models import AvailabilityTracker


BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
BENIGN_ACCEPT = "text/html,application/json;q=0.9,*/*;q=0.8"


class BenignTrafficGenerator:
    def __init__(self, cfg: BenignConfig, base_url: str):
        self.cfg = cfg
        self.base_url = base_url.rstrip("/")
        self._client: httpx.AsyncClient | None = None
        self._stop = asyncio.Event()
        self._tasks: list[asyncio.Task] = []
        self.tracker = AvailabilityTracker()
        self.round_number: int | None = None
        self._active = False

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=httpx.Timeout(self.cfg.request_timeout_seconds),
                follow_redirects=False,
                trust_env=False,
                headers={
                    # Keep requests in the ordinary browser-like space. The
                    # attacker uses the same WAF entry point and the same
                    # source address, so IP blocking is not a trivial win.
                    "User-Agent": BROWSER_USER_AGENT,
                    "Accept": BENIGN_ACCEPT,
                },
            )

    async def close(self) -> None:
        await self.end_round()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def begin_round(self, round_number: int) -> None:
        if self._active:
            raise RuntimeError("traffic round already active")
        self.round_number = round_number
        self.tracker = AvailabilityTracker()
        self._stop = asyncio.Event()
        self._active = True
        self._tasks = []

    async def start_workers(self) -> None:
        if not self._active:
            raise RuntimeError("begin_round() must be called first")
        await self.start()
        for i in range(self.cfg.users):
            self._tasks.append(asyncio.create_task(self._worker(i), name=f"benign-{i}"))

    async def _worker(self, worker_id: int) -> None:
        assert self._client is not None
        rng = random.Random(0xBEEF + worker_id)
        probes = [p for p in self.cfg.effective_probes if p.live] or [
            BenignProbe(name="GET /", path="/")
        ]
        weights = [p.weight for p in probes]
        while not self._stop.is_set():
            probe: BenignProbe = rng.choices(probes, weights=weights, k=1)[0]
            start = time.perf_counter()
            ok = False
            status: int | None = None
            try:
                response = await self._client.request(
                    probe.method,
                    probe.path,
                    headers=probe.headers or None,
                    content=probe.body,
                )
                status = response.status_code
                latency = time.perf_counter() - start
                ok = (
                    response.status_code in probe.expected_statuses
                    and latency <= self.cfg.max_latency_seconds
                )
            except (httpx.HTTPError, asyncio.TimeoutError, OSError):
                latency = time.perf_counter() - start
            self.tracker.record(
                ok,
                latency_ms=latency * 1000.0,
                path=probe.name,
                status=status,
            )
            jitter = rng.uniform(0.75, 1.25)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.cfg.think_seconds * jitter)
            except asyncio.TimeoutError:
                pass

    async def end_round(self) -> AvailabilityTracker:
        if not self._active:
            return self.tracker
        self._stop.set()
        tasks = list(self._tasks)
        self._tasks = []
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._active = False
        return self.tracker

    def snapshot(self) -> dict[str, Any]:
        return {
            "round": self.round_number,
            "active": self._active,
            **self.tracker.as_dict(),
            "target": self.base_url,
        }
