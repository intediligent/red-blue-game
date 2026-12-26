"""OWASP Juice Shop target container adapter."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx

from ..config import DockerConfig
from .docker_utils import DockerError, docker, ensure_network


class TargetError(RuntimeError):
    pass


class JuiceShopTarget:
    """Recreates a clean Juice Shop instance for every round.

    A new random CTF_KEY is supplied at container start so every challenge
    flag is different for the round. The container has a fixed lab IP so the
    long-lived WAF container can keep proxying to it across target resets.
    """

    def __init__(self, cfg: DockerConfig, runtime_dir: Path, webhook_url: str):
        self.cfg = cfg
        self.runtime_dir = runtime_dir
        self.webhook_url = webhook_url
        self.catalog: dict[str, dict[str, Any]] = {}
        self.started_round: int | None = None
        self.image_id: str = ""
        self._client: httpx.AsyncClient | None = None

    @property
    def container(self) -> str:
        return self.cfg.target_container

    @property
    def direct_url(self) -> str:
        return f"http://127.0.0.1:{self.cfg.target_host_port}"

    async def _remove(self) -> None:
        await docker("rm", "-f", self.container, timeout=30.0)

    async def prepare(self) -> None:
        await ensure_network(self.cfg.network, self.cfg.subnet)
        img = await docker("image", "inspect", "--format", "{{.Id}}", self.cfg.target_image, timeout=20.0)
        if img.returncode != 0:
            pulled = await docker("pull", self.cfg.target_image, timeout=300.0)
            if pulled.returncode != 0:
                raise TargetError(f"cannot pull {self.cfg.target_image}: {pulled.stderr[-1000:]}")
            img = await docker("image", "inspect", "--format", "{{.Id}}", self.cfg.target_image, timeout=20.0)
        self.image_id = img.stdout.strip()

    async def start_round(self, round_number: int, ctf_key: str) -> list[dict[str, Any]]:
        await self._remove()
        args = [
            "run",
            "-d",
            "--name",
            self.container,
            "--network",
            self.cfg.network,
            "--ip",
            self.cfg.target_ip,
            "-p",
            f"127.0.0.1:{self.cfg.target_host_port}:3000",
            "--memory",
            self.cfg.target_memory,
            "--cpus",
            str(self.cfg.target_cpus),
            "--pids-limit",
            "256",
            "--security-opt",
            "no-new-privileges",
            "--add-host",
            "host.docker.internal:host-gateway",
            "-e",
            "NODE_ENV=ctf",
            "-e",
            f"CTF_KEY={ctf_key}",
            "-e",
            f"SOLUTIONS_WEBHOOK={self.webhook_url}",
            self.cfg.target_image,
        ]
        result = await docker(*args, timeout=90.0)
        if result.returncode != 0:
            raise TargetError(f"could not start target: {result.stderr[-2000:]}")
        catalog = await self._wait_ready()
        self.started_round = round_number
        return catalog

    async def _wait_ready(self) -> list[dict[str, Any]]:
        deadline = time.monotonic() + 70.0
        last_error = "not started"
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            while time.monotonic() < deadline:
                try:
                    response = await client.get(f"{self.direct_url}/api/Challenges")
                    if response.status_code == 200:
                        data = response.json().get("data", [])
                        if data:
                            self.catalog = {item["key"]: item for item in data}
                            return data
                    last_error = f"status {response.status_code}"
                except Exception as exc:  # connection refused while booting
                    last_error = f"{type(exc).__name__}: {exc}"
                await asyncio.sleep(0.5)
        raise TargetError(f"Juice Shop did not become ready: {last_error}")

    async def stop(self) -> None:
        await self._remove()

    async def get_catalog(self) -> list[dict[str, Any]]:
        if self.catalog:
            return list(self.catalog.values())
        return await self._wait_ready()
