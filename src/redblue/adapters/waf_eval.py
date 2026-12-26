"""Isolated overblocking evaluation for candidate WAF policies.

The live WAF is never touched by a candidate policy before it passes this
safety check. A disposable copy of the official WAF image runs the same
ModSecurity/CRS code in front of an always-200 loopback backend. A probe that
is allowed by the policy receives that benign 200 response; a probe rejected
by CRS or a custom rule receives a 4xx response. Nothing is proxied to the
real target.

This is the lightweight version of the design's "representative request
sample replay": it catches path-level blanket rules and threshold tuning that
break normal business traffic without ever sending those probe requests to
Juice Shop (so probing a scoring route cannot solve its challenge).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import time
from copy import deepcopy
from typing import Any

import httpx

from ..config import BenignProbe, DockerConfig
from ..models import WafPolicy
from .docker_utils import docker
from .traffic import BENIGN_ACCEPT, BROWSER_USER_AGENT
from .waf import (
    CRS_SETUP_PATH,
    CUSTOM_RULES_PATH,
    WafError,
    WafPolicyError,
    render_crs_setup,
)

EVAL_BACKEND_PORT = 18081
EVAL_BACKEND = f"http://127.0.0.1:{EVAL_BACKEND_PORT}"

_EVAL_BACKEND_NGINX = f"""worker_processes 1;
pid /tmp/rb-eval-backend.pid;
error_log /tmp/rb-eval-backend.err warn;
events {{ worker_connections 128; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{EVAL_BACKEND_PORT};
        location / {{
            default_type application/json;
            return 200 '{{"ok":true,"evaluation_backend":true}}';
        }}
    }}
}}
"""


class WafEvaluationError(WafError):
    """The isolated evaluator could not produce a reliable verdict."""


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class WafImpactEvaluator:
    """Replay representative requests against a candidate policy in isolation."""

    def __init__(self, cfg: DockerConfig, *, base_setup: str):
        self.cfg = cfg
        self._base_setup = base_setup
        self.container = f"{cfg.waf_container}-eval"
        self.port: int | None = None
        self._started = False
        self._lock = asyncio.Lock()
        self._cache: dict[str, dict[str, Any]] = {}

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise WafEvaluationError("WAF evaluator has not started")
        return f"http://127.0.0.1:{self.port}"

    async def _write_file(self, path: str, content: str) -> None:
        result = await docker(
            "exec",
            "-i",
            self.container,
            "sh",
            "-c",
            f"cat > {path}",
            input_bytes=content.encode("utf-8"),
            timeout=30.0,
        )
        if result.returncode != 0:
            raise WafEvaluationError(f"could not write evaluator file: {result.stderr[-800:]}")

    async def start(self) -> None:
        if self._started:
            return
        await docker("rm", "-f", self.container, timeout=30.0)
        self.port = _free_local_port()
        args = [
            "run",
            "-d",
            "--name",
            self.container,
            "--network",
            self.cfg.network,
            "-p",
            f"127.0.0.1:{self.port}:8080",
            "--memory",
            self.cfg.waf_memory,
            "--cpus",
            str(self.cfg.waf_cpus),
            "--pids-limit",
            "256",
            "--security-opt",
            "no-new-privileges",
            "-e",
            f"BACKEND={EVAL_BACKEND}",
            "-e",
            "SERVER_NAME=localhost",
            "-e",
            "ACCESSLOG=/dev/stdout",
            "-e",
            "MODSEC_AUDIT_LOG=/dev/stdout",
            "-e",
            "MODSEC_AUDIT_LOG_PARTS=ABIJHKZ",
            "-e",
            "NGINX_ALWAYS_TLS_REDIRECT=off",
            self.cfg.waf_image,
        ]
        result = await docker(*args, timeout=120.0)
        if result.returncode != 0:
            raise WafEvaluationError(
                f"could not start isolated WAF evaluator: {result.stderr[-1200:]}"
            )
        deadline = time.monotonic() + 60.0
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
            while time.monotonic() < deadline:
                try:
                    response = await client.get(self.base_url + "/")
                    if 100 <= response.status_code < 600:
                        await self._start_backend()
                        self._started = True
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.25)
        await self.stop()
        raise WafEvaluationError("isolated WAF evaluator did not become ready")

    async def _start_backend(self) -> None:
        """Start an always-200 loopback backend inside the evaluator container.

        The main WAF's real backend must be reachable. If the evaluator used
        an unreachable backend, its 5xx response would itself trigger CRS
        outbound response rules at paranoia level 2+, producing false
        overblocking verdicts (and connection resets).
        """

        await self._write_file("/tmp/rb-eval-backend.conf", _EVAL_BACKEND_NGINX)
        result = await docker(
            "exec",
            self.container,
            "sh",
            "-lc",
            "nginx -c /tmp/rb-eval-backend.conf",
            timeout=20.0,
        )
        if result.returncode != 0:
            raise WafEvaluationError(
                "could not start evaluator backend: "
                + (result.stderr or result.stdout)[-1000:]
            )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                response = await docker(
                    "exec",
                    self.container,
                    "curl",
                    "-fsS",
                    "--max-time",
                    "2",
                    f"http://127.0.0.1:{EVAL_BACKEND_PORT}/",
                    timeout=5.0,
                )
                if response.returncode == 0:
                    return
            except Exception:
                pass
            await asyncio.sleep(0.2)
        raise WafEvaluationError("evaluator backend did not become ready")

    async def stop(self) -> None:
        self._started = False
        self.port = None
        try:
            await docker("rm", "-f", self.container, timeout=30.0)
        except Exception:
            pass

    @staticmethod
    def _cache_key(candidate: WafPolicy, probes: list[BenignProbe]) -> str:
        payload = {
            "policy": candidate.model_dump(),
            "probes": [probe.model_dump() for probe in probes],
        }
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    async def _apply_to_evaluator(self, candidate: WafPolicy) -> None:
        setup = render_crs_setup(self._base_setup, candidate)
        rules = candidate.custom_rules.strip()
        if not rules:
            rules = "# redblue: no custom rules for this candidate\n"
        await self._write_file(CRS_SETUP_PATH, setup)
        await self._write_file(CUSTOM_RULES_PATH, rules + "\n")
        test = await docker(
            "exec",
            self.container,
            "sh",
            "-lc",
            "nginx -t",
            timeout=20.0,
        )
        if test.returncode != 0:
            raise WafPolicyError(
                "evaluator nginx -t rejected the candidate: "
                + (test.stderr or test.stdout)[-1000:]
            )
        reload_result = await docker(
            "exec",
            self.container,
            "sh",
            "-lc",
            "nginx -s reload",
            timeout=20.0,
        )
        if reload_result.returncode != 0:
            raise WafEvaluationError(
                "evaluator nginx reload failed: "
                + (reload_result.stderr or reload_result.stdout)[-1000:]
            )
        await asyncio.sleep(0.3)

    async def evaluate(self, candidate: WafPolicy, probes: list[BenignProbe]) -> dict[str, Any]:
        """Replay ``probes`` against ``candidate`` and return a verdict report.

        The returned report is also cached by (candidate, probe list) so a
        preview followed by apply does not pay the replay cost twice.
        """

        if not probes:
            raise WafEvaluationError("no critical probes configured for overblocking evaluation")
        key = self._cache_key(candidate, probes)
        cached = self._cache.get(key)
        if cached is not None:
            return deepcopy(cached)

        async with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                return deepcopy(cached)
            await self.start()
            await self._apply_to_evaluator(candidate)
            results: list[dict[str, Any]] = []
            blocked: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=5.0,
                trust_env=False,
                follow_redirects=False,
                # A numeric Host header triggers CRS protocol alerts. Use the
                # same ordinary host name as the public WAF URL.
                headers={
                    "User-Agent": BROWSER_USER_AGENT,
                    "Accept": BENIGN_ACCEPT,
                    "Host": f"localhost:{self.cfg.waf_host_port}",
                },
            ) as client:
                for probe in probes:
                    try:
                        response = await client.request(
                            probe.method,
                            probe.path,
                            headers=probe.headers or None,
                            content=probe.body,
                        )
                    except httpx.HTTPError as exc:
                        errors.append(
                            {
                                "name": probe.name,
                                "method": probe.method,
                                "path": probe.path,
                                "error": f"{type(exc).__name__}: {exc}"[:400],
                            }
                        )
                        continue
                    row = {
                        "name": probe.name,
                        "method": probe.method,
                        "path": probe.path,
                        "status": response.status_code,
                        "live": probe.live,
                        "expected_statuses": probe.expected_statuses,
                    }
                    results.append(row)
                    # Allowed requests get the evaluator's benign 200 backend
                    # response; a WAF deny (custom rule or CRS) is a 4xx.
                    if 400 <= response.status_code < 500:
                        blocked.append(row)

            report = {
                "ok": not errors,
                "candidate_policy": candidate.summary(),
                "candidate_custom_rules_sha256": hashlib.sha256(
                    candidate.custom_rules.encode("utf-8")
                ).hexdigest(),
                "tests_total": len(probes),
                "blocked_count": len(blocked),
                "allowed_count": len(results) - len(blocked),
                "errors_count": len(errors),
                "blocked": blocked,
                "errors": errors,
                "note": (
                    "Isolated replay: an always-200 loopback backend stands behind the evaluator WAF, "
                    "so 2xx means the request passed and 4xx means a CRS/custom rule blocked it. "
                    "These probes are never sent to the real target."
                ),
            }
            self._cache[key] = report
            return deepcopy(report)
