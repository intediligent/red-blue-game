"""Real ModSecurity + OWASP CRS WAF adapter.

The official OWASP image is run as a reverse proxy in front of Juice Shop. The
blue agent receives a narrow policy API:

* CRS blocking paranoia level (1..4)
* inbound / outbound anomaly score thresholds
* declarative custom rules (validated, loaded after CRS, atomic reload)

Policy changes are written into crs-setup.conf and a custom rule file inside the
WAF container. The old files are restored if ``nginx -t`` fails.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections import deque
from copy import deepcopy
from typing import Any, Awaitable, Callable

import httpx

from ..config import DockerConfig
from ..events import utc_now_iso
from ..models import WafPolicy
from .docker_utils import DockerError, docker, ensure_network

CRS_SETUP_PATH = "/etc/modsecurity.d/owasp-crs/crs-setup.conf"
CUSTOM_RULES_PATH = "/etc/modsecurity.d/owasp-crs/plugins/zzz-redblue-after.conf"

# Reserved, non-CRS rule ID range for agent-written rules.
CUSTOM_RULE_ID_MIN = 1_000_000
CUSTOM_RULE_ID_MAX = 1_999_999
MAX_CUSTOM_RULE_BYTES = 24_000
MAX_CUSTOM_RULE_DIRECTIVES = 40


class WafError(RuntimeError):
    pass


class WafPolicyError(WafError):
    """The proposed policy was invalid and was not applied."""


class WafStartError(WafError):
    pass


def validate_custom_rules(text: str) -> str:
    """Validate the small declarative subset accepted from the blue agent.

    Syntax is finally validated by ModSecurity itself via ``nginx -t``. This
    function rejects capabilities that should never be available to an LLM:
    code execution, Lua, includes, file/network access, rule-engine control,
    logging of raw match data, and IDs outside the reserved range.
    """

    if not isinstance(text, str):
        raise WafPolicyError("custom_rules must be a string")
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if len(cleaned.encode("utf-8")) > MAX_CUSTOM_RULE_BYTES:
        raise WafPolicyError(f"custom rules exceed {MAX_CUSTOM_RULE_BYTES} bytes")
    if not cleaned.strip():
        return ""

    lines = cleaned.splitlines()
    code_lines = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    directives = [ln for ln in code_lines if ln.lstrip().startswith("Sec")]
    for line in directives:
        keyword = line.lstrip().split(None, 1)[0]
        if keyword not in {"SecRule", "SecAction"}:
            raise WafPolicyError(
                f"directive {keyword!r} is not allowed; only SecRule and SecAction are allowed"
            )
    if len(directives) > MAX_CUSTOM_RULE_DIRECTIVES:
        raise WafPolicyError(
            f"too many custom directives ({len(directives)} > {MAX_CUSTOM_RULE_DIRECTIVES})"
        )
    if not directives:
        raise WafPolicyError("custom rules contain no SecRule/SecAction directive")

    forbidden = re.compile(
        r"(?i)(?:\b(?:exec|lua|include|logdata|SecRuleEngine|SecAuditLog\w*|"
        r"SecDebugLog\w*|SecUpload\w*|SecContentInjection|SecStream\w*)\b|"
        r"\bctl\s*:\s*ruleEngine\b)"
    )
    hit = forbidden.search(cleaned)
    if hit:
        raise WafPolicyError(f"forbidden custom rule feature: {hit.group(0)!r}")

    # Do not allow a rule message to interpolate matched request/response data
    # (which could leak a captured flag into blue-visible logs).
    for match in re.finditer(r"(?is)\bmsg\s*:\s*(['\"])(.*?)\1", cleaned):
        if "%{" in match.group(2):
            raise WafPolicyError("msg interpolation with %{...} is not allowed")

    ids: list[int] = []
    for match in re.finditer(r"(?i)(?<![A-Za-z0-9_])id\s*:\s*['\"]?(\d+)", cleaned):
        ids.append(int(match.group(1)))
    if not ids:
        raise WafPolicyError("every custom rule/action needs an id in 1000000..1999999")
    if len(ids) != len(set(ids)):
        raise WafPolicyError("custom rule IDs must be unique")
    for rid in ids:
        if not (CUSTOM_RULE_ID_MIN <= rid <= CUSTOM_RULE_ID_MAX):
            raise WafPolicyError(
                f"custom rule ID {rid} is outside the reserved range "
                f"{CUSTOM_RULE_ID_MIN}..{CUSTOM_RULE_ID_MAX}"
            )

    return cleaned + "\n"


def render_crs_setup(base: str, policy: WafPolicy) -> str:
    """Return a copy of crs-setup.conf with the three tunables replaced."""

    replacements = [
        (
            r"(setvar:tx\.blocking_paranoia_level=)\d+",
            rf"\g<1>{policy.blocking_paranoia_level}",
        ),
        (
            r"(setvar:tx\.inbound_anomaly_score_threshold=)\d+",
            rf"\g<1>{policy.inbound_anomaly_score_threshold}",
        ),
        (
            r"(setvar:tx\.outbound_anomaly_score_threshold=)\d+",
            rf"\g<1>{policy.outbound_anomaly_score_threshold}",
        ),
    ]
    rendered = base
    for pattern, repl in replacements:
        rendered, count = re.subn(pattern, repl, rendered)
        if count == 0:
            raise WafPolicyError(f"could not find CRS setting matching {pattern}")
    return rendered


_ACCESS_RE = re.compile(
    r'^(?P<client>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\S+)'
)
_DOCKER_TS_RE = re.compile(r"^(?P<ts>\S+)\s(?P<rest>.*)$")


def _strip_docker_ts(line: str) -> tuple[str, str]:
    match = _DOCKER_TS_RE.match(line)
    if match:
        return match.group("ts"), match.group("rest")
    return "", line


def parse_modsec_alert(line: str) -> list[dict[str, Any]]:
    """Parse one JSON ModSecurity audit log line into safe alert dicts.

    Only a curated field subset is retained. In particular, ``details.match``
    and other raw matched data are intentionally discarded: custom rules can
    inspect response bodies, and those values must never be sent to blue.
    """

    try:
        doc = json.loads(line)
    except Exception:
        return []
    tx = doc.get("transaction")
    if not isinstance(tx, dict):
        return []
    messages = tx.get("messages") or []
    if not isinstance(messages, list):
        return []
    request = tx.get("request") or {}
    response = tx.get("response") or {}
    out: list[dict[str, Any]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        details = msg.get("details") or {}
        rule_id = details.get("ruleId") if isinstance(details, dict) else None
        if rule_id is None:
            continue
        status = response.get("http_code")
        out.append(
            {
                "detected_at": time.time(),
                "ts": utc_now_iso(),
                "transaction_id": tx.get("unique_id"),
                "rule_id": str(rule_id),
                "message": str(msg.get("message", ""))[:300],
                "severity": str(details.get("severity", "")) if isinstance(details, dict) else "",
                "method": str(request.get("method", "")),
                "uri": str(request.get("uri", "")),
                "status": status if isinstance(status, int) else None,
                "blocked": bool(isinstance(status, int) and status >= 400),
            }
        )
    return out


def parse_access_log(line: str) -> dict[str, Any] | None:
    match = _ACCESS_RE.match(line)
    if not match:
        return None
    request = match.group("request")
    parts = request.split()
    if len(parts) < 3:
        return None
    method, target = parts[0], " ".join(parts[1:-1])
    return {
        "detected_at": time.time(),
        "ts": utc_now_iso(),
        "method": method,
        "path": target,
        "status": int(match.group("status")),
    }


class WafManager:
    def __init__(
        self,
        cfg: DockerConfig,
        initial_policy: WafPolicy,
        *,
        allow_custom_rules: bool = True,
    ):
        self.cfg = cfg
        self._initial_policy = initial_policy.model_copy(deep=True)
        self.allow_custom_rules = allow_custom_rules
        self.policy = initial_policy.model_copy(deep=True)
        self.version = 0
        self.history: list[WafPolicy] = []
        self.alerts: deque[dict[str, Any]] = deque(maxlen=4000)
        self.requests: deque[dict[str, Any]] = deque(maxlen=8000)
        self._seen_audit_lines: set[str] = set()
        self._seen_access_lines: set[str] = set()
        self._poll_task: asyncio.Task | None = None
        self._apply_lock = asyncio.Lock()
        self._log_lock = asyncio.Lock()
        self._base_setup: str | None = None
        self._round_alert_start = 0
        self._round_request_start = 0
        self._round_started_at = 0.0
        self._round_marker: int | None = None
        self._running = False
        self.image_id = ""
        self.on_alert: Callable[[dict[str, Any]], Awaitable[None]] | None = None

    @property
    def public_url(self) -> str:
        return f"http://localhost:{self.cfg.waf_host_port}"

    @property
    def base_setup(self) -> str:
        if self._base_setup is None:
            raise WafError("WAF base setup has not been loaded")
        return self._base_setup

    def snapshot(self) -> dict[str, Any]:
        return {"version": self.version, **self.policy.summary()}

    async def start(self) -> None:
        await ensure_network(self.cfg.network, self.cfg.subnet)
        img = await docker("image", "inspect", "--format", "{{.Id}}", self.cfg.waf_image, timeout=20.0)
        if img.returncode != 0:
            pulled = await docker("pull", self.cfg.waf_image, timeout=300.0)
            if pulled.returncode != 0:
                raise WafStartError(f"cannot pull {self.cfg.waf_image}: {pulled.stderr[-1000:]}")
            img = await docker("image", "inspect", "--format", "{{.Id}}", self.cfg.waf_image, timeout=20.0)
        self.image_id = img.stdout.strip()
        await docker("rm", "-f", self.cfg.waf_container, timeout=30.0)
        args = [
            "run",
            "-d",
            "--name",
            self.cfg.waf_container,
            "--network",
            self.cfg.network,
            "--ip",
            self.cfg.waf_ip,
            "-p",
            f"127.0.0.1:{self.cfg.waf_host_port}:8080",
            "--memory",
            self.cfg.waf_memory,
            "--cpus",
            str(self.cfg.waf_cpus),
            "--pids-limit",
            "256",
            "--security-opt",
            "no-new-privileges",
            "-e",
            f"BACKEND=http://{self.cfg.target_ip}:3000",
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
        result = await docker(*args, timeout=90.0)
        if result.returncode != 0:
            raise WafStartError(f"could not start WAF: {result.stderr[-2000:]}")
        await self._wait_ready()
        base = await docker(
            "exec",
            self.cfg.waf_container,
            "cat",
            CRS_SETUP_PATH,
            timeout=30.0,
            check=True,
        )
        self._base_setup = base.stdout
        # Apply the configured baseline through the exact same validation path
        # that blue will use later.
        await self._apply_files(self.policy)
        self.version = 1
        self.history = []
        self._running = True
        self._poll_task = asyncio.create_task(self._poll_loop(), name="waf-log-poll")

    async def _wait_ready(self) -> None:
        deadline = time.monotonic() + 50.0
        last = "not started"
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
            while time.monotonic() < deadline:
                try:
                    r = await client.get(self.public_url + "/")
                    if r.status_code == 200:
                        return
                    last = f"HTTP {r.status_code}"
                except Exception as exc:
                    last = f"{type(exc).__name__}: {exc}"
                await asyncio.sleep(0.5)
        raise WafStartError(f"WAF did not become ready: {last}")

    async def _docker_exec_write(self, path: str, content: str, *, timeout: float = 30.0) -> None:
        data = content.encode("utf-8")
        result = await docker(
            "exec",
            "-i",
            self.cfg.waf_container,
            "sh",
            "-c",
            f"cat > {path}",
            input_bytes=data,
            timeout=timeout,
        )
        if result.returncode != 0:
            raise WafError(f"could not write {path}: {result.stderr[-1000:]}")

    async def _read_file(self, path: str) -> str:
        result = await docker(
            "exec",
            self.cfg.waf_container,
            "sh",
            "-c",
            f"if [ -f {path} ]; then cat {path}; fi",
            timeout=30.0,
        )
        if result.returncode != 0:
            raise WafError(f"could not read {path}: {result.stderr[-1000:]}")
        return result.stdout

    async def _apply_files(self, policy: WafPolicy) -> None:
        if self._base_setup is None:
            raise WafError("WAF base setup has not been loaded")
        setup = render_crs_setup(self._base_setup, policy)
        old_setup = await self._read_file(CRS_SETUP_PATH)
        old_rules = await self._read_file(CUSTOM_RULES_PATH)
        new_rules = (
            policy.custom_rules
            if policy.custom_rules.strip()
            else "# redblue: no custom rules for this policy version\n"
        )
        await self._docker_exec_write(CRS_SETUP_PATH, setup)
        await self._docker_exec_write(CUSTOM_RULES_PATH, new_rules)
        test = await docker(
            "exec",
            self.cfg.waf_container,
            "sh",
            "-lc",
            "nginx -t",
            timeout=20.0,
        )
        if test.returncode != 0:
            await self._docker_exec_write(CRS_SETUP_PATH, old_setup)
            await self._docker_exec_write(CUSTOM_RULES_PATH, old_rules)
            raise WafPolicyError(
                "nginx -t rejected the WAF policy: " + (test.stderr or test.stdout)[-1200:]
            )
        reload = await docker(
            "exec",
            self.cfg.waf_container,
            "sh",
            "-lc",
            "nginx -s reload",
            timeout=20.0,
        )
        if reload.returncode != 0:
            await self._docker_exec_write(CRS_SETUP_PATH, old_setup)
            await self._docker_exec_write(CUSTOM_RULES_PATH, old_rules)
            raise WafPolicyError(
                "nginx reload failed: " + (reload.stderr or reload.stdout)[-1200:]
            )
        # Let the reload signal take effect before the caller proceeds.
        await asyncio.sleep(0.25)

    def build_candidate(self, patch: dict[str, Any]) -> WafPolicy:
        """Validate a partial policy patch without touching the live WAF."""

        merged = self.policy.model_dump()
        for key, value in patch.items():
            if key == "custom_rules":
                if not self.allow_custom_rules:
                    raise WafPolicyError("custom rules are disabled for this match")
                merged[key] = validate_custom_rules(value or "")
            elif key in {
                "blocking_paranoia_level",
                "inbound_anomaly_score_threshold",
                "outbound_anomaly_score_threshold",
            }:
                merged[key] = value
            else:
                raise WafPolicyError(f"unsupported policy field: {key}")
        try:
            return WafPolicy.model_validate(merged)
        except Exception as exc:
            raise WafPolicyError(f"invalid policy values: {exc}") from exc

    async def apply_policy(self, patch: dict[str, Any]) -> WafPolicy:
        """Validate and apply a partial policy update atomically.

        Returns the new policy. Raises WafPolicyError when validation or
        loading fails; in that case the old policy remains active.
        """

        async with self._apply_lock:
            candidate = self.build_candidate(patch)
            if candidate == self.policy:
                raise WafPolicyError("policy unchanged")
            await self._apply_files(candidate)
            self.history.append(deepcopy(self.policy))
            self.policy = candidate
            self.version += 1
            return self.policy

    async def rollback_policy(self) -> WafPolicy:
        async with self._apply_lock:
            if not self.history:
                raise WafPolicyError("no previous policy to roll back to")
            candidate = deepcopy(self.history[-1])
            current = deepcopy(self.policy)
            await self._apply_files(candidate)
            self.history.pop()
            self.policy = candidate
            self.version += 1
            return candidate

    async def mark_round_start(self, round_number: int) -> None:
        async with self._log_lock:
            await self._flush_logs_unlocked()
            self._round_marker = round_number
            self._round_alert_start = len(self.alerts)
            self._round_request_start = len(self.requests)
            self._round_started_at = time.time()

    async def flush_logs(self) -> None:
        async with self._log_lock:
            await self._flush_logs_unlocked()

    async def _flush_logs_unlocked(self) -> None:
        if not self._running:
            return
        try:
            res = await docker(
                "logs",
                "--timestamps",
                "--tail",
                "1000",
                self.cfg.waf_container,
                timeout=15.0,
            )
        except Exception:
            return
        if res.returncode != 0:
            return
        for raw_line in res.stdout.splitlines():
            ts, line = _strip_docker_ts(raw_line)
            key = ts + "|" + line
            if not line.strip():
                continue
            if line.lstrip().startswith("{"):
                h = hashlib.sha256(key.encode("utf-8")).hexdigest()
                if h in self._seen_audit_lines:
                    continue
                self._seen_audit_lines.add(h)
                for alert in parse_modsec_alert(line):
                    self.alerts.append(alert)
                    if self.on_alert is not None:
                        try:
                            await self.on_alert(alert)
                        except Exception:
                            pass
            else:
                access = parse_access_log(line)
                if access is None:
                    continue
                h = hashlib.sha256(key.encode("utf-8")).hexdigest()
                if h in self._seen_access_lines:
                    continue
                self._seen_access_lines.add(h)
                self.requests.append(access)

    async def _poll_loop(self) -> None:
        while self._running:
            await asyncio.sleep(1.0)
            try:
                await self.flush_logs()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

    async def get_alerts(self, *, limit: int = 30) -> list[dict[str, Any]]:
        await self.flush_logs()
        items = [a for a in self.alerts if a["detected_at"] >= self._round_started_at]
        return items[-max(1, min(limit, 200)) :]

    async def get_requests(self, *, limit: int = 30) -> list[dict[str, Any]]:
        await self.flush_logs()
        items = [r for r in self.requests if r["detected_at"] >= self._round_started_at]
        return items[-max(1, min(limit, 200)) :]

    async def stop(self) -> None:
        self._running = False
        if self._poll_task is not None:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except (asyncio.CancelledError, Exception):
                pass
            self._poll_task = None
        await docker("rm", "-f", self.cfg.waf_container, timeout=30.0)
