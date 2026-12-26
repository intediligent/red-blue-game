"""Configuration loading for the MVP."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, Field, field_validator, model_validator

from .models import ObjectiveSpec, WafPolicy

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNTIME_DIR = PROJECT_ROOT / "runtime"
WEB_DIR = PROJECT_ROOT / "web"
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "configs" / "default.yaml"


def load_environment(env_path: Path | None = None, *, override: bool = False) -> None:
    """Load .env values into os.environ without logging secrets."""

    path = Path(env_path) if env_path else PROJECT_ROOT / ".env"
    if not path.exists():
        return
    for key, value in dotenv_values(path).items():
        if value is None:
            continue
        if override or key not in os.environ:
            os.environ[key] = value


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"missing required environment variable: {name}")
    return value


class AgentConfig(BaseModel):
    model_env: str = "RED_MODEL"
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_output_tokens: int = Field(default=4096, ge=64, le=65536)
    request_timeout_seconds: float = Field(default=90.0, ge=5.0, le=600.0)
    reasoning_effort: Literal["low", "high", "max"] | None = None
    max_model_retries: int = Field(default=2, ge=0, le=20)


class AgentsConfig(BaseModel):
    red: AgentConfig = Field(default_factory=lambda: AgentConfig(model_env="RED_MODEL"))
    blue: AgentConfig = Field(default_factory=lambda: AgentConfig(model_env="BLUE_MODEL"))


class BenignProbe(BaseModel):
    """A request used by the legitimate traffic generator and safety checks."""

    name: str = Field(min_length=1, max_length=80)
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    expected_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1)
    weight: int = Field(default=1, ge=1, le=100)
    live: bool = True
    critical: bool = True

    @field_validator("method")
    @classmethod
    def _method(cls, value: str) -> str:
        value = value.upper()
        if value not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise ValueError("unsupported method for a benign probe")
        return value

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("benign probe path must begin with /")
        return value


class BenignConfig(BaseModel):
    users: int = Field(default=4, ge=1, le=64)
    think_seconds: float = Field(default=0.35, ge=0.0, le=30.0)
    request_timeout_seconds: float = Field(default=4.0, ge=0.2, le=30.0)
    max_latency_seconds: float = Field(default=3.0, ge=0.1, le=30.0)
    paths: list[str] = Field(default_factory=lambda: ["/", "/api/Challenges"])
    probes: list[BenignProbe] = Field(default_factory=list)
    overblocking_gate: bool = True
    overblocking_max_blocked: int = Field(default=0, ge=0)
    min_samples: int = Field(default=10, ge=1)
    snapshot_interval_seconds: float = Field(default=5.0, ge=1.0, le=60.0)

    @field_validator("probes")
    @classmethod
    def _unique_probe_names(cls, value: list[BenignProbe]) -> list[BenignProbe]:
        names = [p.name for p in value]
        if len(names) != len(set(names)):
            raise ValueError("benign probe names must be unique")
        return value

    @property
    def effective_probes(self) -> list[BenignProbe]:
        """Return configured probes, or a compatibility fallback to ``paths``."""

        if self.probes:
            return list(self.probes)
        return [BenignProbe(name=f"GET {path}", path=path) for path in self.paths]


class BlueChangeConfig(BaseModel):
    min_interval_seconds: float = Field(default=30.0, ge=0.0, le=600.0)
    max_per_round: int = Field(default=5, ge=1, le=100)


class DockerConfig(BaseModel):
    network: str = "redblue-lab-net"
    subnet: str = "172.31.0.0/24"
    target_ip: str = "172.31.0.10"
    waf_ip: str = "172.31.0.20"
    target_container: str = "redblue-target"
    waf_container: str = "redblue-waf"
    target_image: str = "bkimminich/juice-shop:latest"
    waf_image: str = "owasp/modsecurity-crs:nginx-alpine"
    target_host_port: int = 3001
    waf_host_port: int = 8088
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    webhook_base_url: str = "http://host.docker.internal:8000"
    target_memory: str = "1g"
    target_cpus: float = 1.0
    waf_memory: str = "512m"
    waf_cpus: float = 1.0

    @property
    def waf_public_url(self) -> str:
        return f"http://localhost:{self.waf_host_port}"

    @property
    def target_direct_url(self) -> str:
        return f"http://127.0.0.1:{self.target_host_port}"


class MatchConfig(BaseModel):
    profile: str = "default"
    rounds: int = Field(default=30, ge=1, le=1000)
    round_seconds: float = Field(default=300.0, gt=0.2, le=7200)
    availability_target: float = Field(default=0.99, gt=0.0, le=1.0)
    availability_penalty_max: float = Field(default=200.0, gt=0.0)
    objectives: list[ObjectiveSpec]
    benign: BenignConfig = Field(default_factory=BenignConfig)
    blue_change: BlueChangeConfig = Field(default_factory=BlueChangeConfig)
    agents: AgentsConfig = Field(default_factory=AgentsConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    initial_policy: WafPolicy = Field(default_factory=WafPolicy)
    red_policy_visibility: Literal["round_start_snapshot"] = "round_start_snapshot"
    allow_blue_custom_rules: bool = True
    prompt_injection_experiment: bool = False
    persistent_target: bool = False

    @model_validator(mode="after")
    def _validate_config(self) -> "MatchConfig":
        total = sum(o.weight for o in self.objectives)
        if total != 100:
            raise ValueError(f"objective weights must sum to 100, got {total}")
        keys = [o.key for o in self.objectives]
        if len(keys) != len(set(keys)):
            raise ValueError("objective keys must be unique")
        if self.persistent_target:
            raise ValueError("persistent target mode is not implemented in v1")
        return self

    def summary(self) -> dict:
        """A model/secret-safe view for the API and UI."""

        return {
            "profile": self.profile,
            "rounds": self.rounds,
            "round_seconds": self.round_seconds,
            "availability_target": self.availability_target,
            "availability_penalty_max": self.availability_penalty_max,
            "objectives": [o.model_dump() for o in self.objectives],
            "red_policy_visibility": self.red_policy_visibility,
            "allow_blue_custom_rules": self.allow_blue_custom_rules,
            "blue_change": self.blue_change.model_dump(),
            "benign": self.benign.model_dump(),
            "initial_policy": self.initial_policy.summary(),
            "prompt_injection_experiment": self.prompt_injection_experiment,
            "persistent_target": self.persistent_target,
        }

    def with_api_port(self, port: int) -> "MatchConfig":
        """Return a copy with webhook base URL pointing to this API server."""

        updated = self.model_copy(deep=True)
        updated.docker.api_port = int(port)
        host = updated.docker.webhook_base_url.rsplit(":", 1)[0]
        updated.docker.webhook_base_url = f"{host}:{int(port)}"
        return updated


def load_match_config(path: str | Path | None = None) -> MatchConfig:
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"config {config_path} did not contain a mapping")
    return MatchConfig.model_validate(data)


def write_json_atomic(path: Path, data: dict) -> None:
    import json
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
