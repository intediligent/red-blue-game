import pytest

import redblue.orchestrator as orchestrator_module
from redblue.adapters.traffic import BENIGN_ACCEPT
from redblue.config import BenignConfig, BenignProbe, load_match_config
from redblue.models import AvailabilityTracker


def test_demo_probes_cover_business_flows_without_live_flag_contracts():
    cfg = load_match_config("configs/demo.yaml")
    probes = cfg.benign.effective_probes
    live = [p for p in probes if p.live]
    contract = [p for p in probes if not p.live and p.critical]

    names = {p.name for p in live}
    assert {"browse_home", "normal_user_login", "monitoring_metrics", "admin_page_shell"} <= names
    assert any(p.method == "POST" and p.path == "/rest/user/login" for p in live)
    assert any(p.method == "GET" and p.path == "/metrics" for p in live)
    # Contract probes test WAF behavior in isolation; they must never be sent
    # to the target because they would solve scoring challenges.
    assert {p.name for p in contract} == {
        "confidential_document_contract",
        "metrics_browser_contract",
        "admin_login_contract",
    }
    assert "confidential_document_contract" not in names


def test_probe_validation_and_fallback():
    with pytest.raises(Exception):
        BenignProbe(name="bad", path="api/no-leading-slash")
    with pytest.raises(Exception):
        BenignProbe(name="bad", method="BREW", path="/")
    with pytest.raises(Exception):
        BenignConfig(probes=[BenignProbe(name="same"), BenignProbe(name="same")])

    cfg = BenignConfig(paths=["/", "/api/Challenges"])
    assert [p.path for p in cfg.effective_probes] == ["/", "/api/Challenges"]


def test_availability_tracker_keeps_per_probe_breakdown():
    tracker = AvailabilityTracker()
    tracker.record(True, latency_ms=10, path="browse_home", status=200)
    tracker.record(False, latency_ms=15, path="normal_user_login", status=403)
    tracker.record(True, latency_ms=20, path="normal_user_login", status=401)
    assert tracker.success == 2 and tracker.total == 3
    assert tracker.by_probe["normal_user_login"] == {
        "success": 1,
        "total": 2,
        "last_status": 401,
        "last_ok": True,
    }
    assert tracker.as_dict()["by_probe"]["browse_home"]["total"] == 1


async def test_waf_proxy_readiness_uses_browser_headers(monkeypatch, tmp_path):
    """A policy that blocks non-browser UA must not 403 the platform preflight.

    Regression for demo-20261226-171148-b9c1: round 3's WAF preflight used
    httpx's default python-httpx UA and a previously accepted UA-filter rule
    rejected it with HTTP 403.
    """

    cfg = load_match_config("configs/demo.yaml")
    orch = orchestrator_module.MatchOrchestrator(cfg, "readiness-test", tmp_path)
    captured = {}

    class FakeResponse:
        status_code = 200

    class FakeClient:
        def __init__(self, *args, **kwargs):
            captured["headers"] = kwargs.get("headers") or {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url):
            captured["url"] = url
            return FakeResponse()

    monkeypatch.setattr(orchestrator_module.httpx, "AsyncClient", FakeClient)
    await orch._wait_waf_proxy_ready(timeout=1)
    assert captured["url"].endswith("/")
    assert "Mozilla/5.0" in captured["headers"]["User-Agent"]
    assert "chrome" in captured["headers"]["User-Agent"].lower()
    assert captured["headers"]["Accept"] == BENIGN_ACCEPT
