from pathlib import Path

from redblue.config import load_match_config
from redblue.orchestrator import MatchOrchestrator


class StubImpactEvaluator:
    def __init__(self, blocked: int):
        self.blocked = blocked
        self.calls = []

    async def evaluate(self, candidate, probes):
        self.calls.append((candidate, probes))
        blocked = [
            {
                "name": probes[0].name,
                "method": probes[0].method,
                "path": probes[0].path,
                "status": 403,
                "live": True,
                "expected_statuses": [200],
            }
        ] if self.blocked else []
        return {
            "ok": True,
            "tests_total": len(probes),
            "blocked_count": self.blocked,
            "allowed_count": len(probes) - self.blocked,
            "errors_count": 0,
            "blocked": blocked,
            "errors": [],
        }


def active_orchestrator(tmp_path: Path, evaluator):
    cfg = load_match_config("configs/demo.yaml")
    orch = MatchOrchestrator(cfg, "gate-test", tmp_path)
    orch._round_active = True
    orch._current_round = 1
    orch._impact_evaluator = evaluator
    return orch


async def test_overblocking_candidate_is_rejected_before_live_apply(tmp_path: Path):
    evaluator = StubImpactEvaluator(blocked=2)
    orch = active_orchestrator(tmp_path, evaluator)
    before = orch.waf.version
    result = await orch._blue_apply({"custom_rules": 'SecRule REQUEST_URI "@rx metrics" "id:1000001,phase:1,deny,status:403,msg:\'x\'"'})
    assert result["ok"] is False
    assert result["error"] == "overblocking_detected"
    assert result["applied"] is False
    assert orch.waf.version == before
    assert orch._policy_changes_this_round == 0
    assert any(e["type"] == "policy.overblocking_rejected" for e in orch.events.events)
    # The evaluation used all critical probes, including live:false contracts.
    assert len(evaluator.calls[0][1]) == 14


async def test_preview_is_advisory_and_does_not_change_policy(tmp_path: Path):
    evaluator = StubImpactEvaluator(blocked=2)
    orch = active_orchestrator(tmp_path, evaluator)
    result = await orch._tool_blue_preview_policy(
        custom_rules='SecRule REQUEST_URI "@rx metrics" "id:1000001,phase:1,deny,status:403,msg:\'x\'"'
    )
    assert result["ok"] is True
    assert result["applied"] is False
    assert result["would_be_rejected"] is True
    assert orch.waf.version == 0
    assert orch._policy_changes_this_round == 0
    assert not any(e["type"] == "policy.overblocking_rejected" for e in orch.events.events)
