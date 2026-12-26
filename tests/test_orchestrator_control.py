from pathlib import Path

import pytest

from redblue.config import load_match_config
from redblue.orchestrator import MatchOrchestrator


def test_dynamic_round_horizon_is_logged_and_cannot_go_below_current(tmp_path: Path):
    cfg = load_match_config("configs/demo.yaml")
    orch = MatchOrchestrator(cfg, "horizon-test", tmp_path)
    assert orch._planned_rounds == cfg.rounds
    assert orch.set_rounds(5) == 5
    events = [e for e in orch.events.events if e["type"] == "match.horizon_changed"]
    assert len(events) == 1
    assert events[0]["payload"]["old_rounds"] == 2
    assert events[0]["payload"]["new_rounds"] == 5
    orch._current_round = 3
    with pytest.raises(ValueError):
        orch.set_rounds(2)
