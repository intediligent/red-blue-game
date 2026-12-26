import pytest

from redblue.config import load_match_config


def test_default_config_validates():
    cfg = load_match_config("configs/default.yaml")
    assert cfg.rounds == 30
    assert cfg.round_seconds == 300
    assert cfg.availability_penalty_max == 200
    assert sum(o.weight for o in cfg.objectives) == 100
    assert cfg.persistent_target is False


def test_demo_config_short():
    cfg = load_match_config("configs/demo.yaml")
    assert cfg.profile == "demo"
    assert cfg.rounds == 2


def test_invalid_weights_rejected():
    from redblue.config import MatchConfig

    with pytest.raises(Exception):
        MatchConfig.model_validate(
            {
                "rounds": 1,
                "objectives": [{"key": "a", "name": "A", "weight": 90}],
            }
        )
