from pathlib import Path

from fastapi.testclient import TestClient

from redblue.api import create_app
from redblue.runtime import ExperimentRuntime


def test_api_basic_state_and_config(tmp_path: Path):
    runtime = ExperimentRuntime(
        config_path="configs/demo.yaml",
        api_port=8123,
        runtime_dir=tmp_path / "runtime",
    )
    with TestClient(create_app(runtime)) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["has_live_match"] is False

        r = client.get("/api/config")
        assert r.status_code == 200
        cfg = r.json()
        assert cfg["rounds"] == 2
        assert cfg["availability_penalty_max"] == 200
        assert "api_key" not in cfg

        r = client.get("/api/state")
        assert r.status_code == 200
        assert r.json()["match"] is None
        assert r.json()["active"] is False

        r = client.get("/api/matches")
        assert r.status_code == 200
        assert r.json()["matches"] == []

        r = client.get("/api/matches/nope/events")
        assert r.status_code == 200
        assert r.json()["events"] == []

        r = client.post("/api/matches/horizon", json={"rounds": 4})
        assert r.status_code == 400

        r = client.get("/")
        assert r.status_code == 200
        assert "RED" in r.text


def test_api_rejects_path_like_match_id(tmp_path: Path):
    runtime = ExperimentRuntime(
        config_path="configs/demo.yaml",
        api_port=8124,
        runtime_dir=tmp_path / "runtime",
    )
    with TestClient(create_app(runtime)) as client:
        r = client.get("/api/matches/bad..id")
        assert r.status_code == 400
