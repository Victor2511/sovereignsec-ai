import json

import pytest
from pydantic import ValidationError

from src.core import SkillContext
from src.intelligence.deep_learning import blue_anomaly as ae
from src.skills.blue_team.log_anomaly import LogAnomaly, Windows
from src.tools.blue_windows import project

CONTEXT = SkillContext(agent_id="blue_team", skill_id=LogAnomaly.ID, profile="lite")


def test_empty_and_partial_are_not_scored(monkeypatch):
    monkeypatch.setattr(ae, "weights", lambda: pytest.fail("No debe cargar el modelo"))
    result = LogAnomaly().run(project("registro sin datos\n" + "login failed\n" * 19), CONTEXT)
    assert result.total == 0 and result.threshold is None
    assert result.ignored == 1 and result.remainder == 19 and not result.unavailable


def test_numeric_only_and_consistent_formats():
    event = {"dst_ip": "192.0.2.4", "dst_port": 443, "bytes_out": 512, "message": "persona@example.test"}
    logs = [json.dumps([event] * 20), "\n".join([json.dumps(event)] * 20),
            "dst_ip,dst_port,bytes_out\n" + "192.0.2.4,443,512\n" * 20,
            "#fields\tid.resp_h\tid.resp_p\torig_bytes\n" + "192.0.2.4\t443\t512\n" * 20]
    payload = project(logs[0])
    assert all(project(data) == payload for data in logs[1:])
    assert payload.values[0][-2:] == (.05, .05)
    assert "192.0.2" not in payload.model_dump_json() and "persona" not in payload.model_dump_json()


def test_limit_counts_unusable_records():
    payload = project("incompleto\n" + "login failed\n" * 1000)
    assert payload.truncated and len(payload.values) == 49
    assert payload.ignored == 1 and payload.remainder == 19


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1.])
def test_invalid_features_rejected(value):
    with pytest.raises(ValidationError):
        Windows(values=((value,) * 6,), ignored=0, remainder=0, truncated=False)


def test_model_integrity_and_fallback(monkeypatch, tmp_path):
    path = tmp_path / "fake.json"
    path.write_bytes(b"{}")
    monkeypatch.setattr(ae, "MODEL", path)
    ae.weights.cache_clear()
    result = LogAnomaly().run(project("login failed\n" * 20), CONTEXT)
    assert result.unavailable and not result.flagged and result.threshold is None


def test_threshold_is_strict(monkeypatch):
    monkeypatch.setattr(ae, "weights", lambda: {"threshold": 1.})
    monkeypatch.setattr(ae, "score", lambda row, model: 1.)
    assert not LogAnomaly().run(project("login failed\n" * 20), CONTEXT).flagged


def test_reproducible_benchmark():
    pytest.importorskip("numpy")
    from scripts.check_blue_anomaly import run, sample

    run()
    result = LogAnomaly().run(project(sample()), CONTEXT)
    assert result.total == 2 and result.flagged == (2,)

