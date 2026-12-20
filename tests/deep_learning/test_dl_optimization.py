from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import sleep
from unittest.mock import Mock

import pytest

from src.core import SkillContext
from src.intelligence.deep_learning import ai_safety, blue_anomaly
from src.intelligence.embeddings import e5
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText
from src.skills.blue_team.log_anomaly import LogAnomaly, Windows
from src.skills.red_team.report_quality import Recommendations, ReportQuality


def context(skill):
    return SkillContext(agent_id=skill.ID.split(".")[0], skill_id=skill.ID, profile="lite")


def test_concurrent_first_load(monkeypatch, tmp_path):
    start = Barrier(4)

    def create(path):
        sleep(.02)
        return object()

    factory = Mock(side_effect=create)
    monkeypatch.setattr(e5, "E5", factory)

    def load(_):
        start.wait(timeout=5)
        return e5.shared_model(tmp_path)

    try:
        with ThreadPoolExecutor(4) as pool:
            models = list(pool.map(load, range(4)))
        factory.assert_called_once_with(tmp_path)
        assert all(m is models[0] for m in models)
        assert e5.shared_model(tmp_path / "other") is not models[0]
    finally:
        e5._cached_model.cache_clear()


def test_load_can_retry(monkeypatch, tmp_path):
    model = object()
    monkeypatch.setattr(e5, "E5", Mock(side_effect=[OSError(), model]))
    try:
        with pytest.raises(OSError):
            e5.shared_model(tmp_path)
        assert e5.shared_model(tmp_path) is model
    finally:
        e5._cached_model.cache_clear()


def test_safety_reuses_exact_tokens(monkeypatch):
    model = Mock()
    model.tokenizer.encode.return_value.ids = range(512)
    model.encode_tokens.return_value = [0.] * 384
    monkeypatch.setattr(ai_safety, "encoder", lambda: model)
    result = ClassifyDL().run(SafetyText(sanitized="texto"), context(ClassifyDL))
    model.tokenizer.encode.assert_called_once_with("query: texto")
    model.encode_tokens.assert_called_once_with(model.tokenizer.encode.return_value)
    assert result.truncated and result.outcome != "fallback"


def test_red_reuse_within_one_request_only(monkeypatch):
    model = Mock()
    model.tokenizer.encode.return_value.ids = [1]
    model.encode_tokens.return_value = [0.] * 384
    monkeypatch.setattr(e5, "local_encoder", lambda: model)
    skill = ReportQuality()
    request = Recommendations(texts=("X", "x", "X", None, ""))
    for count in (2, 4):
        result = skill.run(request, context(skill))
        assert result.decisions[0] == result.decisions[2] and result.decisions[0] != "unavailable"
        assert result.decisions[3:] == ("limited", "missing")
        assert model.tokenizer.encode.call_count == model.encode_tokens.call_count == count


def test_blue_preserves_positions_and_releases_cache(monkeypatch):
    score = Mock(side_effect=lambda row, model: row[0])
    monkeypatch.setattr(blue_anomaly, "score", score)
    a, b = (0.,) * 6, (1.,) * 6
    payload = Windows(values=(b, a, b), ignored=0, remainder=0, truncated=False)
    skill = LogAnomaly()
    for count in (2, 4):
        result = skill.run(payload, context(skill))
        assert result.scores == (1., 0., 1.)
        assert score.call_count == count
