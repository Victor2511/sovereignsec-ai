import json

import pytest
from pydantic import ValidationError

from src.core import SkillContext, SkillRequest
from src.observability import audit_log, tracing
from src.observability.metrics import summary
from src.skills import SkillPermissionError, load_executor
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyReview, SafetyText
from src.skills.blue_team.log_anomaly import Anomalies, LogAnomaly
from src.skills.red_team.report_quality import QualityReview, ReportQuality


@pytest.fixture
def audit(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "AUDIT", tmp_path / "events.jsonl")
    monkeypatch.setattr(audit_log, "enabled", lambda: True)
    return audit_log.AUDIT


def emit(key, output):
    with tracing.observe(key, "lite", key.split(".")[0]) as outcome:
        outcome.record_model(output)


def test_executor_fallback_and_privacy(audit, tmp_path, monkeypatch):
    (tmp_path / "skills.yaml").write_text("skills: {ai_safety.risk_dl: {enabled: true, profiles: [lite]}}")
    (tmp_path / "agents.yaml").write_text("agents: {ai_safety: {enabled: true, skills: [ai_safety.risk_dl]}}")
    executor = load_executor(tmp_path)
    ctx = SkillContext(agent_id="ai_safety", skill_id=ClassifyDL.ID, profile="lite")
    request = SkillRequest(context=ctx, payload=SafetyText(sanitized="privado"))
    monkeypatch.setattr(ClassifyDL, "run", lambda *a: SafetyReview(outcome="fallback"))
    result = executor.execute(request, agent_id="ai_safety", profile="lite")
    assert result.output.outcome == "fallback"
    with pytest.raises(SkillPermissionError):
        executor.execute(request, agent_id="report", profile="lite")
    assert "privado" not in audit.read_text()
    model, denied = summary(dl=True)["groups"]
    assert model["statuses"] == {"degraded": 1} and model["failures"] == 0
    assert model["dl"]["fallback_rate"] == 1 and model["dl"]["inferred_p95_ms"] is None
    assert denied["statuses"] == {"denied": 1} and denied["version"] is None
    assert denied["dl"]["fallback_rate"] is None


def test_red_partial_and_no_input(audit):
    for decisions in [("specific", "uncertain", "unavailable"), ("missing",), ("limited",), ("vague",)]:
        emit(ReportQuality.ID, QualityReview(decisions=decisions, omitted=0))
    row, = summary(dl=True)["groups"]
    assert row["version"] == "red-quality-e5-v1"
    assert row["dl"] == dict(inferred=2, attempted=2, limited=1, no_input=1, fallback=1,
                             fallback_rate=.5, unclassified=0, inferred_p95_ms=row["dl"]["inferred_p95_ms"])
    assert row["dl"]["inferred_p95_ms"] >= 0
    assert all(word not in audit.read_text() for word in ("specific", "vague", "uncertain", "unavailable"))


def test_blue_limited_and_trace_filter(audit):
    with tracing.observe("workflow", "lite"):
        emit(LogAnomaly.ID, Anomalies(scores=(9.87,), threshold=1., ignored=0, remainder=0,
                                      truncated=True, unavailable=False))
    with tracing.observe("agent", "lite", "grc"):
        pass
    trace = summary(dl=True, recent=1)["recent"][0]["trace_id"]
    row, = summary(dl=True, trace_id=trace)["events"]
    assert row["dl"] == dict(inferred=True, limited=True, fallback=False)
    assert "scores" not in row and "threshold" not in row
    assert len(summary(trace_id=trace)["events"]) == 2


def test_legacy_rotation_and_classifier(audit, monkeypatch):
    with tracing.observe(ClassifyDL.ID, "lite", "ai_safety"):
        pass
    assert "dl" not in json.loads(audit.read_text())
    monkeypatch.setattr(audit_log, "limit", lambda: 400)
    with tracing.observe("classifier", "full", version="v1"):
        pass
    assert summary()["rotations"] == 1
    old, classifier = summary(dl=True)["groups"]
    assert old["dl"]["unclassified"] == 1 and old["dl"]["inferred"] == 0
    assert classifier["dl"]["inferred"] == 1 and classifier["dl"]["fallback"] is None
    assert all("dl" not in row for row in summary()["groups"])


def test_closed_schema(audit):
    emit(ClassifyDL.ID, SafetyReview(outcome="abstain", truncated=True))
    row = json.loads(audit.read_text())
    assert row["dl"] == dict(inferred=True, limited=True, fallback=False)
    assert "abstain" not in audit.read_text()
    for update in ({"operation": "agent"}, {"status": "denied"}, {"dl": {**row["dl"], "text": "privado"}}):
        with pytest.raises(ValidationError):
            audit_log.Event.model_validate({**row, **update})


def test_inactive_no_projection(audit, monkeypatch):
    monkeypatch.setattr(audit_log, "enabled", lambda: False)
    monkeypatch.setattr(tracing, "model_use", lambda _: pytest.fail("Captura desactivada"))
    emit(ClassifyDL.ID, SafetyReview(outcome="empty"))
    assert not audit.exists()


def test_measurement_error_preserves_call(audit, monkeypatch):
    def fail(_):
        raise ValueError("privado")
    monkeypatch.setattr(tracing, "model_use", fail)
    emit(ClassifyDL.ID, SafetyReview(outcome="empty"))
    assert "privado" not in audit.read_text()
    assert summary(dl=True)["groups"][0]["dl"]["unclassified"] == 1
