import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from src.agents._common import AgentRuntime
from src.agents.grc_agent import run_grc
from src.agents.report_agent import run_report
from src.core import SkillContext, SkillRequest
from src.graph.workflow import _initial_state
from src.intelligence.deep_learning import DocumentClassifier
from src.observability import audit_log
from src.observability.metrics import summary
from src.observability.tracing import observe
from src.runtime.profile_manager import load_profile
from src.skills import SkillPermissionError, load_executor


@pytest.fixture
def audit(monkeypatch, tmp_path):
    monkeypatch.setattr(audit_log, "ROOT", tmp_path)
    monkeypatch.setattr(audit_log, "AUDIT", tmp_path / "outputs/document.jsonl")
    config = tmp_path / "config/logging.yaml"
    config.parent.mkdir()
    config.write_text("document_audit: true")
    audit_log.enabled.cache_clear()
    yield config
    audit_log.enabled.cache_clear()


def events():
    return [json.loads(line) for line in audit_log.AUDIT.read_text().splitlines()]


@pytest.mark.parametrize("value", ["false", "'true'", "[", None])
def test_inactive_or_invalid_config(audit, value):
    if value is None:
        audit.unlink()
    else:
        audit.write_text("document_audit: " + value)
    with observe("agent", "lite", "grc"):
        pass
    assert not summary()["enabled"]
    assert not audit_log.AUDIT.exists()


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_agents_correlate_without_content_or_output_changes(audit, profile):
    store = Mock()
    store.query_controls.return_value = []
    runtime = AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)
    state = _initial_state("RESERVADO", profile)
    result = run_report(run_grc(state, runtime, generate_report=False), runtime)
    rows = events()
    assert len(rows) == 8
    assert "RESERVADO" not in audit_log.AUDIT.read_text()
    assert len({e["trace_id"] for e in rows}) == 2
    for agent in ("grc", "report"):
        group = [e for e in rows if e["agent"] == agent]
        assert len({e["trace_id"] for e in group}) == 1
        assert {e["operation"]: e["status"] for e in group} == {
            ("grc.evidence_coverage" if agent == "grc" else "report.validate_references"): "ok",
            "shared.word_count": "ok", "shared.summarize": "ok", "agent": "degraded"}
    audit.write_text("document_audit: false")
    audit_log.enabled.cache_clear()
    assert run_report(run_grc(state, runtime, generate_report=False), runtime) == result
    assert events() == rows


def test_permissions_and_private_errors(audit):
    context = SkillContext(agent_id="grc", skill_id="shared.private", profile="full")
    with pytest.raises(SkillPermissionError):
        load_executor().execute(SkillRequest(context=context, payload="private"), agent_id="grc", profile="full")
    with pytest.raises(RuntimeError, match="private"):
        with observe("agent", "full", "report"):
            raise RuntimeError("private")
    assert "private" not in audit_log.AUDIT.read_text()
    assert [e["status"] for e in events()] == ["denied", "error"]
    assert sum(row["failures"] for row in summary()["groups"]) == 1


def test_classifier_version_and_metrics(audit, tmp_path):
    (tmp_path / "config/models.yaml").write_text(
        "document_classifier: {architecture: document_mlp_v1, enabled: true, version: demo, sha256: '" +
        "0" * 64 + "'}")
    classifier = DocumentClassifier(load_profile("full", environ={}), root=tmp_path)
    for _ in range(2):
        assert classifier.classify("private").status == "missing_model"
    with audit_log.AUDIT.open("a") as file:
        file.write('{"text":"private"}\n')
    report = summary()
    assert report["invalid_lines"] == 1
    row, = report["groups"]
    assert row["calls"] == row["failures"] == 2
    assert row["p95_ms"] >= row["mean_ms"] >= 0
    assert row["version"] == "demo"
    assert "private" not in str(report)


def test_parallel_isolation(audit):
    def call(_):
        with observe("agent", "lite", "grc"):
            with observe("shared.word_count", "lite", "grc"):
                pass
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(call, range(20)))
    rows = events()
    assert len(rows) == 40
    assert len({e["trace_id"] for e in rows}) == 20


def test_full_or_unwritable_log_preserves_behavior(audit, monkeypatch):
    monkeypatch.setattr(audit_log, "LIMIT", 1)
    with observe("agent", "lite", "grc"):
        pass
    assert summary()["at_capacity"] and not events()
    monkeypatch.setattr(audit_log, "AUDIT", audit.parent)
    with pytest.raises(RuntimeError, match="original"):
        with observe("agent", "lite", "grc"):
            raise RuntimeError("original")
