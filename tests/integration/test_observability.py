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


@pytest.mark.parametrize("profile", ["lite", "full"])
def test_workflow_tree_and_parity(audit, profile):
    from src.graph.workflow import Evidence, run_workflow

    store = Mock()
    store.query_controls.return_value = []
    runtime = AgentRuntime(profile=load_profile(profile, environ={}), store=store, llm=None)
    evidence = Evidence("privado@example.test")
    result = run_workflow("ALCANCE_PRIVADO", evidence, runtime=runtime)
    rows = events()
    root = rows[-1]
    assert root["operation"] == "workflow" and root["status"] == "degraded"
    assert root["parent_span_id"] is None and root["agent"] is None
    assert {row["trace_id"] for row in rows} == {root["trace_id"]}
    assert len(rows) == len({row["span_id"] for row in rows}) == 19
    agents = {row["agent"]: row for row in rows if row["operation"] == "agent"}
    assert len(agents) == 7
    for row in rows[:-1]:
        parent = root if row["operation"] == "agent" else agents[row["agent"]]
        assert row["parent_span_id"] == parent["span_id"]
    report = summary(recent=1, trace_id=root["trace_id"])
    assert report["events"] == rows and report["recent"][0]["trace_id"] == root["trace_id"]
    assert report["written"] == report["retained"] == 19
    assert report["dropped"] == 0 and report["pending"] == {}
    assert result["session_id"] not in str(report)
    assert "ALCANCE_PRIVADO" not in str(report) and "privado" not in str(report)
    audit.write_text("document_audit: false")
    audit_log.enabled.cache_clear()
    baseline = run_workflow("ALCANCE_PRIVADO", evidence, runtime=runtime)
    assert dict(baseline, session_id=result["session_id"]) == result
    assert summary()["retained"] == 19


def test_isolated_roots_and_failure(audit):
    with pytest.raises(RuntimeError):
        with observe("workflow", "lite"):
            with observe("agent", "lite", "grc"):
                raise RuntimeError("RESERVADO")
    with observe("workflow", "lite"):
        pass
    first, last = summary(recent=2)["recent"]
    assert first["trace_id"] != last["trace_id"]
    trace = summary(trace_id=last["trace_id"])
    assert [row["status"] for row in trace["events"]] == ["error", "error"]
    assert "RESERVADO" not in str(trace) and len(trace["groups"]) == 2


@pytest.mark.parametrize("keep", [0, 2])
def test_rotation_retention_and_saturation(audit, keep):
    audit.write_text(f"document_audit: true\naudit_max_bytes: 400\naudit_backups: {keep}")
    for _ in range(12):
        with observe("agent", "full", "grc"):
            pass
    report = summary(recent=10)
    assert report["rotations"] == 11
    assert report["retained"] == len(report["recent"]) == keep + 1
    assert report["written"] == 12 and report["dropped"] == 0
    assert len(list(audit_log.paths())) == keep + 1
    assert all(path.stat().st_size <= 400 for path in audit_log.paths())
    # Una línea que no cabe ni siquiera en un archivo nuevo no expulsa al historial.
    audit.write_text("document_audit: true\naudit_max_bytes: 1")
    audit_log.enabled.cache_clear()
    with observe("agent", "lite", "grc"):
        pass
    report = summary()
    assert report["written"] + report["dropped"] == 13
    assert report["retained"] == keep + 1 and report["dropped"] == 1


def test_transient_error_is_counted_without_losing_business_error(audit, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(audit_log, "append", Mock(side_effect=OSError("privado")))
        with observe("agent", "lite", "grc"):
            pass
        with pytest.raises(ValueError, match="original"):
            with observe("agent", "lite", "grc"):
                raise ValueError("original")
    with observe("agent", "lite", "grc"):
        pass
    report = summary()
    assert report["written"] == 1 and report["dropped"] == 2
    assert "privado" not in audit_log.stats_path().read_text()


def test_legacy_and_corrupt_lines_across_files(audit):
    with observe("agent", "lite", "report"):
        pass
    row, = events()
    del row["span_id"], row["parent_span_id"]
    audit_log.AUDIT.with_suffix(".jsonl.1").write_text(json.dumps(row) + "\nprivado\n")
    report = summary(trace_id=row["trace_id"])
    assert report["retained"] == 2 and report["invalid_lines"] == 1
    assert report["events"][0]["span_id"] is None and "privado" not in str(report)


@pytest.mark.parametrize("setting", ["audit_max_bytes: 0", "audit_backups: -1", "audit_backups: true"])
def test_invalid_limits_fail_closed(audit, setting):
    audit.write_text("document_audit: true\n" + setting)
    with observe("workflow", "lite"):
        pass
    assert not summary()["enabled"] and not audit_log.AUDIT.parent.exists()


def _write_process(root, path, barrier):
    audit_log.ROOT = root
    audit_log.AUDIT = path
    barrier.wait(timeout=30)
    for _ in range(8):
        with observe("agent", "lite", "report"):
            pass


def test_processes_share_rotation_and_counters(audit):
    import multiprocessing

    audit.write_text("document_audit: true\naudit_max_bytes: 1200\naudit_backups: 6")
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(2)
    writers = [ctx.Process(target=_write_process, args=(audit_log.ROOT, audit_log.AUDIT, barrier))
               for _ in range(2)]
    for process in writers:
        process.start()
    for process in writers:
        process.join(timeout=45)
        assert process.exitcode == 0
    report = summary(recent=20)
    assert report["rotations"] > 0 and report["dropped"] == report["invalid_lines"] == 0
    assert report["written"] == report["retained"] == len(report["recent"]) == 16


def test_retry_counters_after_unavailable_sidecar(audit):
    path = audit_log.stats_path()
    path.parent.mkdir()
    path.write_text('{"unexpected":"privado"}')
    with observe("agent", "lite", "grc"):
        pass
    report = summary()
    assert not report["counters_available"] and report["pending"] == {"written": 1}
    assert "privado" not in str(report)
    path.write_text("{}")
    with observe("agent", "lite", "report"):
        pass
    report = summary()
    assert report["counters_available"] and report["pending"] == {}
    assert report["attempted"] == report["written"] == 2


def test_storage_unavailable_is_recoverable(audit, monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def unavailable(**kwargs):
        raise OSError("privado")
        yield

    with monkeypatch.context() as patch:
        patch.setattr(audit_log, "locked", unavailable)
        with observe("agent", "lite", "grc"):
            pass
        assert summary()["pending"] == {"dropped": 1}
    with observe("agent", "lite", "report"):
        pass
    report = summary()
    assert report["written"] == report["dropped"] == 1
    assert report["attempted"] == 2 and report["pending"] == {}
