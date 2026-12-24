from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from src.core_ai.contracts import ReasoningLevel
from src.core_ai.reasoning import (
    BackendRunner,
    ManifestVerificationError,
    ModelArtifactManifest,
    execute_reasoning,
    verify_model_artifact_or_raise,
)
from src.storage.audit_db import AuditDB, compute_cache_key
from src.storage.native_bridge import (
    bridge_status,
    json_findings_to_evidence_refs,
    log_lines_to_evidence_refs,
    native_parse_json_findings,
    native_parse_log_lines,
    native_parse_services_xml,
    native_redact_text,
    native_verify_manifest,
    services_xml_to_evidence_refs,
)


def test_native_redact_and_manifest_gate(tmp_path: Path) -> None:
    status = bridge_status()
    assert status.available is True

    red = native_redact_text("token=supersecreto123 host=10.10.0.5", mask_ipv4=False)
    assert red["abstained"] is False
    assert "10.10.0.5" in red["redacted_text"]
    assert "supersecreto123" not in red["redacted_text"]

    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"demo-onnx")
    bad = native_verify_manifest("w1", "0" * 64, str(artifact))
    assert bad["allowed"] is False
    assert bad["reason"] == "sha256_mismatch"


def test_audit_db_redacts_secrets_via_native_bridge(tmp_path: Path) -> None:
    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        raw_result = {
            "function_name": "analizar_evidencia",
            "profile": "full",
            "level_used": 1,
            "observed_facts": ["token=supersecreto_sqlite_999 encontrado en 10.10.0.5"],
            "abstained": False,
        }

        meta = db.put_cached_result_redacted(
            cache_key="k-redacted-1",
            task="analizar_evidencia",
            profile="full",
            level=1,
            result_dict=raw_result,
            mask_ipv4=False,
        )
        assert meta["stored"] is True
        assert meta["findings_count"] >= 1

        cached = db.get("k-redacted-1")
        assert cached is not None
        serialized = cached.model_dump_json()
        assert "supersecreto_sqlite_999" not in serialized
        assert "10.10.0.5" in serialized

        events = db._conn.execute(
            "SELECT event_type, task FROM audit_events ORDER BY id DESC"
        ).fetchall()
        assert any(row["event_type"] == "cache_stored_redacted" for row in events)
    finally:
        db.close()


def test_native_parse_services_xml() -> None:
    sample_xml = """
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    parsed = native_parse_services_xml(sample_xml)
    assert parsed["ok"] is True
    assert len(parsed["entries"]) >= 1
    first = parsed["entries"][0]
    assert first["protocol"] == "tcp"
    assert first["port"] == 445
    assert first["service_name"] == "microsoft-ds"


def test_verify_model_artifact_gate_allow_and_fail_closed(tmp_path: Path) -> None:
    weights = tmp_path / "anomaly.onnx"
    payload = b"onnx-weights-v2-check"
    weights.write_bytes(payload)
    expected_hash = hashlib.sha256(payload).hexdigest()

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        computed_hash = verify_model_artifact_or_raise(
            artifact_id="anomaly_onnx_v2",
            sha256_hex=expected_hash,
            artifact_path=weights,
            expected_bytes=len(payload),
            audit_db=db,
            task="detectar_anomalia",
            profile="full",
            level=0,
        )
        assert computed_hash == expected_hash

        cache_key = compute_cache_key(
            function_name="detectar_anomalia",
            profile="full",
            level=0,
            inputs={"sample": "pcap_01"},
            manifest_sha256=computed_hash,
        )
        assert len(cache_key) == 64

        # Alteramos el contenido manteniendo el tamaño para forzar sha256_mismatch
        weights.write_bytes(b"x" * len(payload))
        with pytest.raises(ManifestVerificationError, match="sha256_mismatch"):
            verify_model_artifact_or_raise(
                artifact_id="anomaly_onnx_v2",
                sha256_hex=expected_hash,
                artifact_path=weights,
                expected_bytes=len(payload),
                audit_db=db,
                task="detectar_anomalia",
                profile="full",
                level=0,
            )

        # Cambio de longitud debe disparar size_mismatch
        weights.write_bytes(b"short")
        with pytest.raises(ManifestVerificationError, match="size_mismatch"):
            verify_model_artifact_or_raise(
                artifact_id="anomaly_onnx_v2",
                sha256_hex=expected_hash,
                artifact_path=weights,
                expected_bytes=len(payload),
                audit_db=db,
                task="detectar_anomalia",
                profile="full",
                level=0,
            )

        blocked_events = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type = 'manifest_gate_blocked'"
        ).fetchall()
        assert len(blocked_events) == 2
    finally:
        db.close()


def test_execute_reasoning_manifest_gate_attaches_hash_and_abstains_on_tamper(
    tmp_path: Path,
) -> None:
    weights = tmp_path / "model.onnx"
    payload = b"verified-model-bytes"
    weights.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    db = AuditDB(tmp_path / "audit.sqlite3")
    runner = BackendRunner(audit_db=db)
    manifest = ModelArtifactManifest(
        artifact_id="onnx_core",
        sha256_hex=digest,
        artifact_path=weights,
        expected_bytes=len(payload),
    )

    try:
        ok_res = execute_reasoning(
            function_name="detectar_anomalia",
            profile="full",
            level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=["Anomalía SMB detectada"],
            runner=runner,
            manifest=manifest,
        )
        assert ok_res.abstained is False
        assert ok_res.payload["manifest_sha256"] == digest

        # Corromper manteniendo el tamaño -> sha256_mismatch
        weights.write_bytes(b"x" * len(payload))
        bad_res = execute_reasoning(
            function_name="detectar_anomalia",
            profile="full",
            level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=["Anomalía SMB detectada"],
            runner=runner,
            manifest=manifest,
        )
        assert bad_res.abstained is True
        assert bad_res.abstention_reason is not None
        assert "sha256_mismatch" in bad_res.abstention_reason

        # Corromper alterando tamaño -> size_mismatch
        weights.write_bytes(b"bad")
        size_res = execute_reasoning(
            function_name="detectar_anomalia",
            profile="full",
            level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
            observed_facts=["Anomalía SMB detectada"],
            runner=runner,
            manifest=manifest,
        )
        assert size_res.abstained is True
        assert size_res.abstention_reason is not None
        assert "size_mismatch" in size_res.abstention_reason
    finally:
        db.close()


def test_native_parse_services_xml_edge_cases() -> None:
    empty_res = native_parse_services_xml("   ")
    assert empty_res["ok"] is False
    assert empty_res["reason"] == "empty_xml_input"

    sample_xml = """
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds"/>
          </port>
          <port protocol="tcp" portid="3389"/>
        </ports>
      </host>
    </nmaprun>
    """
    parsed = native_parse_services_xml(sample_xml)
    assert parsed["ok"] is True
    assert len(parsed["entries"]) == 2
    assert parsed["entries"][0]["service_name"] == "microsoft-ds"
    assert parsed["entries"][1]["port"] == 3389
    assert parsed["entries"][1]["service_name"] == "unknown"


def test_services_xml_to_evidence_refs_and_audit(tmp_path: Path) -> None:
    sample_xml = """
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds"/>
          </port>
          <port portid="3389"/>
        </ports>
      </host>
    </nmaprun>
    """
    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        refs, items = services_xml_to_evidence_refs(sample_xml, audit_db=db)
        assert [r.locator for r in refs] == ["tcp/445", "tcp/3389"]
        assert items[0]["service_name"] == "microsoft-ds"
        assert items[1]["service_name"] == "unknown"

        events = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type = 'services_xml_ingested'"
        ).fetchall()
        assert len(events) == 1

        with pytest.raises(RuntimeError, match="empty_xml_input"):
            services_xml_to_evidence_refs("   ", audit_db=db)
    finally:
        db.close()


def test_native_parse_json_and_logs_to_evidence_refs(tmp_path: Path) -> None:
    empty_json = native_parse_json_findings("  ")
    assert empty_json["ok"] is False
    assert empty_json["reason"] == "empty_json_input"

    empty_logs = native_parse_log_lines("\n\t")
    assert empty_logs["ok"] is False
    assert empty_logs["reason"] == "empty_log_input"

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        json_payload = '[{"name":"DC01.corp.local"},{"summary":"Unconstrained delegation"}]'
        j_refs, j_items = json_findings_to_evidence_refs(
            json_payload,
            source="bloodhound_json",
            max_items=1,
            audit_db=db,
        )
        assert len(j_refs) == 1
        assert j_refs[0].locator == "json[0]"
        assert j_items[0]["summary"] == "DC01.corp.local"

        raw_logs = "\n EventID=4624 host=dc01 \r\n\r\n EventID=4769 spn=MSSQLSvc \n"
        l_refs, l_items = log_lines_to_evidence_refs(
            raw_logs,
            source="sysmon",
            max_lines=10,
            audit_db=db,
        )
        assert [r.locator for r in l_refs] == ["sysmon:L2", "sysmon:L4"]
        assert l_items[1]["kind"] == "log_line"

        with pytest.raises(RuntimeError, match="empty_json_input"):
            json_findings_to_evidence_refs("", audit_db=db)

        with pytest.raises(RuntimeError, match="empty_log_input"):
            log_lines_to_evidence_refs("", audit_db=db)

        ingested = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type IN ('json_findings_ingested', 'log_lines_ingested')"
        ).fetchall()
        assert len(ingested) == 2

        blocked = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type IN ('json_ingest_blocked', 'log_ingest_blocked')"
        ).fetchall()
        assert len(blocked) == 2
    finally:
        db.close()


def test_analizar_evidencia_json_and_logs_redact_before_reasoning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.core_ai.contracts import FunctionResult
    from src.core_ai.functions import (
        FunctionAdapters,
        analizar_evidencia_json,
        analizar_evidencia_logs,
    )

    seen_calls: list[dict] = []

    def _fake_execute_reasoning(
        *,
        task: str,
        context: dict,
        profile: str,
        requested_level: ReasoningLevel,
        **kwargs,
    ):
        seen_calls.append({"task": task, "context": context})
        return FunctionResult(
            function_name=task,
            profile=profile,
            level_used=requested_level,
            observed_facts=["ok"],
            abstained=False,
            payload=context,
        )

    monkeypatch.setattr("src.core_ai.functions.execute_reasoning", _fake_execute_reasoning)

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        adapters = FunctionAdapters(runner=BackendRunner(audit_db=db))

        json_res = analizar_evidencia_json(
            '[{"name":"token=secreto_bh_001 host=10.10.0.9"}]',
            adapters,
            audit_db=db,
            source="bloodhound_json",
        )
        assert json_res.abstained is False
        assert [r.locator for r in json_res.evidence_refs] == ["json[0]"]

        logs_res = analizar_evidencia_logs(
            "EventID=4624 api_key=secreto_sysmon_777 src=10.10.0.9\n",
            adapters,
            audit_db=db,
            source="sysmon",
            mask_ipv4=True,
        )
        assert logs_res.abstained is False
        assert [r.locator for r in logs_res.evidence_refs] == ["sysmon:L1"]

        serialized = str(seen_calls)
        assert "secreto_bh_001" not in serialized
        assert "secreto_sysmon_777" not in serialized

        json_item = seen_calls[0]["context"]["items"][0]
        log_item = seen_calls[1]["context"]["items"][0]
        assert json_item["redaction_findings"] >= 1
        assert log_item["redaction_findings"] >= 1
        assert "secreto_sysmon_777" not in log_item["summary"]

        with pytest.raises(RuntimeError, match="empty_json_input"):
            analizar_evidencia_json("   ", adapters, audit_db=db)

        with pytest.raises(RuntimeError, match="empty_log_input"):
            analizar_evidencia_logs("   ", adapters, audit_db=db)
    finally:
        db.close()


def test_runtime_manifest_gate_missing_artifact_and_no_fallback(tmp_path: Path) -> None:
    missing_path = tmp_path / "missing_model.onnx"

    gate_missing = native_verify_manifest(
        artifact_id="missing_onnx",
        sha256_hex="0" * 64,
        artifact_path=str(missing_path),
        expected_bytes=128,
        allow_fallback=False,
    )
    assert gate_missing["allowed"] is False
    assert gate_missing["reason"] != "allowed"

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        with pytest.raises(ManifestVerificationError):
            verify_model_artifact_or_raise(
                artifact_id="missing_onnx",
                sha256_hex="0" * 64,
                artifact_path=missing_path,
                expected_bytes=128,
                audit_db=db,
                task="detectar_anomalia",
                profile="full",
                level=0,
            )

        blocked = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type = 'manifest_gate_blocked'"
        ).fetchall()
        assert len(blocked) == 1
    finally:
        db.close()


def test_analizar_evidencia_logs_masks_ipv4_when_enabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.core_ai.contracts import FunctionResult
    from src.core_ai.functions import FunctionAdapters, analizar_evidencia_logs

    captured: list[dict] = []

    def _fake_execute_reasoning(
        *,
        task: str,
        context: dict,
        profile: str,
        requested_level: ReasoningLevel,
        **kwargs,
    ):
        captured.append(context)
        return FunctionResult(
            function_name=task,
            profile=profile,
            level_used=requested_level,
            observed_facts=["ok"],
            abstained=False,
            payload=context,
        )

    monkeypatch.setattr("src.core_ai.functions.execute_reasoning", _fake_execute_reasoning)

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        adapters = FunctionAdapters(runner=BackendRunner(audit_db=db))
        res = analizar_evidencia_logs(
            "EventID=4624 src=10.10.0.9 token=secreto_ipv4_001\n",
            adapters,
            audit_db=db,
            source="sysmon",
            mask_ipv4=True,
        )
        assert res.abstained is False
        summary = captured[0]["items"][0]["summary"]
        assert "10.10.0.9" not in summary
        assert "secreto_ipv4_001" not in summary
        assert "[REDACTED_IP]" in summary
        assert "[REDACTED_SECRET]" in summary
    finally:
        db.close()
