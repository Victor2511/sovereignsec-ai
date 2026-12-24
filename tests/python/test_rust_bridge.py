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
    native_parse_services_xml,
    native_redact_text,
    native_verify_manifest,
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
    from src.storage.native_bridge import services_xml_to_evidence_refs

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
