from pathlib import Path

from src.storage.audit_db import AuditDB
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
