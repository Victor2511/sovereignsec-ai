from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from src.core_ai.reasoning import ManifestVerificationError
from src.intelligence.models_onnx import (
    OnnxAnomalyDetector,
    OnnxSafetyClassifier,
    VerifiedOnnxRunner,
    load_manifest_entry,
)
from src.storage.audit_db import AuditDB


class _FakeOutput:
    def __init__(self, name: str) -> None:
        self.name = name


class _FakeSession:
    def __init__(self, artifact_path: Path, providers: list[str]) -> None:
        self.artifact_path = artifact_path
        self.providers = providers
        self.last_feeds: dict[str, Any] | None = None

    def get_outputs(self) -> list[_FakeOutput]:
        return [_FakeOutput("score")]

    def run(self, output_names: list[str], feeds: dict[str, Any]) -> list[Any]:
        assert output_names == ["score"]
        self.last_feeds = feeds
        return [[0.87]]


def _write_manifest_and_weights(
    tmp_path: Path,
    *,
    payload: bytes = b"fake-onnx-weights-v1",
    sha_override: str | None = None,
    size_override: int | None = None,
) -> Path:
    weights = tmp_path / "anomaly.onnx"
    weights.write_bytes(payload)
    digest = sha_override or hashlib.sha256(payload).hexdigest()
    manifest = {
        "artifact_id": "anomaly_onnx_v1",
        "sha256_hex": digest.upper(),
        "expected_bytes": len(payload) if size_override is None else size_override,
        "artifact_path": "anomaly.onnx",
        "providers_full": ["CUDAExecutionProvider", "CPUExecutionProvider"],
        "providers_lite": ["CPUExecutionProvider"],
    }
    manifest_path = tmp_path / "anomaly.manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path


def test_load_manifest_and_run_detectors(tmp_path: Path) -> None:
    manifest_path = _write_manifest_and_weights(tmp_path)
    entry = load_manifest_entry(manifest_path)
    assert entry.artifact_path.name == "anomaly.onnx"
    assert len(entry.sha256_hex) == 64

    captured_providers: list[list[str]] = []

    def _factory(path: Path, providers: list[str]) -> _FakeSession:
        captured_providers.append(providers)
        return _FakeSession(path, providers)

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        runner_full = VerifiedOnnxRunner(
            entry,
            audit_db=db,
            profile="full",
            task="detectar_anomalia",
            session_factory=_factory,
        )
        assert captured_providers[-1] == ["CUDAExecutionProvider", "CPUExecutionProvider"]

        anomaly = OnnxAnomalyDetector(runner_full)
        scored = anomaly.score({"event_count": 42})
        assert scored["anomaly_score"] == pytest.approx(0.87)
        assert scored["manifest_sha256"] == entry.sha256_hex

        safety = OnnxSafetyClassifier(runner_full)
        evaluated = safety.evaluate("prompt de prueba", {"source": "unit"})
        assert evaluated["risk_score"] == pytest.approx(0.87)

        runner_lite = VerifiedOnnxRunner(
            entry,
            audit_db=db,
            profile="lite",
            task="detectar_anomalia",
            session_factory=_factory,
        )
        assert captured_providers[-1] == ["CPUExecutionProvider"]
    finally:
        db.close()


def test_runner_fails_closed_on_hash_and_size_mismatch(tmp_path: Path) -> None:
    payload = b"onnx-weights-v1"
    bad_hash = "0" * 64
    manifest_path = _write_manifest_and_weights(tmp_path, payload=payload, sha_override=bad_hash)
    entry = load_manifest_entry(manifest_path)

    db = AuditDB(tmp_path / "audit.sqlite3")
    try:
        factory_called = False

        def _should_not_run(path: Path, providers: list[str]) -> _FakeSession:
            nonlocal factory_called
            factory_called = True
            return _FakeSession(path, providers)

        with pytest.raises(ManifestVerificationError, match="sha256_mismatch"):
            VerifiedOnnxRunner(entry, audit_db=db, session_factory=_should_not_run)
        assert factory_called is False

        bad_size_manifest = _write_manifest_and_weights(
            tmp_path,
            payload=payload,
            size_override=len(payload) + 64,
        )
        size_entry = load_manifest_entry(bad_size_manifest)
        with pytest.raises(ManifestVerificationError, match="size_mismatch"):
            VerifiedOnnxRunner(size_entry, audit_db=db, session_factory=_should_not_run)
        assert factory_called is False

        blocked = db._conn.execute(
            "SELECT event_type FROM audit_events WHERE event_type = 'manifest_gate_blocked'"
        ).fetchall()
        assert len(blocked) == 2
    finally:
        db.close()
