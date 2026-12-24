from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from src.core_ai.contracts import ReasoningLevel
from src.core_ai.functions import (
    FunctionAdapters,
    detectar_anomalia,
    mapear_grc,
)
from src.core_ai.reasoning import (
    BackendRunner,
    ManifestVerificationError,
    ModelArtifactManifest,
    verify_model_artifact_or_raise,
)
from src.intelligence.kernels_bridge import (
    NativeKernelBridge,
    default_kernel_library_path,
)
from src.storage.audit_db import AuditDB


class _StaticRetriever:
    def __init__(self, hits: list[dict[str, Any]]) -> None:
        self._hits = hits

    def retrieve(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        return self._hits[:top_k]


def _write_fake_onnx(path: Path, payload: bytes) -> str:
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def test_e2e_manifest_fail_closed_blocks_tampered_artifact(tmp_path: Path) -> None:
    db = AuditDB(":memory:")
    runner = BackendRunner(audit_db=db)

    artifact_path = tmp_path / "anomaly_detector.onnx"
    real_sha = _write_fake_onnx(artifact_path, b"onnx-weights-v2-valid")
    tampered_sha = "0" * 64
    assert tampered_sha != real_sha

    manifest = ModelArtifactManifest(
        artifact_id="onnx_anomaly_v2",
        sha256_hex=tampered_sha,
        artifact_path=artifact_path,
        expected_bytes=artifact_path.stat().st_size,
        allow_fallback=False,
    )

    with pytest.raises(ManifestVerificationError):
        verify_model_artifact_or_raise(
            artifact_id=manifest.artifact_id,
            sha256_hex=manifest.sha256_hex,
            artifact_path=manifest.artifact_path,
            expected_bytes=manifest.expected_bytes,
            allow_fallback=manifest.allow_fallback,
            audit_db=db,
            task="detectar_anomalia",
            profile="full",
            level=int(ReasoningLevel.LEVEL_0_DETERMINISTIC),
        )

    blocked_rows = db._conn.execute(
        "SELECT event_type FROM audit_events WHERE event_type = 'manifest_gate_blocked'"
    ).fetchall()
    assert len(blocked_rows) >= 1

    # Con SHA-256 válido debe pasar y persistir manifest_sha256 en payload
    valid_manifest = ModelArtifactManifest(
        artifact_id="onnx_anomaly_v2",
        sha256_hex=real_sha,
        artifact_path=artifact_path,
        expected_bytes=artifact_path.stat().st_size,
        allow_fallback=False,
    )
    res = runner.run_onnx(
        "detectar_anomalia",
        {"host": "srv01", "embedding": [1.0, 0.0], "baseline_embedding": [1.0, 0.0]},
        manifest=valid_manifest,
        profile="full",
        level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
    )
    assert res.abstained is False
    assert res.payload.get("manifest_sha256") == real_sha

    db.close()


def test_e2e_onnx_runner_plus_kernel_bridge_and_audit(tmp_path: Path) -> None:
    db = AuditDB(":memory:")
    runner = BackendRunner(audit_db=db)

    artifact_path = tmp_path / "safety_classifier.onnx"
    sha_hex = _write_fake_onnx(artifact_path, b"onnx-safety-weights-v2")
    manifest = ModelArtifactManifest(
        artifact_id="onnx_safety_v2",
        sha256_hex=sha_hex,
        artifact_path=artifact_path,
        allow_fallback=False,
    )
    verify_model_artifact_or_raise(
        artifact_id=manifest.artifact_id,
        sha256_hex=manifest.sha256_hex,
        artifact_path=manifest.artifact_path,
        allow_fallback=manifest.allow_fallback,
        audit_db=db,
        task="e2e_smoke",
    )

    lib_path = default_kernel_library_path()
    bridge = (
        NativeKernelBridge(lib_path)
        if lib_path.exists()
        else NativeKernelBridge(tmp_path / "missing_kernels.bin")
    )

    adapters = FunctionAdapters(runner=runner, kernel_bridge=bridge)

    res_anom = detectar_anomalia(
        {
            "host": "dc01.corp.local",
            "embedding": [1.0, 0.0, 0.0],
            "baseline_embedding": [0.0, 1.0, 0.0],
        },
        adapters,
        profile="lite",
        level=ReasoningLevel.LEVEL_0_DETERMINISTIC,
        audit_db=db,
    )
    assert res_anom.function_name == "detectar_anomalia"
    assert res_anom.abstained is False
    assert res_anom.payload["kernel_similarity"]["cosine_f32"] == pytest.approx(0.0, abs=1e-5)

    retriever = _StaticRetriever(
        [
            {"control_id": "AC-2", "framework": "NIST-800-53", "embedding": [1.0, 0.0, 0.0]},
            {"control_id": "IR-4", "framework": "NIST-800-53", "embedding": [0.8, 0.6, 0.0]},
        ]
    )
    adapters_grc = FunctionAdapters(
        runner=runner,
        retriever=retriever,
        kernel_bridge=bridge,
    )
    res_grc = mapear_grc(
        "control de acceso y respuesta",
        adapters_grc,
        top_k=2,
        query_embedding=[1.0, 0.0, 0.0],
        audit_db=db,
    )
    assert res_grc.function_name == "mapear_grc"
    assert res_grc.abstained is False
    scores = res_grc.payload["kernel_similarity"]["scores"]
    assert scores[0]["id"] == "AC-2"

    kernel_events = db._conn.execute(
        "SELECT event_type, task, details_json FROM audit_events WHERE task IN ('detectar_anomalia', 'mapear_grc')"
    ).fetchall()
    assert len(kernel_events) >= 2
    expected_event = "kernel_bridge_native" if bridge.status.available else "kernel_bridge_fallback"
    assert any(row["event_type"] == expected_event for row in kernel_events)

    db.close()
