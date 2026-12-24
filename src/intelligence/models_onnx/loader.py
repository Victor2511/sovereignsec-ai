from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable, Literal

from src.core_ai.reasoning import verify_model_artifact_or_raise
from src.storage.audit_db import AuditDB

SessionFactory = Callable[[Path, list[str]], Any]


@dataclass(frozen=True)
class OnnxManifestEntry:
    artifact_id: str
    sha256_hex: str
    artifact_path: Path
    expected_bytes: int | None = None
    providers_full: tuple[str, ...] = ("CUDAExecutionProvider", "CPUExecutionProvider")
    providers_lite: tuple[str, ...] = ("CPUExecutionProvider",)


def load_manifest_entry(manifest_json: Path) -> OnnxManifestEntry:
    data = json.loads(manifest_json.read_text(encoding="utf-8"))
    raw_path = Path(data["artifact_path"])
    resolved_path = (
        raw_path if raw_path.is_absolute() else (manifest_json.parent / raw_path).resolve()
    )
    return OnnxManifestEntry(
        artifact_id=str(data["artifact_id"]),
        sha256_hex=str(data["sha256_hex"]).strip().lower(),
        artifact_path=resolved_path,
        expected_bytes=data.get("expected_bytes"),
        providers_full=tuple(
            data.get("providers_full", ["CUDAExecutionProvider", "CPUExecutionProvider"])
        ),
        providers_lite=tuple(data.get("providers_lite", ["CPUExecutionProvider"])),
    )


def _default_session_factory(artifact_path: Path, providers: list[str]) -> Any:
    try:
        import onnxruntime as ort  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("onnxruntime_not_installed") from exc

    available = set(ort.get_available_providers())
    selected = [p for p in providers if p in available] or ["CPUExecutionProvider"]

    sess_options = ort.SessionOptions()
    sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(
        str(artifact_path),
        sess_options=sess_options,
        providers=selected,
    )


class VerifiedOnnxRunner:
    def __init__(
        self,
        entry: OnnxManifestEntry,
        *,
        audit_db: AuditDB | None = None,
        profile: Literal["full", "lite"] = "full",
        task: str = "onnx_inference",
        session_factory: SessionFactory | None = None,
    ) -> None:
        self.entry = entry
        self.profile = profile
        self.task = task
        self.verified_sha256 = verify_model_artifact_or_raise(
            artifact_id=entry.artifact_id,
            sha256_hex=entry.sha256_hex,
            artifact_path=entry.artifact_path,
            expected_bytes=entry.expected_bytes,
            audit_db=audit_db,
            task=task,
            profile=profile,
            level=0,
        )
        desired = list(
            entry.providers_full if profile == "full" else entry.providers_lite
        )
        factory = session_factory or _default_session_factory
        self._session = factory(entry.artifact_path, desired)

    def run(self, feeds: dict[str, Any]) -> list[Any]:
        output_names = [out.name for out in self._session.get_outputs()]
        return self._session.run(output_names, feeds)


class OnnxAnomalyDetector:
    def __init__(
        self,
        runner: VerifiedOnnxRunner,
        *,
        input_name: str = "input",
        feature_builder: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self._runner = runner
        self._input_name = input_name
        self._feature_builder = feature_builder

    def score(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        features = (
            self._feature_builder(telemetry)
            if self._feature_builder is not None
            else [[float(telemetry.get("event_count", 0.0))]]
        )
        outputs = self._runner.run({self._input_name: features})
        raw_score = outputs[0][0] if outputs and len(outputs[0]) > 0 else 0.0
        score_val = float(raw_score[0] if isinstance(raw_score, (list, tuple)) else raw_score)
        return {
            "artifact_id": self._runner.entry.artifact_id,
            "manifest_sha256": self._runner.verified_sha256,
            "anomaly_score": score_val,
        }


class OnnxSafetyClassifier:
    def __init__(
        self,
        runner: VerifiedOnnxRunner,
        *,
        input_name: str = "input",
        feature_builder: Callable[[str, dict[str, Any]], Any] | None = None,
    ) -> None:
        self._runner = runner
        self._input_name = input_name
        self._feature_builder = feature_builder

    def evaluate(self, text: str, metadata: dict[str, Any]) -> dict[str, Any]:
        features = (
            self._feature_builder(text, metadata)
            if self._feature_builder is not None
            else [[float(len(text))]]
        )
        outputs = self._runner.run({self._input_name: features})
        raw_score = outputs[0][0] if outputs and len(outputs[0]) > 0 else 0.0
        score_val = float(raw_score[0] if isinstance(raw_score, (list, tuple)) else raw_score)
        return {
            "artifact_id": self._runner.entry.artifact_id,
            "manifest_sha256": self._runner.verified_sha256,
            "risk_score": score_val,
        }
