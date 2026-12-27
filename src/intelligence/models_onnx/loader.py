from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import onnxruntime as ort  # type: ignore
except ImportError:  # pragma: no cover
    ort = None


@dataclass(frozen=True)
class LoadedOnnxModel:
    name: str
    model_path: Path
    session: Any
    providers_active: tuple[str, ...]
    sha256: str
    load_ms: float


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def select_providers(profile: str = "full") -> list[str]:
    if ort is None:
        return []
    available = set(ort.get_available_providers())
    if profile == "full" and "CUDAExecutionProvider" in available:
        return ["CUDAExecutionProvider", "CPUExecutionProvider"]
    return ["CPUExecutionProvider"]


def load_onnx_session(
    name: str,
    model_path: str | Path,
    *,
    profile: str = "full",
    manifest_path: str | Path | None = None,
    intra_op_threads: int = 4,
    verify_sha256: bool = True,
) -> LoadedOnnxModel:
    if ort is None:
        raise RuntimeError("onnxruntime no está instalado en el entorno actual.")

    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Modelo ONNX no encontrado para '{name}': {path}")

    digest = _sha256_file(path)
    if verify_sha256 and manifest_path is not None:
        m_path = Path(manifest_path)
        if m_path.is_file():
            manifest = json.loads(m_path.read_text(encoding="utf-8"))
            expected = manifest.get("sha256")
            if expected and expected.lower() != digest.lower():
                raise ValueError(f"Hash SHA-256 inválido para {name}: esperado {expected}, obtenido {digest}")

    t0 = time.perf_counter()
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = max(1, intra_op_threads)
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

    providers = select_providers(profile=profile)
    session = ort.InferenceSession(str(path), sess_options=opts, providers=providers)
    active = tuple(session.get_providers())
    load_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return LoadedOnnxModel(
        name=name,
        model_path=path,
        session=session,
        providers_active=active,
        sha256=digest,
        load_ms=load_ms,
    )
