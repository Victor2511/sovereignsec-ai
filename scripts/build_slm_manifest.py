from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.intelligence.slm.schemas import (
    QuantizationFormat,
    SLMArtifactManifest,
    SLMRuntimeBackend,
    compute_file_sha256,
)

DEFAULT_DATASET_MANIFEST = Path("data/datasets/prepared/dataset_manifest.json")
DEFAULT_DPO_MANIFEST = Path("data/datasets/prepared/dpo_batch_manifest.json")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_manifest(
    *,
    model_id: str,
    base_architecture: str,
    parameter_scale_b: float,
    runtime_backend: SLMRuntimeBackend,
    quantization: QuantizationFormat,
    artifact_path: Path,
    out_manifest_path: Path,
    dataset_manifest_path: Path,
    dpo_manifest_path: Path,
    context_window: int = 4096,
    allow_missing_artifact: bool = False,
) -> dict:
    ds_bytes = dataset_manifest_path.read_bytes()
    dataset_manifest_sha = _sha256_bytes(ds_bytes)

    dpo_meta = {}
    if dpo_manifest_path.is_file():
        dpo_meta = json.loads(dpo_manifest_path.read_text(encoding="utf-8"))
        parent_sha = str(dpo_meta.get("parent_dataset_manifest_sha256") or "").lower()
        if parent_sha and parent_sha != dataset_manifest_sha:
            raise ValueError("DPO parent manifest SHA mismatch against dataset_manifest.json")

    if artifact_path.is_file():
        sha256_hex = compute_file_sha256(artifact_path)
        expected_bytes = artifact_path.stat().st_size
    elif allow_missing_artifact:
        sha256_hex = "0" * 64
        expected_bytes = None
    else:
        raise FileNotFoundError(f"Artifact not found: {artifact_path}")

    manifest = SLMArtifactManifest(
        model_id=model_id,
        base_architecture=base_architecture,
        parameter_scale_b=parameter_scale_b,
        runtime_backend=runtime_backend,
        quantization=quantization,
        artifact_path=str(artifact_path),
        sha256_hex=sha256_hex,
        expected_bytes=expected_bytes,
        context_window=context_window,
        training_stages=["sft_lora", "dpo"],
        dataset_manifest_sha256=dataset_manifest_sha,
    )

    out_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = manifest.model_dump()
    if dpo_meta:
        payload["dpo_batch_id"] = dpo_meta.get("batch_id")
        payload["dpo_jsonl_sha256"] = dpo_meta.get("jsonl_sha256")

    out_manifest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera SLMArtifactManifest enlazado a datasets y DPO.")
    parser.add_argument("--model-id", default="sovereignsec-slm-3b-v1")
    parser.add_argument("--base-arch", default="qwen2.5-3b-instruct")
    parser.add_argument("--scale-b", type=float, default=3.0)
    parser.add_argument("--backend", default="llama_cpp", choices=["llama_cpp", "onnx_runtime", "gguf_merged"])
    parser.add_argument("--quant", default="Q4_K_M", choices=["Q4_K_M", "Q5_K_M", "Q8_0", "INT8", "FP16"])
    parser.add_argument("--artifact-path", type=Path, default=Path("models/slm/sovereignsec-slm-3b-q4_k_m.gguf"))
    parser.add_argument("--out", type=Path, default=Path("models/slm/manifest.json"))
    parser.add_argument("--dataset-manifest", type=Path, default=DEFAULT_DATASET_MANIFEST)
    parser.add_argument("--dpo-manifest", type=Path, default=DEFAULT_DPO_MANIFEST)
    parser.add_argument("--context-window", type=int, default=4096)
    parser.add_argument("--allow-missing-artifact", action="store_true")
    args = parser.parse_args()

    res = build_manifest(
        model_id=args.model_id,
        base_architecture=args.base_arch,
        parameter_scale_b=args.scale_b,
        runtime_backend=args.backend,
        quantization=args.quant,
        artifact_path=args.artifact_path,
        out_manifest_path=args.out,
        dataset_manifest_path=args.dataset_manifest,
        dpo_manifest_path=args.dpo_manifest,
        context_window=args.context_window,
        allow_missing_artifact=args.allow_missing_artifact,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
