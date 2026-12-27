from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _build_linear_classifier_onnx(
    out_path: Path,
    *,
    seq_len: int,
    num_classes: int,
    seed: int,
    opset: int = 13,
) -> None:
    import onnx
    from onnx import TensorProto, helper, numpy_helper

    rng = np.random.default_rng(seed)
    # Proyección ligera sobre media normalizada de embeddings de caracteres/tokens (placeholder inicial)
    emb_table = (rng.standard_normal((256, 32)) * 0.05).astype(np.float32)
    proj_w = (rng.standard_normal((32, num_classes)) * 0.1).astype(np.float32)
    proj_b = np.zeros((num_classes,), dtype=np.float32)

    input_ids = helper.make_tensor_value_info("input_ids", TensorProto.INT64, [1, seq_len])
    logits = helper.make_tensor_value_info("logits", TensorProto.FLOAT, [1, num_classes])

    t_emb = numpy_helper.from_array(emb_table, name="emb_table")
    t_w = numpy_helper.from_array(proj_w, name="proj_w")
    t_b = numpy_helper.from_array(proj_b, name="proj_b")
    t_mod = numpy_helper.from_array(np.array(256, dtype=np.int64), name="vocab_mod")

    nodes = [
        helper.make_node("Mod", ["input_ids", "vocab_mod"], ["ids_mod"], fmod=0),
        helper.make_node("Gather", ["emb_table", "ids_mod"], ["gathered"], axis=0),
        helper.make_node("ReduceMean", ["gathered"], ["pooled"], axes=[1], keepdims=0),
        helper.make_node("MatMul", ["pooled", "proj_w"], ["matmul_out"]),
        helper.make_node("Add", ["matmul_out", "proj_b"], ["logits"]),
    ]

    graph = helper.make_graph(
        nodes,
        out_path.stem,
        [input_ids],
        [logits],
        initializer=[t_emb, t_w, t_b, t_mod],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", opset)])
    model.ir_version = 9
    onnx.checker.check_model(model)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(model, str(out_path))


def _write_manifest(
    *,
    model_path: Path,
    model_name: str,
    seq_len: int,
    output_shape: list[int],
    extra: dict[str, object],
) -> Path:
    manifest_path = model_path.parent / f"{model_name}_manifest.json"
    payload = {
        "name": model_name,
        "artifact": model_path.name,
        "sha256": _sha256_file(model_path),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "synthetic_bootstrap",
        "inputs": [{"name": "input_ids", "dtype": "int64", "shape": [1, seq_len]}],
        "outputs": [{"name": "logits", "dtype": "float32", "shape": output_shape}],
        **extra,
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Exporta modelos ONNX bootstrap y manifiestos SHA-256")
    parser.add_argument("--out-dir", default="models/onnx", help="Directorio destino de artefactos ONNX")
    parser.add_argument("--seq-len", type=int, default=64, help="Longitud de secuencia para router/guard")
    parser.add_argument("--rerank-len", type=int, default=96, help="Longitud de secuencia para reranker")
    parser.add_argument("--opset", type=int, default=13, help="Versión de opset ONNX (por defecto 13)")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    specs = [
        ("router", 5, 101, args.seq_len, {"labels": ["red_team", "blue_team", "ai_safety", "grc", "general"]}),
        ("safety_guard", 1, 202, args.seq_len, {"calibration": "sigmoid_risk_score"}),
        ("reranker", 1, 303, args.rerank_len, {"calibration": "sigmoid_relevance"}),
    ]

    for name, num_classes, seed, seq_len, meta in specs:
        onnx_path = out_dir / f"{name}.onnx"
        _build_linear_classifier_onnx(
            onnx_path,
            seq_len=seq_len,
            num_classes=num_classes,
            seed=seed,
            opset=args.opset,
        )
        manifest_path = _write_manifest(
            model_path=onnx_path,
            model_name=name,
            seq_len=seq_len,
            output_shape=[1, num_classes],
            extra=meta,
        )
        print(f"[OK] {onnx_path} -> {manifest_path}")


if __name__ == "__main__":
    main()
