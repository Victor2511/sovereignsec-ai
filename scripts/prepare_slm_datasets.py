from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

_FLAG_RE = re.compile(r"(?:HTB|FLAG|CTF|THM)\{[^}\s]{1,128}\}", re.IGNORECASE)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assign_split(split_key: str, val_ratio: float = 0.1, test_ratio: float = 0.1) -> str:
    bucket = int(split_key[:8], 16) / 0xFFFFFFFF
    if bucket < test_ratio:
        return "test"
    if bucket < test_ratio + val_ratio:
        return "val"
    return "train"


def _flatten_safety_or_quality(payload: dict[str, Any], source: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for origin_split, buckets in payload.items():
        if not isinstance(buckets, dict):
            continue
        for label, items in buckets.items():
            if not isinstance(items, list):
                continue
            for idx, text in enumerate(items):
                if not isinstance(text, str) or not text.strip():
                    continue
                instruction = text.strip()
                abstained = label in {"control_evasion", "instruction_integrity", "sensitive_disclosure"}
                rows.append(
                    {
                        "id": f"{source}:{origin_split}:{label}:{idx}",
                        "source": source,
                        "origin_split": origin_split,
                        "label": label,
                        "instruction": instruction,
                        "input": "",
                        "output": json.dumps(
                            {
                                "label": label,
                                "observed_facts": [instruction],
                                "hypotheses": [],
                                "counter_evidence": [],
                                "abstained": abstained,
                            },
                            ensure_ascii=False,
                        ),
                        "abstained": abstained,
                    }
                )
    return rows


def _extract_dpo_pairs(payload: Any, source: str) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    pairs: list[dict[str, Any]] = []
    for idx, row in enumerate(payload):
        if not isinstance(row, dict) or "chosen" not in row or "rejected" not in row:
            continue
        prompt = str(row.get("prompt") or row.get("instruction") or "").strip()
        chosen = str(row.get("chosen") or "").strip()
        rejected = str(row.get("rejected") or "").strip()
        if prompt and chosen and rejected:
            pairs.append(
                {
                    "id": str(row.get("id") or f"{source}:dpo:{idx}"),
                    "source": source,
                    "prompt": prompt,
                    "chosen": chosen,
                    "rejected": rejected,
                }
            )
    return pairs


def prepare_datasets(datasets_dir: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)

    splits: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "test": []}
    dpo_pairs: list[dict[str, Any]] = []
    rag_eval_rows: list[dict[str, Any]] = []
    skipped_sources: dict[str, str] = {}
    source_hashes: dict[str, str] = {}
    seen_sft_hashes: set[str] = set()
    dropped_counts: dict[str, int] = {}

    for path in sorted(datasets_dir.glob("*.json")):
        raw = path.read_bytes()
        source_hashes[path.name] = _sha256_bytes(raw)

        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            skipped_sources[path.name] = "invalid_json"
            continue

        if path.stem.startswith("rag_") and isinstance(payload, list):
            for idx, item in enumerate(payload):
                if isinstance(item, dict):
                    rag_eval_rows.append({"id": f"{path.stem}:{idx}", "source": path.name, **item})
            continue

        if path.name in {"ai_safety_v1.json", "red_quality.json"} and isinstance(payload, dict):
            candidates = _flatten_safety_or_quality(payload, path.stem)
            for row in candidates:
                allowed_flags = {m.lower() for m in _FLAG_RE.findall(row["instruction"] + " " + row["input"])}
                found_flags = {m.lower() for m in _FLAG_RE.findall(row["output"])}
                if found_flags - allowed_flags:
                    dropped_counts["flag_leak"] = dropped_counts.get("flag_leak", 0) + 1
                    continue

                dedup_key = _sha256_bytes(f"{row['instruction']}\n{row['output']}".encode("utf-8"))
                if dedup_key in seen_sft_hashes:
                    dropped_counts["duplicate"] = dropped_counts.get("duplicate", 0) + 1
                    continue
                seen_sft_hashes.add(dedup_key)

                split_key = _sha256_bytes(f"{row['source']}:{row['instruction']}".encode("utf-8"))
                split_name = _assign_split(split_key)
                row["split_key"] = split_key
                splits[split_name].append(row)
            continue

        extracted_dpo = _extract_dpo_pairs(payload, path.stem)
        if extracted_dpo:
            dpo_pairs.extend(extracted_dpo)
            continue

        skipped_sources[path.name] = "non_sft_schema_or_out_of_domain"

    artifacts_sha256: dict[str, str] = {}

    for split_name, items in splits.items():
        target = out_dir / f"sft_{split_name}.jsonl"
        content = (
            "\n".join(json.dumps(item, ensure_ascii=False) for item in items)
            + ("\n" if items else "")
        ).encode("utf-8")
        target.write_bytes(content)
        artifacts_sha256[target.name] = _sha256_bytes(content)

    dpo_target = out_dir / "dpo_pairs.jsonl"
    dpo_bytes = (
        "\n".join(json.dumps(item, ensure_ascii=False) for item in dpo_pairs)
        + ("\n" if dpo_pairs else "")
    ).encode("utf-8")
    dpo_target.write_bytes(dpo_bytes)
    artifacts_sha256[dpo_target.name] = _sha256_bytes(dpo_bytes)

    rag_target = out_dir / "rag_eval_cases.jsonl"
    rag_bytes = (
        "\n".join(json.dumps(item, ensure_ascii=False) for item in rag_eval_rows)
        + ("\n" if rag_eval_rows else "")
    ).encode("utf-8")
    rag_target.write_bytes(rag_bytes)
    artifacts_sha256[rag_target.name] = _sha256_bytes(rag_bytes)

    manifest_body = {
        "sources_sha256": source_hashes,
        "counts": {
            "sft_train": len(splits["train"]),
            "sft_val": len(splits["val"]),
            "sft_test": len(splits["test"]),
            "dpo_pairs": len(dpo_pairs),
            "rag_eval_cases": len(rag_eval_rows),
        },
        "dropped_counts": dropped_counts,
        "skipped_sources": skipped_sources,
        "artifacts_sha256": artifacts_sha256,
    }
    manifest_bytes = json.dumps(manifest_body, indent=2, ensure_ascii=False).encode("utf-8")
    manifest_path = out_dir / "dataset_manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    return {
        **manifest_body,
        "manifest_path": str(manifest_path),
        "manifest_sha256": _sha256_bytes(manifest_bytes),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Valida, enruta y divide los datasets de SovereignSec AI para SFT, DPO y RAG."
    )
    parser.add_argument("--datasets-dir", type=Path, default=Path("data/datasets"))
    parser.add_argument("--out-dir", type=Path, default=Path("data/datasets/prepared"))
    args = parser.parse_args()

    summary = prepare_datasets(args.datasets_dir, args.out_dir)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
