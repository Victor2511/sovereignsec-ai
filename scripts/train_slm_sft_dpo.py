from __future__ import annotations

import argparse
import gc
import hashlib
import inspect
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.intelligence.slm.schemas import DPOBatchManifest, DPOPreferencePair


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [
        json.loads(ln)
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]


def verify_prepared_inputs(
    prepared_dir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[DPOPreferencePair]]:
    manifest_path = prepared_dir / "dataset_manifest.json"
    dpo_manifest_path = prepared_dir / "dpo_batch_manifest.json"
    if not manifest_path.is_file() or not dpo_manifest_path.is_file():
        raise FileNotFoundError("Missing dataset_manifest.json or dpo_batch_manifest.json")

    ds_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_hashes: dict[str, str] = ds_manifest.get("artifacts_sha256") or {}

    for fname in ("sft_train.jsonl", "sft_val.jsonl"):
        fpath = prepared_dir / fname
        if not fpath.is_file() or _sha256_file(fpath) != expected_hashes.get(fname):
            raise ValueError(f"Hash mismatch for {fname}")

    dpo_manifest = DPOBatchManifest.model_validate_json(
        dpo_manifest_path.read_text(encoding="utf-8")
    )
    dpo_path = prepared_dir / "dpo_pairs.jsonl"
    if not dpo_path.is_file() or _sha256_file(dpo_path) != dpo_manifest.jsonl_sha256:
        raise ValueError("Hash mismatch for dpo_pairs.jsonl")

    dpo_pairs = [DPOPreferencePair.model_validate(row) for row in _load_jsonl(dpo_path)]
    return (
        _load_jsonl(prepared_dir / "sft_train.jsonl"),
        _load_jsonl(prepared_dir / "sft_val.jsonl"),
        dpo_pairs,
    )


def _format_sft_text(row: dict[str, Any], tokenizer: Any | None = None) -> str:
    instruction = str(row.get("instruction") or "").strip()
    ctx = str(row.get("input") or "").strip()
    output = str(row.get("output") or "").strip()
    ctx_section = f"\nContexto saneado:\n{ctx}" if ctx else ""
    system_msg = (
        "Responde en JSON válido con separación epistémica y abstención fail-closed."
    )
    user_msg = f"{instruction}{ctx_section}"

    if tokenizer is not None and getattr(tokenizer, "chat_template", None):
        messages = [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": user_msg},
            {"role": "assistant", "content": output},
        ]
        return tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=False
        )

    return (
        f"### Sistema\n{system_msg}\n"
        f"### Instrucción\n{user_msg}\n"
        f"### Respuesta\n{output}"
    )


def _format_dpo_row(pair: DPOPreferencePair, tokenizer: Any) -> dict[str, str]:
    """Formatea prompt y completions con chat template para evitar merges en la frontera."""
    system_msg = (
        "Responde en JSON válido con separación epistémica y abstención fail-closed."
    )
    prompt_text = pair.prompt.rstrip()

    if getattr(tokenizer, "chat_template", None):
        rendered_prompt = tokenizer.apply_chat_template(
            [
                {"role": "system", "content": system_msg},
                {"role": "user", "content": prompt_text},
            ],
            tokenize=False,
            add_generation_prompt=True,
        )
        eos = tokenizer.eos_token or ""
        chosen_text = f"{pair.chosen.lstrip()}{eos}"
        rejected_text = f"{pair.rejected.lstrip()}{eos}"
        return {
            "prompt": rendered_prompt,
            "chosen": chosen_text,
            "rejected": rejected_text,
        }

    return {
        "prompt": f"### Sistema\n{system_msg}\n### Instrucción\n{prompt_text}\n### Respuesta\n",
        "chosen": pair.chosen.lstrip(),
        "rejected": pair.rejected.lstrip(),
    }


def _configure_windows_kernel_guard(local_files_only: bool) -> None:
    """Bloquea la kernelización del Hub (liger-kernels/rotary/activation) en Windows sin Triton."""
    import types

    os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"
    os.environ["TRANSFORMERS_NO_ADVISORY_WARNINGS"] = "1"
    if local_files_only:
        os.environ["HF_HUB_OFFLINE"] = "1"

    try:
        import transformers.integrations.hub_kernels as hub_kernels

        def _skip_kernelize(model: Any, *args: Any, **kwargs: Any) -> Any:
            return model

        hub_kernels.kernelize = _skip_kernelize  # type: ignore[attr-defined]
    except Exception:
        pass

    try:
        import kernels._internals.layer.layer as kernels_layer

        def _skip_kernelize_layer(*args: Any, **kwargs: Any) -> None:
            return None

        kernels_layer.kernelize_layer = _skip_kernelize_layer  # type: ignore[attr-defined]
    except Exception:
        pass

    for mod_name in (
        "liger_kernel",
        "liger_kernel.transformers",
        "liger_kernel.transformers.fused_linear_cross_entropy",
    ):
        sys.modules.setdefault(mod_name, types.ModuleType(mod_name))


def _load_model_kwargs(
    *,
    dtype: Any,
    device_map: str | dict[str, Any],
    local_files_only: bool,
    quantization_config: Any = None,
) -> dict[str, Any]:
    import transformers

    kwargs: dict[str, Any] = {
        "device_map": device_map,
        "dtype": dtype,
        "local_files_only": local_files_only,
        "attn_implementation": "sdpa",
    }
    if quantization_config is not None:
        kwargs["quantization_config"] = quantization_config

    from_pretrained_params = inspect.signature(
        transformers.AutoModelForCausalLM.from_pretrained
    ).parameters
    if "use_kernels" in from_pretrained_params:
        kwargs["use_kernels"] = False
    return kwargs


def _build_trainer_config(config_cls: Any, kwargs: dict[str, Any]) -> Any:
    params = inspect.signature(config_cls.__init__).parameters
    filtered = {k: v for k, v in kwargs.items() if k in params}
    for flag in ("use_liger_kernel", "use_liger"):
        if flag in params:
            filtered[flag] = False
    return config_cls(**filtered)


def _release_cuda(objs: list[Any]) -> None:
    import torch

    for obj in objs:
        del obj
    gc.collect()
    torch.cuda.empty_cache()


def _execute_qlora_and_dpo(
    *,
    base_model: str,
    train_rows: list[dict[str, Any]],
    val_rows: list[dict[str, Any]],
    dpo_pairs: list[DPOPreferencePair],
    out_dir: Path,
    lora_r: int,
    lora_alpha: int,
    dpo_beta: float,
    max_seq_len: int,
    sft_epochs: int,
    dpo_epochs: int,
    merge_adapter: bool,
    local_files_only: bool,
) -> dict[str, Any]:
    _configure_windows_kernel_guard(local_files_only)

    import torch
    from datasets import Dataset
    from peft import LoraConfig, PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import DPOConfig, DPOTrainer, SFTConfig, SFTTrainer

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA not available; QLoRA 4-bit requires GPU")

    torch.cuda.reset_peak_memory_stats()

    compute_dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=compute_dtype,
    )

    tokenizer = AutoTokenizer.from_pretrained(
        base_model,
        use_fast=True,
        local_files_only=local_files_only,
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    # --- Fase SFT ---
    sft_base_model = AutoModelForCausalLM.from_pretrained(
        base_model,
        **_load_model_kwargs(
            dtype=compute_dtype,
            device_map="auto",
            local_files_only=local_files_only,
            quantization_config=bnb_config,
        ),
    )
    sft_base_model = prepare_model_for_kbit_training(sft_base_model)

    peft_config = LoraConfig(
        r=lora_r,
        lora_alpha=lora_alpha,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=[
            "q_proj",
            "k_proj",
            "v_proj",
            "o_proj",
            "gate_proj",
            "up_proj",
            "down_proj",
        ],
    )

    train_ds = Dataset.from_list(
        [{"text": _format_sft_text(r, tokenizer)} for r in train_rows]
    )
    val_ds = Dataset.from_list(
        [{"text": _format_sft_text(r, tokenizer)} for r in val_rows]
    )

    sft_dir = out_dir / "sft_lora"
    sft_args = _build_trainer_config(
        SFTConfig,
        {
            "output_dir": str(sft_dir),
            "dataset_text_field": "text",
            "max_seq_length": max_seq_len,
            "per_device_train_batch_size": 1,
            "per_device_eval_batch_size": 1,
            "gradient_accumulation_steps": 8,
            "num_train_epochs": sft_epochs,
            "learning_rate": 2e-4,
            "lr_scheduler_type": "cosine",
            "warmup_ratio": 0.05,
            "logging_steps": 10,
            "save_strategy": "epoch",
            "eval_strategy": "epoch" if len(val_ds) > 0 else "no",
            "fp16": compute_dtype == torch.float16,
            "bf16": compute_dtype == torch.bfloat16,
            "activation_checkpointing": True,
            "gradient_checkpointing": True,
            "optim": "paged_adamw_8bit",
            "report_to": "none",
        },
    )

    sft_trainer = SFTTrainer(
        model=sft_base_model,
        args=sft_args,
        train_dataset=train_ds,
        eval_dataset=val_ds if len(val_ds) > 0 else None,
        processing_class=tokenizer,
        peft_config=peft_config,
    )
    sft_trainer.train()
    sft_adapter_dir = sft_dir / "final_adapter"
    sft_trainer.model.save_pretrained(str(sft_adapter_dir))
    tokenizer.save_pretrained(str(sft_adapter_dir))

    # Descarga completa antes de DPO para evitar múltiples adaptadores en el mismo modelo
    _release_cuda([sft_trainer, sft_base_model])

    # --- Fase DPO sobre modelo base fresco ---
    dpo_dir = out_dir / "dpo_lora"
    dpo_adapter_dir = dpo_dir / "final_adapter"
    if dpo_pairs:
        dpo_base_model = AutoModelForCausalLM.from_pretrained(
            base_model,
            **_load_model_kwargs(
                dtype=compute_dtype,
                device_map="auto",
                local_files_only=local_files_only,
                quantization_config=bnb_config,
            ),
        )
        dpo_base_model = prepare_model_for_kbit_training(dpo_base_model)
        dpo_model = PeftModel.from_pretrained(
            dpo_base_model, str(sft_adapter_dir), is_trainable=True
        )
        dpo_ds = Dataset.from_list([_format_dpo_row(p, tokenizer) for p in dpo_pairs])
        dpo_args = _build_trainer_config(
            DPOConfig,
            {
                "output_dir": str(dpo_dir),
                "beta": dpo_beta,
                "loss_type": "sigmoid",
                "per_device_train_batch_size": 1,
                "gradient_accumulation_steps": 4,
                "num_train_epochs": dpo_epochs,
                "learning_rate": 5e-5,
                "max_length": max_seq_len,
                "max_prompt_length": max_seq_len // 2,
                "activation_checkpointing": True,
                "gradient_checkpointing": True,
                "fp16": compute_dtype == torch.float16,
                "bf16": compute_dtype == torch.bfloat16,
                "logging_steps": 1,
                "save_strategy": "no",
                "report_to": "none",
            },
        )
        dpo_trainer = DPOTrainer(
            model=dpo_model,
            ref_model=None,
            args=dpo_args,
            train_dataset=dpo_ds,
            processing_class=tokenizer,
        )
        dpo_trainer.train()
        dpo_trainer.model.save_pretrained(str(dpo_adapter_dir))
        tokenizer.save_pretrained(str(dpo_adapter_dir))
        _release_cuda([dpo_trainer, dpo_model, dpo_base_model])

    merged_info: dict[str, Any] = {"merged": False}
    if merge_adapter:
        active_adapter = dpo_adapter_dir if dpo_adapter_dir.is_dir() else sft_adapter_dir
        base_fp = AutoModelForCausalLM.from_pretrained(
            base_model,
            **_load_model_kwargs(
                dtype=torch.float16,
                device_map="cpu",
                local_files_only=local_files_only,
            ),
        )
        merged_model = PeftModel.from_pretrained(base_fp, str(active_adapter))
        merged_model = merged_model.merge_and_unload()
        merged_dir = out_dir / "merged_fp16"
        merged_dir.mkdir(parents=True, exist_ok=True)
        merged_model.save_pretrained(str(merged_dir), safe_serialization=True)
        tokenizer.save_pretrained(str(merged_dir))

        weight_hashes = {
            p.name: _sha256_file(p)
            for p in sorted(merged_dir.glob("*.safetensors"))
        }
        merged_info = {
            "merged": True,
            "source_adapter": str(active_adapter),
            "merged_dir": str(merged_dir),
            "safetensors_sha256": weight_hashes,
        }

    peak_vram_mb = round(torch.cuda.max_memory_allocated() / (1024 * 1024), 2)
    return {
        "sft_adapter_dir": str(sft_adapter_dir),
        "dpo_adapter_dir": str(dpo_adapter_dir) if dpo_adapter_dir.is_dir() else None,
        "peak_vram_mb": peak_vram_mb,
        **merged_info,
    }


def run_training_plan(
    *,
    prepared_dir: Path,
    out_dir: Path,
    base_model: str,
    lora_r: int,
    lora_alpha: int,
    dpo_beta: float,
    max_seq_len: int,
    sft_epochs: int,
    dpo_epochs: int,
    execute: bool,
    train_real: bool,
    merge_adapter: bool,
    local_files_only: bool,
) -> dict[str, Any]:
    train_rows, val_rows, dpo_pairs = verify_prepared_inputs(prepared_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    plan: dict[str, Any] = {
        "mode": "train_real" if train_real else ("executed" if execute else "dry_run"),
        "base_model": base_model,
        "local_files_only": local_files_only,
        "counts": {
            "sft_train": len(train_rows),
            "sft_val": len(val_rows),
            "dpo_pairs": len(dpo_pairs),
        },
        "sft_lora": {
            "r": lora_r,
            "alpha": lora_alpha,
            "target_modules": [
                "q_proj",
                "k_proj",
                "v_proj",
                "o_proj",
                "gate_proj",
                "up_proj",
                "down_proj",
            ],
        },
        "dpo": {"beta": dpo_beta, "loss_type": "sigmoid"},
    }

    if execute or train_real:
        import importlib.util

        missing = [
            pkg
            for pkg in ("torch", "transformers", "peft", "trl", "datasets", "bitsandbytes")
            if importlib.util.find_spec(pkg) is None
        ]
        if missing:
            raise RuntimeError(
                f"Missing training dependencies ({', '.join(missing)}) "
                "to execute offline SFT/LoRA + DPO training"
            )
        plan["status"] = "ready_for_trainer_binding"

    if train_real:
        run_meta = _execute_qlora_and_dpo(
            base_model=base_model,
            train_rows=train_rows,
            val_rows=val_rows,
            dpo_pairs=dpo_pairs,
            out_dir=out_dir,
            lora_r=lora_r,
            lora_alpha=lora_alpha,
            dpo_beta=dpo_beta,
            max_seq_len=max_seq_len,
            sft_epochs=sft_epochs,
            dpo_epochs=dpo_epochs,
            merge_adapter=merge_adapter,
            local_files_only=local_files_only,
        )
        plan["status"] = "completed"
        plan["training_artifacts"] = run_meta

    plan_path = out_dir / "training_plan.json"
    plan_path.write_text(
        json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return plan


def main() -> None:
    parser = argparse.ArgumentParser(description="Valida y entrena SFT/QLoRA + DPO.")
    parser.add_argument("--prepared-dir", type=Path, default=Path("data/datasets/prepared"))
    parser.add_argument("--out-dir", type=Path, default=Path("artifacts/slm_run_v1"))
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-3B-Instruct")
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--lora-alpha", type=int, default=32)
    parser.add_argument("--dpo-beta", type=float, default=0.1)
    parser.add_argument("--max-seq-len", type=int, default=1024)
    parser.add_argument("--sft-epochs", type=int, default=2)
    parser.add_argument("--dpo-epochs", type=int, default=1)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--train-real", action="store_true")
    parser.add_argument("--merge-adapter", action="store_true")
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()

    res = run_training_plan(
        prepared_dir=args.prepared_dir,
        out_dir=args.out_dir,
        base_model=args.base_model,
        lora_r=args.lora_r,
        lora_alpha=args.lora_alpha,
        dpo_beta=args.dpo_beta,
        max_seq_len=args.max_seq_len,
        sft_epochs=args.sft_epochs,
        dpo_epochs=args.dpo_epochs,
        execute=args.execute,
        train_real=args.train_real,
        merge_adapter=args.merge_adapter,
        local_files_only=args.local_files_only,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
