from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from src.intelligence.telemetry.metrics import _percentile


PROFILES: list[dict[str, object]] = [
    {"name": "cpu_t8_b512", "ngl": 0, "threads": 8, "batch": 512, "cache_prompt": True, "flash_attn": False},
    {"name": "cpu_t12_b1024", "ngl": 0, "threads": 12, "batch": 1024, "cache_prompt": True, "flash_attn": False},
    {"name": "gpu_ngl20_b512", "ngl": 20, "threads": 8, "batch": 512, "cache_prompt": True, "flash_attn": True},
    {"name": "gpu_all_b1024", "ngl": 99, "threads": 8, "batch": 1024, "cache_prompt": True, "flash_attn": True},
]


def _wait_health(base_url: str, timeout_s: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout_s
    health_url = f"{base_url.rstrip('/')}/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=2.0) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.5)
    return False


def _summarize_jsonl(jsonl_path: Path) -> dict[str, float]:
    totals: list[float] = []
    gen_ms: list[float] = []
    tps: list[float] = []
    abstentions = 0
    rows = 0

    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        rows += 1
        totals.append(float(ev.get("total_ms", 0.0)))
        if ev.get("abstained"):
            abstentions += 1
        val_tps = float(ev.get("tokens_per_sec", 0.0))
        if val_tps > 0:
            tps.append(val_tps)
        for st in ev.get("stages", []):
            if st.get("stage") == "llm_generate":
                gen_ms.append(float(st.get("duration_ms", 0.0)))

    return {
        "runs": float(rows),
        "avg_ms": round(sum(totals) / rows, 2) if rows else 0.0,
        "p95_ms": round(_percentile(totals, 95), 2) if totals else 0.0,
        "gen_avg_ms": round(sum(gen_ms) / len(gen_ms), 2) if gen_ms else 0.0,
        "tps_avg": round(sum(tps) / len(tps), 2) if tps else 0.0,
        "abst_rate": round(abstentions / rows, 2) if rows else 0.0,
    }


def _resolve_venv_python(repo_root: Path) -> str:
    # Prioriza el intérprete activo si ya viene de un venv/virtualenv.
    exe_path = Path(sys.executable)
    if exe_path.parent.name.lower() == "scripts" and (exe_path.parent.parent / "pyvenv.cfg").is_file():
        return str(exe_path)

    candidates = [
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root.parent / ".venv" / "Scripts" / "python.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return str(exe_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Barrido A/B de parámetros para llama-server.exe")
    parser.add_argument("--server-exe", required=True, help="Ruta a llama-server.exe")
    parser.add_argument("--model", default="models/slm/sovereignsec-slm-3b-q4_k_m.gguf")
    parser.add_argument("--manifest", default="models/slm/manifest.json")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--ctx", type=int, default=4096)
    parser.add_argument("--runs", type=int, default=12)
    parser.add_argument("--out-dir", default="data/evals/slm_benchmark/sweep_phase6")
    parser.add_argument(
        "--flash-attn-mode",
        choices=["on", "off", "auto"],
        default="on",
        help="Valor pasado a -fa/--flash-attn cuando ngl > 0",
    )
    args = parser.parse_args()

    repo_root = Path.cwd()
    server_exe = Path(args.server_exe)
    if not server_exe.is_file():
        raise FileNotFoundError(f"No se encontró llama-server.exe en: {server_exe}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    base_url = f"http://{args.host}:{args.port}"
    py_cmd = _resolve_venv_python(repo_root)

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(repo_root) if not existing_pp else f"{repo_root}{os.pathsep}{existing_pp}"

    results: list[tuple[str, dict[str, float]]] = []

    for prof in PROFILES:
        name = str(prof["name"])
        cmd = [
            str(server_exe),
            "-m", args.model,
            "--host", args.host,
            "--port", str(args.port),
            "-c", str(args.ctx),
            "-ngl", str(prof["ngl"]),
            "-t", str(prof["threads"]),
            "-b", str(prof["batch"]),
        ]
        if prof.get("cache_prompt"):
            cmd.append("--cache-prompt")
        if prof.get("flash_attn") and int(prof["ngl"]) > 0:
            cmd.extend(["-fa", args.flash_attn_mode])

        err_log = out_dir / f"server_{name}.err.log"
        with err_log.open("w", encoding="utf-8") as err_fh:
            proc = subprocess.Popen(
                cmd,
                cwd=str(repo_root),
                stdout=subprocess.DEVNULL,
                stderr=err_fh,
            )
            try:
                if not _wait_health(base_url):
                    print(f"[WARN] {name}: llama-server no respondió en {base_url} (ver {err_log})")
                    continue

                out_jsonl = out_dir / f"telemetry_{name}.jsonl"
                if out_jsonl.exists():
                    out_jsonl.unlink()

                subprocess.run(
                    [
                        py_cmd,
                        "-m",
                        "scripts.profile_telemetry",
                        "--base-url",
                        base_url,
                        "--manifest",
                        args.manifest,
                        "--runs",
                        str(args.runs),
                        "--out",
                        str(out_jsonl),
                    ],
                    cwd=str(repo_root),
                    env=env,
                    check=True,
                )
                summary = _summarize_jsonl(out_jsonl)
                results.append((name, summary))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()

    print("\nPerfil               | Runs | Avg (ms) | P95 (ms) | Gen Avg | tok/s | Abst")
    print("-" * 76)
    for name, s in results:
        print(
            f"{name:<20} | {int(s['runs']):>4} | {s['avg_ms']:>8.2f} | "
            f"{s['p95_ms']:>8.2f} | {s['gen_avg_ms']:>7.2f} | {s['tps_avg']:>5.2f} | {s['abst_rate']:>4.2f}"
        )


if __name__ == "__main__":
    main()
