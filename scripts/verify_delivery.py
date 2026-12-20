"""Comprueba la cobertura mínima del informe JUnit y arranca la CLI en ambos perfiles."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

OPTIONAL = {
    "tests.test_elf_forensics.test_real_linux_sample_when_supplied",
    "tests.test_endpoint_image.test_real_endpoint_image_when_available",
    "tests.test_memory_review.test_real_memory_review",
}
REQUIRED = {
    "tests.test_workflow_smoke.test_streamlit_aegis_profile_redaction_download_and_reset",
    "tests.test_workflow_smoke.test_cli_checks_configuration_and_runs_without_a_configured_provider",
    "tests.deep_learning.test_document_inference.test_missing_optional_backend_returns_status",
    "tests.deep_learning.test_document_inference.test_cpu_inference_and_invalid_inputs",
}


def verify_report(path: Path) -> None:
    cases = ET.parse(path).iter("testcase")
    passed = set()
    unexpected = set()
    for case in cases:
        name = f"{case.get('classname')}.{case.get('name')}"
        if case.find("failure") is not None or case.find("error") is not None:
            unexpected.add(name)
        elif case.find("skipped") is not None:
            if name not in OPTIONAL:
                unexpected.add(name)
        else:
            passed.add(name)
    if unexpected or REQUIRED - passed:
        raise SystemExit("Pruebas fallidas, omitidas o ausentes: " + ", ".join(sorted(unexpected | (REQUIRED - passed))))


def smoke_cli() -> None:
    with TemporaryDirectory() as directory:
        env = dict(os.environ, CHROMA_PERSIST_DIR=directory, LLM_PROVIDER="invalid-provider-for-test")
        for profile in ("lite", "full"):
            for command in ("check", "classify-document"):
                subprocess.run(
                    [sys.executable, "-m", "src.main", command, "--profile", profile],
                    check=True, timeout=90, env=env,
                )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Uso: python -m scripts.verify_delivery informe.xml")
    verify_report(Path(sys.argv[1]))
    smoke_cli()
