"""Contratos de instalación y compatibilidad del MVP, sin servicios externos."""

from pathlib import Path
import sys
import tomllib
from types import SimpleNamespace

import xml.etree.ElementTree as ET

import pytest
import yaml

from scripts.verify_delivery import OPTIONAL, REQUIRED, verify_report

from src.agents import blue_team_case
from src.intelligence import llm
from src.runtime import llm_client
from src.services import ocr
from src.services.blue_team import evidence, history
from src.ui import ai_safety, app, dfir, red_team

ROOT = Path(__file__).resolve().parents[2]


def requirements(filename):
    lines = (ROOT / filename).read_text(encoding="utf-8").splitlines()
    return sorted(line.strip() for line in lines if line.strip() and not line.startswith("#"))


def test_legacy_installers_match_project():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = config["project"]
    pytest_deps = [dep for dep in config["dependency-groups"]["dev"] if dep.startswith("pytest>")]
    assert requirements("requirements.txt") == sorted(project["dependencies"] + pytest_deps)
    assert requirements("requirements-dl.txt") == sorted(project["optional-dependencies"]["dl"])


def test_public_adapters_still_forward_to_services():
    for name in llm_client.__all__:
        assert getattr(llm_client, name) is getattr(llm, name)
    assert blue_team_case.add_case_evidence is evidence.add_case_evidence
    assert dfir.answer_case is blue_team_case.answer_case
    assert dfir._serialize_answer is history.serialize_answer
    assert dfir._hydrate_answer is history.hydrate_answer


@pytest.mark.parametrize("record", [
    {"text": "Acta", "mode": "report", "focus_pid": "5", "discard": "local"},
    SimpleNamespace(text="Acta", mode="report", focus_pid="5"),
])
def test_history_roundtrip(record):
    saved = history.serialize_answer(record)
    assert saved == {"text": "Acta", "mode": "report", "focus_pid": "5"}
    assert vars(history.hydrate_answer(saved)) == saved
    assert history.hydrate_answer("antigua").mode == "field"


def test_shared_ocr_optional(tmp_path, monkeypatch):
    path = tmp_path / "tesseract"
    path.touch()
    monkeypatch.setenv("TESSERACT_CMD", str(path))
    backend = SimpleNamespace(pytesseract=SimpleNamespace())
    assert ai_safety._configure_tesseract is app._configure_tesseract is ocr.configure_tesseract
    assert ocr.configure_tesseract(backend) == str(path)
    assert backend.pytesseract.tesseract_cmd == str(path)
    monkeypatch.setitem(sys.modules, "pytesseract", None)
    assert app._ocr_image_bytes(b"") == ai_safety._extract_image_ocr(raw_bytes=b"") == ""


@pytest.mark.parametrize("raw, expected", [(b'{"items":[1,2]}', "'items': 2"), (b"{invalid", "{invalid")])
def test_json_document_preview(raw, expected):
    document = SimpleNamespace(name="acta.json", type="application/json", getvalue=lambda: raw)
    assert expected in red_team._summarize_context_file(document)


def test_ci_runs_both_installs():
    source = (ROOT / ".github/workflows/quality.yml").read_text(encoding="utf-8")
    workflow = yaml.load(source, Loader=yaml.BaseLoader)
    assert {"push", "pull_request", "workflow_dispatch"} <= workflow["on"].keys()
    job = workflow["jobs"]["verify"]
    assert job["runs-on"] == "${{ matrix.os }}"
    assert set(job["strategy"]["matrix"]["os"]) == {"windows-2022", "ubuntu-24.04"}
    assert "Scripts/python.exe" not in source
    assert set(job["strategy"]["matrix"]["install"]) == {"base", "dl"}
    assert all(len(step["uses"].split("@")[-1]) == 40 for step in job["steps"] if "uses" in step)


@pytest.mark.parametrize("issue", ["skipped", "failure", "error", "absent"])
def test_ci_rejects_incomplete_runs(tmp_path, issue):
    report = tmp_path / "ci.xml"
    root = ET.Element("testsuite")
    for name in REQUIRED | OPTIONAL:
        module, method = name.rsplit(".", 1)
        case = ET.SubElement(root, "testcase", classname=module, name=method)
        if name in OPTIONAL:
            ET.SubElement(case, "skipped")
    tree = ET.ElementTree(root)
    tree.write(report)
    verify_report(report)
    if issue == "absent":
        root.clear()
    else:
        extra = ET.SubElement(root, "testcase", classname="tests.additional", name="test_extra")
        ET.SubElement(extra, issue)
    tree.write(report)
    with pytest.raises(SystemExit):
        verify_report(report)
