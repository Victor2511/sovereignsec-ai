from hashlib import sha256
import json
from types import SimpleNamespace

import pytest

from scripts import evaluate_pilots as suite


@pytest.fixture
def checks(monkeypatch):
    def load(name):
        count = next(n for module, n, *_ in suite.PILOTS.values() if name == "scripts.check_" + module)
        return SimpleNamespace(run=lambda emit: dict(cases=count, exact=count, baseline_exact=0,
                                                     macro_f1=1, recall=1, false_positive_rate=0,
                                                     coverage=1, abstentions=0))
    monkeypatch.setattr(suite, "import_module", load)
    return load


def test_inputs_and_json(checks, capsys):
    assert suite.main(["--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] and report["synthetic_only"]
    assert sum(row["metrics"]["cases"] for row in report["pilots"].values()) == 452
    assert "AI Safety" in suite.render(report)


@pytest.mark.parametrize("failure,code", [(ImportError, "missing_resource"), (FileNotFoundError, "missing_resource"),
                                          (RuntimeError, "check_failed")])
def test_isolate_failure(monkeypatch, checks, capsys, failure, code):
    def load(name):
        if name.endswith("ai_safety"):
            raise failure("texto privado")
        return checks(name)
    monkeypatch.setattr(suite, "import_module", load)
    assert suite.main(["--json"]) == 1
    output = capsys.readouterr().out
    assert "privado" not in output
    report = json.loads(output)
    assert report["pilots"]["AI Safety"] == {"status": code}
    assert report["pilots"]["Red Team"]["status"] == "reproduced"
    assert "scripts.check_ai_safety" in suite.render(report)


def test_wrong_count(monkeypatch):
    monkeypatch.setattr(suite, "import_module", lambda _: SimpleNamespace(run=lambda emit: {"cases": 1}))
    assert all(row == {"status": "incomplete"} for row in suite.evaluate()["pilots"].values())


def test_line_endings_and_modified_input(checks, tmp_path, monkeypatch):
    path = tmp_path / "sample"
    monkeypatch.setattr(suite, "ROOT", tmp_path)
    monkeypatch.setattr(suite, "PILOTS", {"AI Safety": ("ai_safety", 32, "sample", sha256(b"a\n").hexdigest())})
    path.write_bytes(b"a\r\n")
    assert suite.evaluate()["complete"]
    path.write_bytes(b"b\n")
    assert suite.evaluate()["pilots"]["AI Safety"] == {"status": "input_changed"}


def test_real_blue_metrics():
    from scripts.check_blue_anomaly import run

    metrics = run(emit=lambda *args: None)
    assert (metrics["exact"], metrics["baseline_exact"]) == (336, 200)
    assert metrics["recall"] == pytest.approx(.745)
    assert metrics["false_positive_rate"] == pytest.approx(.065)
    assert metrics["f1"] == pytest.approx(298 / 362)
