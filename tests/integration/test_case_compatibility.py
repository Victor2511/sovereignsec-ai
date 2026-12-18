"""Contratos de la fachada histórica y de sus consumidores."""

from dataclasses import replace
from inspect import Parameter, signature
from unittest.mock import Mock

import pytest

from src.agents import blue_team_case as api
from src.main import main
from src.services.blue_team.models import CaseAnswer
from src.services.blue_team.ranking import rank_references
from src.tools.dfir_evidence import EvidenceBuilder
from src.tools.memory_forensics import parse_volatility


def test_public_case_api():
    assert api.CaseAnswer is CaseAnswer
    assert list(signature(api.add_case_evidence).parameters) == ["case", "incoming"]
    assert list(signature(api.render_case_report).parameters) == ["case"]
    assert list(signature(api.memory_plugins_for_question).parameters) == ["question", "mode"]
    args = signature(api.answer_case).parameters
    assert list(args) == ["case", "question", "mode", "focus_pid", "llm"]
    assert all(args[key].kind == Parameter.KEYWORD_ONLY for key in ("mode", "focus_pid", "llm"))
    assert (args["mode"].default, args["focus_pid"].default, args["llm"].default) == ("auto", None, None)


def test_replacing_same_evidence_keeps_order_and_original():
    first = EvidenceBuilder("network", "a.pcap", b"first").finish()
    second = EvidenceBuilder("network", "b.pcap", b"second").finish()
    case = (first, second)
    corrected = replace(first, limitations=("Lectura parcial",))
    assert api.add_case_evidence(case, corrected) == (corrected, second)
    assert case[0].limitations == ()


def test_report_uses_facade_and_skips_llm(monkeypatch):
    case = (EvidenceBuilder("network", "demo.pcap", b"demo").finish(),)
    render = Mock(return_value="Informe de prueba")
    monkeypatch.setattr(api, "render_case_report", render)
    llm = Mock()
    result = api.answer_case(case, "Informe forense", focus_pid="42", llm=llm)
    assert result == api.CaseAnswer("Informe de prueba", "report", "42")
    render.assert_called_once_with(case)
    llm.generate.assert_not_called()


def test_reference_order_preserves_sections_and_pid():
    original = CaseAnswer("Conclusión\n- a\n- b\nOtra sección\n- c\n- d", "field", "42")
    llm = Mock()
    llm.generate.return_value = "[5, 4, 2, 1]"
    ranked = rank_references(original, "Resumen", has_evidence=True, llm=llm)
    assert ranked == replace(original, text="Conclusión\n- b\n- a\nOtra sección\n- d\n- c")
    llm.generate.return_value = "[1, 1, 4, 5]"
    assert rank_references(original, "Resumen", has_evidence=True, llm=llm) == original


@pytest.mark.parametrize("mode", ["auto", "field", "report"])
def test_cli_and_python_agree_on_synthetic_export(mode, tmp_path, capsys):
    path = tmp_path / "pstree.json"
    data = b'[{"PID":420,"PPID":200,"ImageFileName":"editor.exe"}]'
    path.write_bytes(data)
    question = "Resumen del caso"
    case = (parse_volatility(data, path.name, "pstree"),)
    expected = api.answer_case(case, question, mode=mode)
    assert expected.text.strip()
    assert main(["dfir", "--volatility", f"pstree={path}", "--mode", mode, "--question", question]) == 0
    assert capsys.readouterr().out == expected.text.rstrip() + "\n"
