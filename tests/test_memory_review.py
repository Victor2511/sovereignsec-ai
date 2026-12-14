import json
import os
import pytest

from src.agents.blue_team_case import answer_case, memory_plugins_for_question, render_case_report
from src.tools.memory_forensics import analyze_memory_dump, parse_volatility, register_memory_dump


def test_review_export_pid_scope_and_inclusive_vad():
    rows = [{"PID": 101, "Kind": "hidden_process", "Value": "test.exe"},
            {"PID": 202, "Kind": "hidden_process", "Value": "other.exe"},
            {"PID": 101, "Kind": "private_pe", "Value": "0x5000-0x5fff"},
            {"PID": 101, "Kind": "private_pe", "Value": "0x8000-0xafff"}]
    case = (parse_volatility(json.dumps(rows).encode(), "review.json"),)
    result = answer_case(case, "¿Proceso oculto con PID 101?").text
    assert "test.exe" in result and "other.exe" not in result
    assert "0x3000" in answer_case(case, "Mayor VAD del PID 101").text.splitlines()[0]
    assert "process_review" in memory_plugins_for_question("pooltag en ASCII", "field")
    assert "other.exe" in render_case_report(case)


def test_vmem_path(tmp_path):
    image = tmp_path / "test.VMEM"
    image.write_bytes(b"example")
    assert register_memory_dump(image).size == 7


def test_real_memory_review():
    if not (path := os.getenv("DFIR_TEST_VMEM")):
        pytest.skip("Set DFIR_TEST_VMEM for the Windows memory regression image")
    case = (analyze_memory_dump(path, plugins=("info", "process_review")),)
    report = render_case_report(case)
    for query, value in [
        ("What profile should you use for this memory sample?", "Win7SP1x64"),
        ("What is the KDBG virtual address of the memory sample?", "0xf80002bef120"),
        ("There is a malicious process running, but it's hidden. What's its name?", "vds_ps.exe"),
        ("What is the physical offset of the malicious process?", "0x000000007d336950"),
        ("What is the full path of the hidden executable?", r"C:\Users\john\AppData\Local\api-ms-win-service-management-l2-1-0\vds_ps.exe"),
        ("Which malware is this?", "Emotet"),
        ("Size in bytes of the Vad that contains the largest injected PE?", "0x37000"),
        ("Follow its forward link. Which process does it lead to?", "SearchIndexer.exe"),
        ("What is the pooltag of the malicious process in ascii?", "R0oT"),
        ("What is the physical address of the hidden executable's pooltag?", "0x7d3368f4"),
    ]:
        result = answer_case(case, query).text
        assert value in result, (query, result)
        assert value in report.replace(r"\_", "_").replace("\\\\", "\\")
