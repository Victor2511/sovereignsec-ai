from dataclasses import replace
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

from src.agents import red_team_agent as agent
from src.agents.blue_team_case import render_case_report
from src.main import main
from src.red_team.advisor import answer_review, discrepancies
from src.red_team.reporting import render_bundle
from src.red_team.correlation import Source, correlate
from src.red_team.executor import tool_manager, wsl_executor
from src.red_team.reporting import to_blue_case
from src.red_team.scope import ScopePolicy
from src.red_team.tools import parse_export

FIXTURES = Path(__file__).parent / "fixtures" / "red_team"
IP = "192.0.2.10"
SITE = "app.example.test"
URL = "https://" + SITE
SCOPE = agent.load_scope(FIXTURES / "scope.json")
INPUTS = [(fmt, target, str(FIXTURES / filename)) for fmt, target, filename in (
    ("nmap", IP, "services.xml"), ("nxc", IP, "signing.txt"), ("gobuster", URL, "web.txt"),
    ("katana", SITE, "traffic.jsonl"), ("sqlmap", SITE, "alert.txt"), ("har", SITE, "web.har"),
)]


def test_cli_isolated_session_and_purple(tmp_path, capsys):
    args = ["red-team", "--scope", str(FIXTURES / "scope.json"), "--output", str(tmp_path)]
    for entry in INPUTS:
        args.extend(["--input", *entry])
    assert main(args) == 0
    folder = Path(capsys.readouterr().out.strip())
    manifest = json.loads((folder / "manifest.json").read_bytes())
    assert set(manifest) == {"facts.json", "report.md", "report.json", "purple.json"}
    for file, digest in manifest.items():
        data = (folder / file).read_bytes()
        assert sha256(data).hexdigest() == digest
        assert b"PRIVATE_MARKER" not in data
    report = json.loads((folder / "report.json").read_bytes())
    for source, entry in zip(report["sources"], INPUTS, strict=True):
        assert source["sha256"] == sha256(Path(entry[2]).read_bytes()).hexdigest()
        check, = source["checks"]
        assert check["argv"] and check["exit_code"] == 0 and check["duration_ms"] >= 0
        assert datetime.fromisoformat(check["timestamp"]).tzinfo
        assert check["stdout"] == source["sha256"]
    facts = report["facts"]
    assert facts[0]["kind"] == "surface-cors" and facts[0]["status"].startswith("Validado")
    assert any(f["excerpt"] == "tcp/443 open https Example 1.0" for f in facts)
    assert any(f["excerpt"] == "SMB/445 signing=false" for f in facts)
    assert any(f["kind"] == "alert" and f["status"] == "Inferido" for f in facts)
    http, = [f for f in facts if f["kind"] == "http"]
    assert len(http["references"]) == 3 and http["asset"] == URL + "/help"
    purple = json.loads((folder / "purple.json").read_bytes())
    assert purple["case"]["sha256"] == manifest["facts.json"]
    assert purple["case"]["findings"][0]["agent"] == "red_team"
    assert agent.audit_exports(SCOPE, INPUTS[:1], tmp_path) != folder


def test_blue_case_and_scoring():
    data = b"HTTP/2 200 OK\nAccess-Control-Allow-Origin: null\nAuthorization: Bearer private\n"
    rows = parse_export("curl", data, URL, SCOPE)
    batch = [(Source("curl", URL, sha256(data).hexdigest(), len(data), ()), rows)]
    facts = correlate(SCOPE, batch, lambda features: 99 if features.kind == "http" else 1)
    case = to_blue_case(facts)
    assert "HTTP 200" in render_case_report((case,))
    assert "private" not in str(case)
    assert facts[0].score == 99 and facts[0].status == "Observado"
    for value in (True, 101, "100", -1):
        with pytest.raises(ValueError):
            correlate(SCOPE, batch, lambda features: value)
    recon = ScopePolicy(profile="recon", assets=(SITE,))
    assert all(f.status == "Observado" for f in correlate(recon, batch))


def test_reported_findings_are_not_verified_events(tmp_path):
    notes = tmp_path / "notes.txt"
    notes.write_text("Falta MFA\nFalta MFA\nEl certificado TLS está vencido\n"
                     "API key=PRIVATE_MARKER\nOtro hallazgo", encoding="utf-8")
    inputs = [("findings", IP, str(notes)), INPUTS[0]]
    sources, facts = agent.analyze_exports(SCOPE, inputs)
    assert len(sources) == 2 and len(facts) == 5
    assert facts[0].kind == "reported-secrets"
    assert len(facts[1].references) == 2
    assert all(f.status.startswith("Declarado") and f.closure for f in facts if f.kind.startswith("reported-"))
    case = to_blue_case(facts)
    assert case.observations[0].certainty == "inferred"
    assert case.observations[-1].certainty == "observed"
    folder = agent.audit_exports(SCOPE, inputs, tmp_path)
    for file in folder.iterdir():
        assert b"PRIVATE_MARKER" not in file.read_bytes()
    markdown = (folder / "report.md").read_text(encoding="utf-8")
    assert "Evidencia para el cierre" in markdown and "Multifactor_Authentication" in markdown
    assert sha256(notes.read_bytes()).hexdigest() in markdown


@pytest.mark.parametrize("bad", ["Authorization: Bearer abc", "Cookie: user=x", "https://app.test/x?token=x",
                                  "x" * 501, "  "])
def test_notes_reject_sensitive_or_invalid_input(bad):
    with pytest.raises(ValueError):
        parse_export("findings", bad.encode(), IP, SCOPE)


def test_streamlit_red_review_and_change_of_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file(str(FIXTURES.parents[2] / "src" / "ui" / "app.py"), default_timeout=20).run()
    assert not app.exception
    app.text_input(key="red_scope").set_value("192.0.2.0/28")
    app.text_input(key="red_target").set_value(IP)
    app.text_area(key="red_report_notes").set_value("Falta MFA\nPermisos excesivos")
    app.button(key="red_build_report").click().run()
    assert not app.exception
    asset, facts, files = app.session_state["red_report_bundle"]
    assert asset == IP and facts[0].kind == "reported-mfa"
    assert b"Permisos excesivos" in files["report.md"]
    app.run()
    assert app.session_state["red_report_bundle"][2] == files
    app.text_input(key="red_target").set_value("192.0.2.55").run()
    assert "red_report_bundle" not in app.session_state
    assert not any(b.key == "red_dl_report.md" for b in app.get("download_button"))
    app.button(key="red_build_report").click().run()
    assert not app.exception and "red_report_bundle" not in app.session_state
    assert any("alcance" in error.value for error in app.error)


def test_agent_runtime_receives_findings_only():
    from src.skills import load_executor

    runtime = Mock()
    runtime.profile.name = "lite"
    runtime.document_skills = load_executor()
    runtime.complete.return_value = {"artifacts": {}, "errors": []}
    result = agent.run_red_team({"errors": []}, runtime, policy=SCOPE, inputs=INPUTS[1:2])
    options = runtime.complete.call_args.kwargs
    check = result["artifacts"]["red_team_report_validation"]
    assert json.loads(check)["total"] == len(options["findings"])
    assert "PRIVATE_MARKER" not in check
    assert options["sensitivity"] == "forensic"
    assert options["findings"][0]["category"] == "red_team"
    assert "PRIVATE_MARKER" not in str(options)
    with pytest.raises(ValueError):
        agent.run_red_team({}, runtime, inputs=INPUTS)
    with pytest.raises(ValueError):
        agent.load_scope(Path("//remote/share/policy.json"))


def test_three_inventory_formats_conflicts_and_mapping():
    inputs = [("nmap", IP, (FIXTURES / ("services." + ext)).read_bytes()) for ext in ("xml", "txt", "gnmap")]
    sources, facts = agent.analyze_buffers(SCOPE, inputs)
    assert len(facts) == 3
    https, = [f for f in facts if f.service.port == 443]
    assert https.service.version_info == "Example 1.0" and len(https.references) == 3
    assert https.confidence == "observed" and not https.cves
    assert "T1046" in answer_review(facts, "MITRE")
    assert "Reconnaissance" in answer_review(facts, "kill chain")
    diff, = discrepancies(facts)
    assert diff.states == ("closed", "filtered") and diff.subject.endswith("tcp/80")
    assert "closed" not in answer_review(facts, "¿Qué consta sobre el puerto 443?")
    assert "Sin registros" in answer_review(facts, "estado 192.0.2.11")
    assert "tcp/443" in answer_review(facts, "estado 192.0.2.10")
    assert "Sin evidencia" in answer_review(facts, "¿Qué está confirmado?")
    files = render_bundle(SCOPE, sources, facts)
    purple = json.loads(files["purple.json"])
    assert len(purple["evidence"][https.id]["references"]) == 3
    assert purple["discrepancies"][0]["subject"] == diff.subject
    assert purple["policy_sha256"] == json.loads(files["report.json"])["policy_sha256"]
    with pytest.raises(ValueError):
        render_bundle(ScopePolicy(profile="audit", assets=(SITE,)), sources, facts)


def test_explicit_mentions_and_auth_errors_do_not_promote_to_validated():
    xml = (FIXTURES / "services.xml").read_bytes().replace(
        b"</port>", b'<script output="PRIVATE_MARKER CVE-2099-77777"/></port>')
    _, facts = agent.analyze_buffers(SCOPE, [
        ("nmap", IP, xml),
        ("nxc", IP, b"SMB 192.0.2.10 445 LAB [-] PRIVATE_MARKER STATUS_LOGON_FAILURE"),
        ("smbclient", IP, b"session setup failed: NT_STATUS_ACCESS_DENIED PRIVATE_MARKER"),
        ("findings", IP, b"Revisar CVE-2099-77777"),
    ])
    assert "PRIVATE_MARKER" not in str(facts)
    assert len([f for f in facts if f.cves]) == 2
    assert all(f.confidence in ("reported", "observed") for f in facts)
    assert "proveedor" in answer_review(facts, "CVE-2099-77777")
    assert "Sin evidencia" in answer_review(facts, "CVE-2099-77778")
    auth = answer_review(facts, "errores de autenticación")
    assert "STATUS_LOGON_FAILURE" in auth and "NT_STATUS_ACCESS_DENIED" in auth
    assert "T1046" not in auth


@pytest.mark.parametrize("data", [
    b"443/tcp open https",
    b"Nmap scan report for 192.0.2.11\n443/tcp open https",
    b"Host: 192.0.2.10 ()\tPorts: 443/open/tcp//https///\nHost: 192.0.2.11 ()\tStatus: Up",
    b"Nmap scan report for 192.0.2.10\n65536/tcp open https",
])
def test_inventory_requires_consistent_header(data):
    with pytest.raises(ValueError):
        parse_export("nmap", data, IP, SCOPE)


def test_compatible_exports_and_ad_mapping():
    data = b'{"meta":{"type":"users"},"data":[{"Properties":{"domain":"app.example.test","enabled":true,"name":"PRIVATE_MARKER"}}]}'
    _, facts = agent.analyze_buffers(SCOPE, [("sharphound", SITE, data), ("rusthound", SITE, data),
                                            ("caido-har", SITE, (FIXTURES / "web.har").read_bytes())])
    assert "PRIVATE_MARKER" not in str(facts)
    assert "T1087.002" in answer_review(facts, "marcos")
    assert any("habilitados 1" in f.excerpt for f in facts)
    assert "Access-Control-Allow-Origin" in answer_review(facts, "¿Qué está validado?")


def test_cli_question_and_ui_report(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path / "data")
    from streamlit.testing.v1 import AppTest
    text = FIXTURES / "services.txt"
    assert main(["red-team", "--scope", str(FIXTURES / "scope.json"), "--input", "nmap", IP, str(text),
                 "--output", str(tmp_path), "--question", "puerto 443"]) == 0
    assert "Example 1.0" in capsys.readouterr().out and not list(tmp_path.iterdir())
    app = AppTest.from_file(str(FIXTURES.parents[2] / "src" / "ui" / "app.py"), default_timeout=20).run()
    app.text_input(key="red_scope").set_value(IP)
    app.text_input(key="red_target").set_value(IP)
    app.text_area(key="red_report_paste").set_value(text.read_text())
    app.button(key="red_build_report").click().run()
    files = app.session_state["red_report_bundle"][2]
    assert b"Example 1.0" in files["report.md"] and b"audit-" in files["report.md"]
    app.run()
    assert not app.exception and app.session_state["red_report_bundle"][2] == files
    assert any(b.key == "red_dl_report.md" for b in app.get("download_button"))
    # Si falla la regeneración en el mismo contexto, no ofrecer la versión anterior.
    app.text_area(key="red_report_paste").set_value("")
    app.button(key="red_build_report").click().run()
    assert not app.exception and app.error
    assert "red_report_bundle" not in app.session_state
    assert not any(b.key == "red_dl_report.md" for b in app.get("download_button"))


@pytest.mark.parametrize("target", [
    "192.0.2.11", "sub.app.example.test", "app.example.test.bad", "https://user@app.example.test",
    URL + "/../help", URL + "?token=x", URL + "/%2e%2e", "file:///tmp", "//app.example.test",
])
def test_scope_blocks_unlisted_or_ambiguous_targets(target):
    with pytest.raises(ValueError):
        SCOPE.require(target)


def test_policy_boundaries():
    policy = ScopePolicy(profile="audit", assets=("192.0.2.0/28", URL + "/help", "2001:db8::/64"))
    assert policy.require(IP) == IP
    assert policy.require("https://APP.EXAMPLE.TEST:443/help") == URL + "/help"
    assert policy.require("2001:db8::a") == "2001:db8::a"
    for target in ("192.0.2.16", SITE, URL + "/help2"):
        with pytest.raises(ValueError):
            policy.require(target)
    with pytest.raises(ValueError):
        ScopePolicy(profile="exploit", assets=(IP,))
    with pytest.raises(ValueError):
        ScopePolicy(profile="audit", assets=(IP,), auto_install="false")


@pytest.mark.parametrize("fmt,target,data", [
    ("katana", SITE, b"https://outside.example.test/private"),
    ("har", SITE, b'{"log":{"entries":[{"request":{"url":"https://outside.example.test/"},"response":{"status":200}}]}}'),
    ("nmap", IP, b'<!DOCTYPE nmaprun [<!ENTITY x "x">]><nmaprun/>'),
    ("nmap", IP, b'<nmaprun><host><address addrtype="ipv4" addr="192.0.2.11"/></host></nmaprun>'),
    ("nxc", IP, b"SMB 192.0.2.11 445 OTHER [*] info"),
    ("bloodhound", SITE, b'{"meta":{"type":"users"},"data":[{"Properties":{"domain":"outside.test"}}]}'),
    ("sqlmap", SITE, b"private strings only"),
    ("unknown", IP, b"anything"),
])
def test_invalid_imports_rejected(fmt, target, data):
    with pytest.raises(ValueError):
        parse_export(fmt, data, target, SCOPE)


@pytest.mark.parametrize("fmt,data,kind", [
    ("bloodhound", b'{"meta":{"type":"users"},"data":[{"Properties":{"domain":"APP.EXAMPLE.TEST"}}]}', "ad"),
    ("smbclient", b"Disk|PRIVATE_MARKER|Shared folder", "share_type"),
    ("xsstrike", b"PRIVATE_MARKER is vulnerable", "alert"),
    ("metasploit", b"Vulnerable component PRIVATE_MARKER", "alert"),
])
def test_restricted_readers(fmt, data, kind):
    row, = parse_export(fmt, data, SITE, SCOPE)
    assert row.kind == kind and "PRIVATE_MARKER" not in str(row)


def test_validate_whole_batch_and_fail_closed(tmp_path, monkeypatch):
    wrong = wsl_executor.local_digest(b"other")
    calls = []

    def verify(data):
        calls.append(True)
        return wrong

    monkeypatch.setattr(agent, "local_digest", verify)
    with pytest.raises(ValueError):
        agent.audit_exports(SCOPE, [INPUTS[0], ("katana", "outside.test", INPUTS[3][2])], tmp_path)
    assert not calls
    with pytest.raises(RuntimeError):
        agent.audit_exports(SCOPE, INPUTS[:1], tmp_path)
    assert calls and not list(tmp_path.iterdir())


def test_diagnostic_install_double_opt_in(monkeypatch):
    template = wsl_executor.local_digest(b"")
    calls = []

    def fake(distro, name, **kwargs):
        calls.append(name)
        if name == "sha256":
            return replace(template, stdout=sha256(b"").hexdigest() + "  -")
        if name == "jq":
            return replace(template, stdout="jq-test", exit_code=0 if "install-jq" in calls else 127)
        return template

    monkeypatch.setattr(tool_manager, "kali_check", fake)
    for policy in [None, SCOPE, ScopePolicy(profile="recon", assets=(IP,), auto_install=True)]:
        with pytest.raises(ValueError):
            tool_manager.check_kali_tools(policy=policy, install_jq=True)
    assert not calls
    policy = ScopePolicy(profile="audit", assets=(IP,), auto_install=True)
    assert not tool_manager.check_kali_tools(policy=policy)["jq"]
    assert calls == ["sha256", "jq"]
    result = tool_manager.check_kali_tools(policy=policy, install_jq=True)
    assert result["jq"] and result["installed"] and calls[-3:] == ["update", "install-jq", "jq"]
    assert tool_manager.check_kali_tools(policy=policy, install_jq=True)["installed"] == []
    assert calls.count("install-jq") == 1


def test_executor_fixed_argv_and_timeout(monkeypatch, tmp_path):
    def timeout(argv, **kwargs):
        assert kwargs["shell"] is False and kwargs["input"] == b"untrusted"
        assert argv[-1] == "/usr/bin/sha256sum"
        assert "untrusted" not in str(argv)
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(wsl_executor.shutil, "which", lambda *args, **kwargs: str(tmp_path / "wsl.exe"))
    monkeypatch.setattr(subprocess, "run", timeout)
    assert wsl_executor.kali_check("kali-linux", "sha256", data=b"untrusted").timed_out
    for distro, name in [("kali-linux", "arbitrary"), ("--exec", "sha256"), ("kali-linux", "install-jq")]:
        with pytest.raises(ValueError):
            wsl_executor.kali_check(distro, name)
