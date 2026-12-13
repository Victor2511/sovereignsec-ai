import base64
import sqlite3
from contextlib import closing

from src.agents.blue_team_case import answer_case, render_case_report
from src.tools.dfir_evidence import CaseEvidence, Observation
from src.tools.endpoint_image import _downloads, _scripts


def test_browser_download_uses_record_and_chain():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            create table downloads(id integer, target_path text);
            create table downloads_url_chains(id integer, chain_index integer, url text);
            insert into downloads values (7, 'C:/Users/A/Downloads/report.exe');
            insert into downloads_url_chains values (7, 0, 'https://example.test/report.exe');
            insert into downloads_url_chains values (8, 0, 'https://example.test/unrelated');
        """)
        assert _downloads(db.serialize()) == [(7, "C:/Users/A/Downloads/report.exe", 0,
                                                "https://example.test/report.exe")]


def test_reversed_script_literal_is_read_as_data():
    script = "# Rfc2898DeriveBytes " + "x" * 100
    encoded = base64.b64encode(script.encode())[::-1]
    assert list(_scripts(b'MZ"' + encoded + b'" FromBase64String')) == [(3, script)]


def test_endpoint_field_and_report_use_artifact_reference():
    questions = {
        "endpoint_md5": "MD5 del ejecutable descargado",
        "endpoint_url": "What is the URL from which the file was downloaded?",
        "endpoint_app": "What application did the user use to download this file?",
        "endpoint_mail_ip": "What IP addresses are mentioned in Windows Mail?",
        "endpoint_password": "¿Qué contraseña usa el script?",
        "endpoint_secret": "Decrypt the files and submit the secret string.",
    }
    facts = tuple(Observation(kind, f"value_{kind}", f"member_{kind}") for kind in questions)
    image = CaseEvidence("sample", "computer.ad1", "0" * 64, 12345, facts, disk_backed=True)
    report = render_case_report((image,))
    for fact in facts:
        result = answer_case((image,), questions[fact.kind], mode="field")
        assert fact.value in result.text and fact.reference in result.text
        assert fact.value in report.replace(r"\_", "_")


def test_real_endpoint_image_when_available():
    import os
    import pytest
    from src.tools.endpoint_image import analyze_endpoint_image

    if not (path := os.environ.get("DFIR_TEST_ENDPOINT_AD1")):
        pytest.skip("Set DFIR_TEST_ENDPOINT_AD1 to the endpoint regression image")
    image = analyze_endpoint_image(path)
    expected = {"endpoint_md5", "endpoint_url", "endpoint_app", "endpoint_mail_ip",
                "endpoint_password", "endpoint_secret", "endpoint_document"}
    assert expected <= {fact.kind for fact in image.observations}, image.limitations
    report = render_case_report((image,))
    for query, kind in [
        ("MD5 del ejecutable descargado", "endpoint_md5"),
        ("URL desde la que se descargó el archivo", "endpoint_url"),
        ("¿Qué aplicación usó para descargarlo?", "endpoint_app"),
        ("What IP addresses were mentioned in Windows Mail?", "endpoint_mail_ip"),
        ("What predefined password does the script use for encryption?", "endpoint_password"),
        ("Decrypt the files and submit the secret string.", "endpoint_secret"),
    ]:
        fact = next(f for f in image.observations if f.kind == kind)
        assert fact.value in answer_case((image,), query, mode="field").text
        assert fact.reference.split(" · ")[0].split("/")[-1] in report.replace(r"\_", "_")
