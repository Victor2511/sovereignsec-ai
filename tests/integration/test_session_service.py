"""Contratos de los cuatro formatos locales y recuperación desde Streamlit."""

import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.privacy.aegisdoc import AegisDoc
from src.services.session_service import SessionService


@pytest.mark.parametrize("area", ["grc", "ai_safety", "blue_team", "red_team"])
def test_copy_without_mutating_original(tmp_path, area):
    legacy = tmp_path / f"{area}_sessions.json"
    payload = {"sessions": {"s": {"title": "Sesión", "messages": []}}}
    if area in ("grc", "ai_safety"):
        payload["active_id"] = "s"
    else:
        payload["version"] = 1
    raw = json.dumps(payload, ensure_ascii=False).encode()
    legacy.write_bytes(raw)
    service = SessionService(area, data_dir=tmp_path)
    if area in ("grc", "ai_safety"):
        sessions, active = service.load_conversations(AegisDoc())
        assert active == "s"
    else:
        sessions = service.load_recent(lambda: pytest.fail("No debe reinicializar"))
    assert sessions["s"]["title"] == "Sesión"
    assert (tmp_path / "sessions" / legacy.name).read_bytes() == legacy.read_bytes() == raw


@pytest.mark.parametrize("area", ["grc", "ai_safety"])
def test_conversation_reopens_with_artifacts(tmp_path, area):
    aegis = AegisDoc()
    service = SessionService(area, data_dir=tmp_path)
    email = "persona@example.test"
    record = {
        "title": email, "scope": email,
        "messages": [{"role": "user", "content": email, "attachments": ["acta.pdf"]}],
        "last_result": {"profile": "full", "artifacts": {"grc_summary": "Acta"}},
    }
    service.save_conversations({"s1": {}, "s2": record}, "s2", aegis)
    assert email not in service.store.path.read_text(encoding="utf-8")
    reopened = SessionService(area, data_dir=tmp_path)
    sessions, active = reopened.load_conversations(aegis, "lite")
    assert active == "s2"
    assert sessions[active]["last_result"]["artifacts"] == {"grc_summary": "Acta"}
    assert sessions[active]["last_result"]["profile"] == ("lite" if area == "grc" else "full")
    if area == "ai_safety":
        assert sessions[active]["messages"][0]["attachments"] == ["acta.pdf"]


@pytest.mark.parametrize("area", ["blue_team", "red_team"])
def test_recent_limit_and_selection(tmp_path, area):
    service = SessionService(area, data_dir=tmp_path)
    service.save_recent({str(i): {"updated_at": f"{i:02}"} for i in range(35)})
    restored = service.load_recent(lambda: pytest.fail("No debe reinicializar"))
    assert len(restored) == 30 and "4" not in restored and "5" in restored
    assert service.most_recent(restored) == "34"


def test_bad_history_only_affects_its_tab(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.memory.session_store.DATA_DIR", tmp_path)
    legacy = tmp_path / "blue_team_sessions.json"
    legacy.write_bytes(b"{")
    app = AppTest.from_file(Path(__file__).resolve().parents[2] / "src/ui/app.py", default_timeout=25).run()
    assert not app.exception
    assert any("blue_team_sessions.json" in item.value for item in app.error)
    assert legacy.read_bytes() == b"{"
    assert (tmp_path / "sessions/grc_sessions.json").exists()
