"""Persistencia sobre directorios desechables. No se leen historiales del equipo."""

import json
from pathlib import Path

import pytest

from src.memory.session_store import SessionStore, SessionStoreError


@pytest.fixture
def store(tmp_path):
    return SessionStore(tmp_path / "sessions" / "test.json", legacy=tmp_path / "test.json")


def test_missing_and_round_trip(store):
    assert store.load() is None and not store.path.exists()
    payload = {"active_id": "a", "sessions": {"a": {"title": "Sesión inicial"}}}
    store.save(payload)
    assert store.load() == payload
    assert not list(store.path.parent.glob("*.tmp"))


@pytest.mark.parametrize("invalid", [
    b"{", b"null", b'{"sessions":[]}', b'{"sessions":{"x":null}}',
    b'{"sessions":{},"sessions":{}}', b'{"sessions":{}, "version":2}',
    b'{"sessions":{"x":{"messages":[42]}}}', b'{"sessions":{"x":{"last_result":{"artifacts":[]}}}}',
])
def test_invalid_history_is_never_replaced_or_imported(store, invalid):
    store.legacy.write_bytes(invalid)
    with pytest.raises(SessionStoreError):
        store.load()
    assert not store.path.exists()
    store.path.parent.mkdir(exist_ok=True)
    store.path.write_bytes(invalid)
    store.legacy.write_bytes(b'{"sessions":{}}')
    with pytest.raises(SessionStoreError):
        store.save({"sessions": {}})
    assert store.path.read_bytes() == invalid


def test_failed_replace_preserves_original(store, monkeypatch):
    store.save({"sessions": {"first": {}}})
    previous = store.path.read_bytes()

    def fail(*args):
        raise PermissionError("busy")

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(SessionStoreError):
        store.save({"sessions": {"other": {}}})
    assert store.path.read_bytes() == previous
    assert not list(store.path.parent.glob("*.tmp"))


def test_raw_bytes_are_not_serializable(store):
    with pytest.raises(SessionStoreError):
        store.save({"sessions": {"s": {"source": b"raw"}}})
    assert not store.path.exists()


def test_second_load_uses_new_file_even_after_legacy_changes(store):
    initial = {"sessions": {"s": {"title": "Texto original"}}}
    store.legacy.write_text(json.dumps(initial), encoding="utf-8")
    assert store.load() == initial
    store.save({"sessions": {"new": {}}})
    store.legacy.write_bytes(b"invalid")
    assert store.load() == {"sessions": {"new": {}}}
