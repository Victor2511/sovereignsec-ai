"""Reglas compartidas para historiales locales sin depender de la interfaz."""

from collections.abc import Callable
from pathlib import Path
import re
from typing import Any, Literal

from src.memory import session_store
from src.memory.session_store import SessionRows, SessionStore, SessionStoreError
from src.privacy.aegisdoc import AegisDoc
from src.state.security_state import ProfileType, SecurityState

Area = Literal["grc", "ai_safety", "blue_team", "red_team"]
Sessions = dict[str, dict[str, Any]]
_DEFAULT_SCOPES = {
    "grc": "Evaluación integral SovereignSec AI",
    "ai_safety": "Laboratorio AI-RTA / Prompt Injection Lab",
}
SCREENSHOT_STAMP_RE = re.compile(
    r"(?i)(captura(?:\s+de\s+pantalla)?|screenshot|img)[ _-]*(\d{4}[-_]\d{2}[-_]\d{2})[ _-]*(\d{6})"
)


def normalize_markdown_fences(text: str) -> str:
    """Evita bloques de código vacíos, fences abiertos, encabezados huérfanos o separadores rotos."""
    cleaned = re.sub(r"```[a-zA-Z0-9_-]*\s*\n\s*\n\s*```", "", text)
    fence_count = len(re.findall(r"^```", cleaned, flags=re.MULTILINE))
    if fence_count % 2 == 1:
        cleaned = f"{cleaned.rstrip()}\n```"
    cleaned = re.sub(r"(?m)^#{1,6}\s*$\n?", "", cleaned)
    cleaned = re.sub(r"(?m)^-{3,}\s*$\n?(?=^\s*#{1,6}\s*$|\Z)", "", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def sanitize_attachment_name(name: str) -> str:
    """Preserva nombres de capturas con timestamp evitando falsos positivos de teléfono."""
    normalized = SCREENSHOT_STAMP_RE.sub(r"\1 \2_\3", name.strip())
    return normalize_markdown_fences(normalized)


def _normalize_md(text: str) -> str:
    cleaned = re.sub(r"\n{3,}", "\n\n", text)
    return cleaned.strip()


def serialize_state(state: SecurityState | None) -> dict[str, Any] | None:
    """Convierte SecurityState a un diccionario JSON-serializable para persistir en disco."""
    if not isinstance(state, dict):
        return None
    return {
        "session_id": state.get("session_id", ""),
        "profile": state.get("profile", "full"),
        "target_scope": state.get("target_scope", ""),
        "raw_input_summary": state.get("raw_input_summary", ""),
        "sanitized_context": state.get("sanitized_context", ""),
        "contains_sensitive_data": bool(state.get("contains_sensitive_data", False)),
        "redaction_log": list(state.get("redaction_log", [])),
        "retrieved_controls": list(state.get("retrieved_controls", [])),
        "findings": list(state.get("findings", [])),
        "artifacts": dict(state.get("artifacts", {})),
        "errors": list(state.get("errors", [])),
    }


class SessionService:
    def __init__(self, area: Area, *, data_dir: Path | None = None):
        if area not in ("blue_team", "red_team", "ai_safety", "grc"):
            raise ValueError("Área de sesiones desconocida.")
        self.area = area
        root = data_dir if data_dir is not None else session_store.DATA_DIR
        name = f"{area}_sessions.json"
        self.store = SessionStore(root / "sessions" / name, legacy=root / name)

    def save_recent(self, sessions: Sessions) -> None:
        self.store.save({"version": 1, "sessions": sessions}, limit=30)

    def load_recent(self, initial: Callable[[], dict]) -> Sessions:
        payload = self.store.load()
        if payload and payload["sessions"]:
            return payload["sessions"]
        record = initial()
        sessions = SessionRows({})
        sessions[record["id"]] = record
        self.save_recent(sessions)
        return sessions

    @staticmethod
    def most_recent(sessions: Sessions) -> str:
        return max(sessions, key=lambda sid: sessions[sid].get("updated_at", ""))

    def _conversation(self, sid: str, item: dict, aegis: AegisDoc, profile: ProfileType | None) -> dict:
        def clean(value: str) -> str:
            return aegis.sanitize(str(value), sensitivity="public").sanitized_context

        ai = self.area == "ai_safety"
        normalize = normalize_markdown_fences if ai else _normalize_md
        messages = []
        for msg in item.get("messages", []):
            if msg.get("role") not in ("user", "assistant"):
                continue
            entry = {"role": msg["role"], "content": normalize(clean(msg.get("content", "")))}
            if ai:
                entry["attachments"] = [
                    sanitize_attachment_name(str(name)) for name in (msg.get("attachments") or [])
                ]
            messages.append(entry)
        result = serialize_state(item.get("last_result"))
        if result is not None and profile is not None and not ai:
            result["profile"] = profile
        title = f"Sesión {sid}" if ai else f"Sesión GRC {sid}"
        return {
            "title": clean(item.get("title") or title),
            "scope": clean(item.get("scope") or _DEFAULT_SCOPES[self.area]),
            "messages": messages,
            "last_result": result,
        }

    def load_conversations(
        self, aegis: AegisDoc, profile: ProfileType | None = None
    ) -> tuple[Sessions, str] | None:
        payload = self.store.load()
        if not payload or not payload["sessions"]:
            return None
        sessions = {
            sid: self._conversation(sid, item, aegis, profile) for sid, item in payload["sessions"].items()
        }
        active = str(payload.get("active_id") or "")
        rows = SessionRows(sessions, original=payload["sessions"])
        return rows, active if active in rows else next(iter(rows))

    def save_conversations(self, sessions: Sessions, active_id: str, aegis: AegisDoc) -> None:
        if active_id not in sessions:
            raise SessionStoreError("No existe la sesión activa.")
        safe = {sid: self._conversation(sid, item, aegis, None) for sid, item in sessions.items()}
        self.store.save({"active_id": active_id, "sessions": safe}, source=sessions)
