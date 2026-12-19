"""Conversión de respuestas del chat al formato de historial del MVP."""

from types import SimpleNamespace


def serialize_answer(answer) -> dict:
    if isinstance(answer, dict):
        return {
            "text": str(answer.get("text", "")),
            "mode": str(answer.get("mode", "field")),
            "focus_pid": answer.get("focus_pid"),
        }
    return {
        "text": getattr(answer, "text", str(answer)),
        "mode": getattr(answer, "mode", "field"),
        "focus_pid": getattr(answer, "focus_pid", None),
    }


def hydrate_answer(payload) -> SimpleNamespace:
    if isinstance(payload, SimpleNamespace):
        return payload
    if isinstance(payload, dict):
        return SimpleNamespace(
            text=str(payload.get("text", "")),
            mode=str(payload.get("mode", "field")),
            focus_pid=payload.get("focus_pid"),
        )
    return SimpleNamespace(text=str(payload), mode="field", focus_pid=None)
