"""Persistencia JSON local de sesiones. No depende de Streamlit ni de los agentes."""

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
_LOCK = RLock()


class SessionStoreError(RuntimeError):
    """Fallo de almacenamiento que se puede comunicar sin mostrar el historial."""


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SessionStoreError("El historial contiene claves duplicadas.")
    return result


def _validate(payload: dict) -> None:
    sessions = payload.get("sessions") if isinstance(payload, dict) else None
    if not isinstance(sessions, dict) or payload.get("version", 1) != 1:
        raise SessionStoreError("Formato de sesiones inválido o versión no compatible.")
    for sid, record in sessions.items():
        if not isinstance(sid, str) or not sid or not isinstance(record, dict):
            raise SessionStoreError("Registro de sesión inválido.")
        messages = record.get("messages", [])
        if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
            raise SessionStoreError("Historial de mensajes inválido.")
        if not isinstance(record.get("updated_at", ""), str):
            raise SessionStoreError("Fecha de sesión inválida.")
        result = record.get("last_result")
        if result is not None:
            if not isinstance(result, dict) or not isinstance(result.get("artifacts", {}), dict):
                raise SessionStoreError("Resultado de sesión inválido.")
            for key in ("redaction_log", "retrieved_controls", "findings", "errors"):
                if not isinstance(result.get(key, []), list):
                    raise SessionStoreError("Lista de resultados inválida.")


class SessionStore:
    def __init__(self, path: Path, *, legacy: Path | None = None):
        self.path = path
        self.legacy = legacy

    def _publish(self, data: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = NamedTemporaryFile(dir=self.path.parent, suffix=".tmp", delete=False)
        temp = Path(handle.name)
        try:
            with handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if temp.read_bytes() != data:
                raise SessionStoreError("La comprobación de integridad de sesiones falló.")
            temp.replace(self.path)
        finally:
            temp.unlink(missing_ok=True)

    def load(self) -> dict | None:
        """Copia un legado válido una sola vez. Un destino dañado nunca activa el legado."""
        with _LOCK:
            try:
                try:
                    data = self.path.read_bytes()
                    migrate = False
                except FileNotFoundError:
                    if self.legacy is None:
                        return None
                    try:
                        data = self.legacy.read_bytes()
                    except FileNotFoundError:
                        return None
                    migrate = True
                payload = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_keys)
                _validate(payload)
                if migrate:
                    self._publish(data)
                return payload
            except (OSError, ValueError) as exc:
                raise SessionStoreError(f"No se pudo leer o migrar {self.path.name}.") from exc

    def save(self, payload: dict) -> None:
        with _LOCK:
            _validate(payload)
            try:
                data = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
                self.load()  # No sustituir un historial que no se puede interpretar.
                self._publish(data)
            except (OSError, TypeError, ValueError) as exc:
                raise SessionStoreError(f"No se pudo guardar {self.path.name}.") from exc
