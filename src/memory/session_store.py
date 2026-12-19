"""Persistencia JSON local de sesiones. No depende de Streamlit ni de los agentes."""

import json
import os
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock

from filelock import FileLock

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


class SessionConflict(SessionStoreError):
    """La misma sesión cambió en otra copia."""


def _revisions(rows: dict) -> dict[str, bytes]:
    return {
        sid: sha256(json.dumps(row, sort_keys=True, allow_nan=False).encode()).digest()
        for sid, row in rows.items()
    }


class SessionRows(dict):
    """Versión leída y vista local, sin guardar metadatos en el JSON."""

    def __init__(self, rows: dict, *, original: dict | None = None):
        super().__init__(rows)
        self.local = _revisions(rows)
        self.disk = self.local if original is None else _revisions(original)


def _merge(rows: dict, current: dict, base: SessionRows, local: dict[str, bytes]) -> dict:
    disk = _revisions(current)
    merged = dict(current)
    for sid in dict.fromkeys([*base.local, *rows]):
        if local.get(sid) == base.local.get(sid):
            continue
        if disk.get(sid) not in (base.disk.get(sid), local.get(sid)):
            raise SessionConflict(
                "Hay un conflicto de sesión. Conserva tus cambios locales y recarga la página antes de reintentar."
            )
        if sid in rows:
            merged[sid] = rows[sid]
        else:
            merged.pop(sid, None)
    return merged


class SessionStore:
    def __init__(self, path: Path, *, legacy: Path | None = None):
        self.path = path
        self.legacy = legacy
        self._last = SessionRows({})

    @contextmanager
    def _locked(self):
        with _LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with FileLock(str(self.path) + ".lock", timeout=10):
                yield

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

    def _read(self) -> dict | None:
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

    def load(self) -> dict | None:
        """Copia un legado válido una sola vez bajo el mismo bloqueo que save."""
        try:
            with self._locked():
                payload = self._read()
                self._last = SessionRows(payload["sessions"] if payload else {})
                if payload is not None:
                    payload["sessions"] = self._last
                return payload
        except (OSError, ValueError) as exc:
            raise SessionStoreError(f"No se pudo leer o migrar {self.path.name}.") from exc

    def save(self, payload: dict, *, source: dict | None = None, limit: int | None = None) -> None:
        _validate(payload)
        rows = payload["sessions"]
        source = rows if source is None else source
        try:
            with self._locked():
                base = source if isinstance(source, SessionRows) else self._last
                current = self._read() or {"sessions": {}}
                local = _revisions(rows)
                merged = _merge(rows, current["sessions"], base, local)
                if limit is not None:
                    ordered = sorted(merged, key=lambda sid: merged[sid].get("updated_at", ""), reverse=True)
                    merged = {sid: merged[sid] for sid in ordered[:limit]}
                result = {**current, **payload, "sessions": merged}
                if "active_id" in result and result["active_id"] not in merged:
                    raise SessionConflict("Hay un conflicto de sesión. Recarga para seleccionar una sesión vigente.")
                data = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
                self._publish(data)
                # No aceptar como vistas las ediciones remotas que aún no conoce la interfaz.
                base.disk = {
                    sid: base.disk[sid] if base.local.get(sid) == rev else rev
                    for sid, rev in local.items()
                }
                base.local = local
                self._last = base
        except (OSError, TypeError, ValueError) as exc:
            raise SessionStoreError(f"No se pudo guardar {self.path.name}.") from exc
