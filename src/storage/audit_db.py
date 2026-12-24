from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.core_ai.contracts import FunctionResult
from .native_bridge import bridge_status, redact_json_payload


def compute_cache_key(
    function_name: str,
    profile: str,
    level: int,
    inputs: dict[str, Any],
    manifest_sha256: str | None = None,
) -> str:
    canonical = json.dumps(
        {
            "function_name": function_name,
            "profile": profile,
            "level": level,
            "inputs": inputs,
            "manifest_sha256": manifest_sha256 or "",
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditRecord:
    cache_key: str
    function_name: str
    profile: str
    level_used: int
    abstained: bool
    created_at: float
    result: FunctionResult


class NativeRedactionError(RuntimeError):
    """Se lanza cuando la compuerta nativa de redacción no está disponible."""


class AuditDB:
    """Almacén local de auditoría, eventos y caché por hash en SQLite."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_cache (
                    cache_key TEXT PRIMARY KEY,
                    function_name TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    level_used INTEGER NOT NULL,
                    abstained INTEGER NOT NULL,
                    abstention_reason TEXT,
                    result_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    task TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    level_used INTEGER NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_fn_created
                ON audit_cache (function_name, created_at DESC)
                """
            )

    def get(self, cache_key: str) -> FunctionResult | None:
        row = self._conn.execute(
            "SELECT result_json FROM audit_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if row is None:
            return None
        return FunctionResult.model_validate_json(row["result_json"])

    def put(self, cache_key: str, result: FunctionResult) -> None:
        now = time.time()
        serialized = result.model_dump_json()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_cache (
                    cache_key, function_name, profile, level_used,
                    abstained, abstention_reason, result_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    level_used = excluded.level_used,
                    abstained = excluded.abstained,
                    abstention_reason = excluded.abstention_reason,
                    result_json = excluded.result_json,
                    created_at = excluded.created_at
                """,
                (
                    cache_key,
                    result.function_name,
                    result.profile,
                    int(result.level_used),
                    int(result.abstained),
                    result.abstention_reason,
                    serialized,
                    now,
                ),
            )

    def log_event(
        self,
        event_type: str,
        task: str,
        profile: str,
        level: int,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_type, task, profile, level_used, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    task,
                    profile,
                    int(level),
                    json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
                    time.time(),
                ),
            )

    def put_cached_result_redacted(
        self,
        cache_key: str,
        task: str,
        profile: str,
        level: int,
        result_dict: dict[str, Any],
        *,
        mask_ipv4: bool = False,
        fail_closed: bool = True,
    ) -> dict[str, Any]:
        red = redact_json_payload(result_dict, mask_ipv4=mask_ipv4)
        if not red["ok"]:
            self.log_event(
                event_type="cache_redaction_blocked",
                task=task,
                profile=profile,
                level=level,
                details={"cache_key": cache_key, "reason": red["reason"]},
            )
            if fail_closed:
                raise NativeRedactionError(f"Redaction blocked cache write: {red['reason']}")
            return {"stored": False, "reason": red["reason"], "findings_count": 0}

        sanitized_payload = json.loads(red["redacted_json"])
        result_obj = FunctionResult.model_validate(sanitized_payload)
        self.put(cache_key=cache_key, result=result_obj)
        self.log_event(
            event_type="cache_stored_redacted",
            task=task,
            profile=profile,
            level=level,
            details={
                "cache_key": cache_key,
                "backend": bridge_status().backend,
                "findings_count": red["findings_count"],
                "categories_matched": red["categories_matched"],
            },
        )
        return {
            "stored": True,
            "reason": None,
            "findings_count": red["findings_count"],
            "categories_matched": red["categories_matched"],
        }

    def recent(self, function_name: str | None = None, limit: int = 20) -> list[AuditRecord]:
        if function_name is not None:
            rows = self._conn.execute(
                """
                SELECT cache_key, function_name, profile, level_used, abstained, result_json, created_at
                FROM audit_cache
                WHERE function_name = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (function_name, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT cache_key, function_name, profile, level_used, abstained, result_json, created_at
                FROM audit_cache
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            AuditRecord(
                cache_key=r["cache_key"],
                function_name=r["function_name"],
                profile=r["profile"],
                level_used=int(r["level_used"]),
                abstained=bool(r["abstained"]),
                created_at=float(r["created_at"]),
                result=FunctionResult.model_validate_json(r["result_json"]),
            )
            for r in rows
        ]

    def close(self) -> None:
        self._conn.close()
