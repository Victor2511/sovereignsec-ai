"""Proyecciones mínimas de documentos para las skills de dominio."""

from collections.abc import Callable
import csv
from datetime import datetime, timezone
from io import StringIO
from itertools import islice
import json
import re

from pydantic import BaseModel

from src.core import SkillContext, SkillRequest
from src.skills.blue_team.evidence_timeline import EvidenceDates, EvidenceTimeline, Stamp
from src.skills.blue_team.log_anomaly import LogAnomaly
from src.skills.cloud_sec.control_mapping import CONTROL_MAP, CloudReferences, ControlMapping
from src.skills.red_team.report_quality import LIMIT, MAX_CHARS, Recommendations, ReportQuality
from src.skills.red_team.report_validation import ReportRow, ReportRows, ReportValidation
from src.state.security_state import Finding

from ._common import AgentRuntime

MAX_DATES = 1000
_DATE_KEYS = ("@timestamp", "timestamp", "datetime", "date", "time", "ts")
_ISO = re.compile(
    r"^\[?(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?)(?=$|[\s\],])"
)


def _date(value: object) -> Stamp:
    if value is None or (isinstance(value, str) and value.strip() in ("", "-")):
        return "missing"
    try:
        if type(value) in (int, float):
            return datetime.fromtimestamp(value, timezone.utc)
        if not isinstance(value, str) or len(value) > 64:
            return "invalid"
        value = value.strip()
        if re.fullmatch(r"\d{10}(?:\.\d+)?", value):
            return datetime.fromtimestamp(float(value), timezone.utc)
        if not _ISO.fullmatch(value):
            return "invalid"
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else "no_timezone"
    except (ValueError, OverflowError, OSError):
        return "invalid"


def _record_date(record: object) -> Stamp:
    if not isinstance(record, dict):
        return "invalid"
    return _date(next((record[key] for key in _DATE_KEYS if key in record), None))


def _dates(text: str):
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            pass
        else:
            for record in data if isinstance(data, list) else [data]:
                yield _record_date(record)
            return
    stream = StringIO(text)
    first = stream.readline().strip()
    stream.seek(0)
    if "," in first and set(first.split(",")).intersection(_DATE_KEYS):
        try:
            for record in csv.DictReader(stream):
                yield _record_date(record)
        except csv.Error:
            yield "invalid"
        return
    fields = None
    for line in stream:
        line = line.rstrip("\r\n")
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif not line.strip() or line.startswith("#"):
            continue
        elif fields:
            yield _record_date(dict(zip(fields, line.split("\t"))))
        elif line.lstrip().startswith("{"):
            try:
                yield _record_date(json.loads(line))
            except (ValueError, RecursionError):
                yield "invalid"
        else:
            match = _ISO.match(line.lstrip())
            yield _date(match[1]) if match else "missing"


def _apply(
    runtime: AgentRuntime, agent: str, skill_id: str, artifacts: dict[str, str], prepare: Callable[[], BaseModel],
) -> None:
    key = skill_id.replace(".", "_")
    artifacts.pop(key, None)
    executor = runtime.document_skills
    profile = runtime.profile.name
    if skill_id not in executor.allowed(agent, profile):
        return
    context = SkillContext(agent_id=agent, profile=profile, skill_id=skill_id)
    request = SkillRequest(context=context, payload=prepare())
    result = executor.execute(request, agent_id=agent, profile=profile)
    artifacts[key] = result.output.model_dump_json()


def anomalies(runtime: AgentRuntime, logs: str, artifacts: dict[str, str]) -> None:
    def prepare():
        from src.tools.blue_windows import project

        return project(logs)

    _apply(runtime, "blue_team", LogAnomaly.ID, artifacts, prepare)


def timeline(runtime: AgentRuntime, logs: str, artifacts: dict[str, str]) -> None:
    def prepare():
        values = tuple(islice(_dates(logs), MAX_DATES + 1))
        return EvidenceDates(dates=values[:MAX_DATES], truncated=len(values) > MAX_DATES)

    _apply(runtime, "blue_team", EvidenceTimeline.ID, artifacts, prepare)


def map_controls(runtime: AgentRuntime, findings: list[Finding], artifacts: dict[str, str]) -> None:
    def prepare():
        return CloudReferences(rules=tuple(
            item["id"] if item["id"] in CONTROL_MAP else "unknown" for item in findings
        ))

    _apply(runtime, "cloud_sec", ControlMapping.ID, artifacts, prepare)


def validate_report(runtime: AgentRuntime, findings: list[Finding], artifacts: dict[str, str]) -> None:
    def prepare():
        rows = []
        for item in findings:
            owner = item.get("owner")
            rows.append(ReportRow(
                has_reference=bool(item["id"].strip() and any(ref.strip() for ref in item["frameworks"])),
                has_owner=isinstance(owner, str) and bool(owner.strip()),
                has_evidence=bool(item["evidence_sanitized"].strip()),
            ))
        return ReportRows(rows=tuple(rows))

    def recommendations():
        texts = []
        for row in findings[:LIMIT]:
            text = row.get("remediation") or ""
            if len(text) > MAX_CHARS:
                texts.append(None)
                continue
            clean = runtime.aegisdoc.sanitize(text, sensitivity="internal").sanitized_context
            texts.append(clean if len(clean) <= MAX_CHARS else None)
        return Recommendations(texts=tuple(texts), omitted=len(findings) - len(texts))

    _apply(runtime, "red_team", ReportValidation.ID, artifacts, prepare)
    _apply(runtime, "red_team", ReportQuality.ID, artifacts, recommendations)
