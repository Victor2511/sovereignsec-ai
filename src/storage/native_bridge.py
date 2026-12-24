from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import json

try:
    import sovereign_py as _native  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    _native = None


@dataclass(frozen=True)
class NativeBridgeStatus:
    available: bool
    backend: str


def bridge_status() -> NativeBridgeStatus:
    if _native is None:
        return NativeBridgeStatus(available=False, backend="unavailable")
    return NativeBridgeStatus(available=True, backend="pyo3:sovereign_py")


def native_redact_text(text: str, mask_ipv4: bool = False) -> dict[str, Any]:
    if _native is None:
        return {
            "redacted_text": "",
            "findings_count": 0,
            "categories_matched": [],
            "abstained": True,
            "reason": "native_bridge_unavailable",
        }
    report = _native.redact_text(text, mask_ipv4=mask_ipv4)
    return {**report, "abstained": False, "reason": None}


def native_verify_manifest(
    artifact_id: str,
    sha256_hex: str,
    artifact_path: str,
    expected_bytes: int | None = None,
    allow_fallback: bool = False,
) -> dict[str, Any]:
    if _native is None:
        return {
            "allowed": False,
            "reason": "native_bridge_unavailable",
            "computed_sha256": None,
        }
    return _native.verify_manifest_gate(
        artifact_id=artifact_id,
        sha256_hex=sha256_hex,
        artifact_path=artifact_path,
        expected_bytes=expected_bytes,
        allow_fallback=allow_fallback,
    )





def redact_json_payload(payload: dict[str, Any], mask_ipv4: bool = False) -> dict[str, Any]:
    raw_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    report = native_redact_text(raw_json, mask_ipv4=mask_ipv4)
    if report.get("abstained"):
        return {
            "ok": False,
            "reason": report.get("reason", "native_bridge_unavailable"),
            "redacted_json": None,
            "findings_count": 0,
            "categories_matched": [],
        }

    redacted_str = report["redacted_text"]
    try:
        redacted_obj = json.loads(redacted_str)
    except json.JSONDecodeError:
        # Si una sustitución como [REDACTED_SECRET] rompe comillas JSON,
        # conservamos el string sanitizado como sobre explícito.
        redacted_obj = {"_redacted_raw": redacted_str}

    return {
        "ok": True,
        "reason": None,
        "redacted_json": json.dumps(redacted_obj, ensure_ascii=False, sort_keys=True),
        "findings_count": int(report.get("findings_count", 0)),
        "categories_matched": list(report.get("categories_matched", [])),
    }

def native_parse_services_xml(xml_content: str) -> dict[str, Any]:
    if _native is None:
        return {
            "ok": False,
            "reason": "native_bridge_unavailable",
            "entries": [],
        }
    entries = _native.parse_services_xml(xml_content)
    return {
        "ok": True,
        "reason": None,
        "entries": entries,
    }


@dataclass(frozen=True)
class ManifestGateResult:
    allowed: bool
    reason: str
    computed_sha256: str | None
    artifact_id: str


def enforce_manifest_gate(
    *,
    artifact_id: str,
    sha256_hex: str,
    artifact_path: str,
    expected_bytes: int | None = None,
    allow_fallback: bool = False,
) -> ManifestGateResult:
    decision = native_verify_manifest(
        artifact_id=artifact_id,
        sha256_hex=sha256_hex,
        artifact_path=artifact_path,
        expected_bytes=expected_bytes,
        allow_fallback=allow_fallback,
    )
    return ManifestGateResult(
        allowed=bool(decision.get("allowed", False)),
        reason=str(decision.get("reason", "gate_rejected")),
        computed_sha256=decision.get("computed_sha256"),
        artifact_id=artifact_id,
    )
