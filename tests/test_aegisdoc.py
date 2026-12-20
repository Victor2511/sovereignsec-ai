"""Pruebas unitarias para el módulo AegisDoc."""

import pytest

from src.privacy.aegisdoc import AegisDoc


def test_http_status_preserves_method_without_exposing_names():
    result = AegisDoc().sanitize("HTTP GET / 200, JUAN PEREZ, HTTP POST / 404")
    assert result.sanitized_context == "HTTP GET / 200, [REDACTED_PERSON], HTTP POST / 404"


def test_redacts_sensitive_text_and_exposes_only_sanitized_state():
    raw = (
        'Correo: persona@example.test. Host: 192.168.10.5. DNS: 8.8.8.8.\n'
        'Cédula: V-12.345.678. "api_key": "test@example.test"\n'
        "-----BEGIN PRIVATE KEY-----\nmaterial de prueba\n-----END PRIVATE KEY-----"
    )
    result = AegisDoc().sanitize(raw, sensitivity="public")

    assert result.sensitivity == "confidential"
    assert result.as_state_update() == {
        "sanitized_context": (
            'Correo: [REDACTED_EMAIL]. Host: [REDACTED_INTERNAL_IP]. DNS: 8.8.8.8.\n'
            'Cédula: [REDACTED_GOV_ID]. [REDACTED_SECRET]\n[REDACTED_PRIVATE_KEY]'
        ),
        "contains_sensitive_data": True,
        "redaction_log": ["email: 1", "ipv4_private: 1", "cedula_ve: 1", "api_key_or_token: 1", "private_key: 1"],
    }


@pytest.mark.parametrize("sensitivity", ["internal", "confidential", "forensic"])
def test_preserves_nonpublic_origin_even_without_matches(sensitivity):
    result = AegisDoc().sanitize("Texto de prueba sin patrones.", sensitivity=sensitivity)

    assert result.contains_sensitive_data
    assert result.sensitivity == sensitivity
    assert not result.redaction_log


def test_redacted_data_cannot_be_reclassified_as_public():
    doc = AegisDoc()
    result = doc.sanitize("persona@example.test", sensitivity="forensic")

    assert result.sensitivity == "forensic"
    assert doc.sanitize(result.sanitized_context, sensitivity="public").contains_sensitive_data
