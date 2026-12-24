use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::path::Path;

#[pyfunction]
#[pyo3(signature = (text, mask_ipv4=false))]
fn redact_text(py: Python<'_>, text: &str, mask_ipv4: bool) -> PyResult<Py<PyDict>> {
    let report = redactor_rs::redact_text(text, mask_ipv4);
    let dict = PyDict::new_bound(py);
    dict.set_item("redacted_text", report.redacted_text)?;
    dict.set_item("findings_count", report.findings_count)?;
    dict.set_item("categories_matched", report.categories_matched)?;
    Ok(dict.unbind())
}

#[pyfunction]
#[pyo3(signature = (artifact_id, sha256_hex, artifact_path, expected_bytes=None, allow_fallback=false))]
fn verify_manifest_gate(
    py: Python<'_>,
    artifact_id: &str,
    sha256_hex: &str,
    artifact_path: &str,
    expected_bytes: Option<u64>,
    allow_fallback: bool,
) -> PyResult<Py<PyDict>> {
    let manifest = runtime_rs::ArtifactManifest {
        artifact_id: artifact_id.to_string(),
        sha256_hex: sha256_hex.to_string(),
        expected_bytes,
        allow_fallback,
    };
    let decision = runtime_rs::verify_manifest_gate(&manifest, Path::new(artifact_path));
    let dict = PyDict::new_bound(py);
    dict.set_item("allowed", decision.allowed)?;
    dict.set_item("reason", decision.reason)?;
    dict.set_item("computed_sha256", decision.computed_sha256)?;
    Ok(dict.unbind())
}

#[pyfunction]
fn parse_services_xml(py: Python<'_>, xml_content: &str) -> PyResult<Vec<Py<PyDict>>> {
    let entries = ingest_rs::parse_services_xml(xml_content)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let dict = PyDict::new_bound(py);
        dict.set_item("protocol", entry.protocol)?;
        dict.set_item("port", entry.port)?;
        dict.set_item("service_name", entry.service_name)?;
        out.push(dict.unbind());
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (raw_json, max_items=256))]
fn parse_json_findings(
    py: Python<'_>,
    raw_json: &str,
    max_items: usize,
) -> PyResult<Vec<Py<PyDict>>> {
    let records = ingest_rs::parse_json_findings(raw_json, max_items)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;

    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let dict = PyDict::new_bound(py);
        dict.set_item("kind", rec.kind)?;
        dict.set_item("locator", rec.locator)?;
        dict.set_item("summary", rec.summary)?;
        out.push(dict.unbind());
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (raw_logs, source="log", max_lines=1024))]
fn parse_log_lines(
    py: Python<'_>,
    raw_logs: &str,
    source: &str,
    max_lines: usize,
) -> PyResult<Vec<Py<PyDict>>> {
    let records = ingest_rs::parse_log_lines(raw_logs, source, max_lines);

    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let dict = PyDict::new_bound(py);
        dict.set_item("kind", rec.kind)?;
        dict.set_item("locator", rec.locator)?;
        dict.set_item("summary", rec.summary)?;
        out.push(dict.unbind());
    }
    Ok(out)
}

#[pymodule]
fn sovereign_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(redact_text, m)?)?;
    m.add_function(wrap_pyfunction!(verify_manifest_gate, m)?)?;
    m.add_function(wrap_pyfunction!(parse_services_xml, m)?)?;
    m.add_function(wrap_pyfunction!(parse_json_findings, m)?)?;
    m.add_function(wrap_pyfunction!(parse_log_lines, m)?)?;
    Ok(())
}
