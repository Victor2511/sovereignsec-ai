use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPolicy {
    Strict,
    SocPreserveIp,
}

impl RedactionPolicy {
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "soc_preserve_ip" | "soc" | "preserve_ip" => Self::SocPreserveIp,
            _ => Self::Strict,
        }
    }

    pub fn masks_ipv4(self) -> bool {
        matches!(self, Self::Strict)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub redacted_text: String,
    pub findings_count: usize,
    pub categories_matched: Vec<String>,
}

struct CompiledRule {
    category: &'static str,
    replacement: &'static str,
    regex: Regex,
}

fn rules() -> &'static Vec<CompiledRule> {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CompiledRule {
                category: "private_key",
                replacement: "[REDACTED_PRIVATE_KEY]",
                regex: Regex::new(
                    r"(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
                )
                .expect("valid private_key regex"),
            },
            CompiledRule {
                category: "aws_key",
                replacement: "[REDACTED_AWS_KEY]",
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
                    .expect("valid aws_key regex"),
            },
            CompiledRule {
                category: "bearer_token",
                replacement: "Bearer [REDACTED_TOKEN]",
                regex: Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
                    .expect("valid bearer_token regex"),
            },
            CompiledRule {
                category: "credential_kv",
                replacement: "$1=[REDACTED_SECRET]",
                regex: Regex::new(
                    r#"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{8,}['"]?"#,
                )
                .expect("valid credential_kv regex"),
            },
            CompiledRule {
                category: "email",
                replacement: "[REDACTED_EMAIL]",
                regex: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                    .expect("valid email regex"),
            },
            CompiledRule {
                category: "ipv4",
                replacement: "[REDACTED_IP]",
                regex: Regex::new(
                    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
                )
                .expect("valid ipv4 regex"),
            },
        ]
    })
}

pub fn redact_text(input: &str, mask_ipv4: bool) -> RedactionReport {
    let mut current = input.to_string();
    let mut findings_count = 0usize;
    let mut categories = Vec::new();

    for rule in rules() {
        if rule.category == "ipv4" && !mask_ipv4 {
            continue;
        }
        let matches = rule.regex.find_iter(&current).count();
        if matches > 0 {
            findings_count += matches;
            categories.push(rule.category.to_string());
            current = rule.regex.replace_all(&current, rule.replacement).into_owned();
        }
    }

    RedactionReport {
        redacted_text: current,
        findings_count,
        categories_matched: categories,
    }
}

pub fn redact_with_policy(input: &str, policy: RedactionPolicy) -> RedactionReport {
    redact_text(input, policy.masks_ipv4())
}

#[cfg(feature = "python")]
mod python_bindings {
    use super::*;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    #[pyfunction(signature = (text, mask_ipv4 = true))]
    fn py_redact_text<'py>(
        py: Python<'py>,
        text: &str,
        mask_ipv4: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let report = redact_text(text, mask_ipv4);
        let dict = PyDict::new_bound(py);
        dict.set_item("redacted_text", report.redacted_text)?;
        dict.set_item("findings_count", report.findings_count)?;
        dict.set_item("categories_matched", report.categories_matched)?;
        Ok(dict)
    }

    #[pyfunction(signature = (text, policy = "strict"))]
    fn py_redact_with_policy<'py>(
        py: Python<'py>,
        text: &str,
        policy: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let parsed = RedactionPolicy::from_str_lossy(policy);
        let report = redact_with_policy(text, parsed);
        let dict = PyDict::new_bound(py);
        dict.set_item("redacted_text", report.redacted_text)?;
        dict.set_item("findings_count", report.findings_count)?;
        dict.set_item("categories_matched", report.categories_matched)?;
        Ok(dict)
    }

    #[pymodule]
    fn redactor_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(py_redact_text, m)?)?;
        m.add_function(wrap_pyfunction!(py_redact_with_policy, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_pii_while_preserving_ipv4_when_disabled() {
        let sample = "user=admin@corp.local api_key=sk_live_9999999999999999 host=10.10.0.5";
        let report = redact_with_policy(sample, RedactionPolicy::SocPreserveIp);

        assert!(!report.redacted_text.contains("admin@corp.local"));
        assert!(!report.redacted_text.contains("sk_live_9999999999999999"));
        assert!(report.redacted_text.contains("10.10.0.5"));
        assert!(report.categories_matched.contains(&"email".to_string()));
        assert!(report.categories_matched.contains(&"credential_kv".to_string()));
    }

    #[test]
    fn redacts_ipv4_when_strict_policy() {
        let sample = "AKIAIOSFODNN7EXAMPLE en 192.168.1.38";
        let report = redact_with_policy(sample, RedactionPolicy::Strict);

        assert!(report.redacted_text.contains("[REDACTED_AWS_KEY]"));
        assert!(report.redacted_text.contains("[REDACTED_IP]"));
        assert_eq!(report.findings_count, 2);
    }

    #[test]
    fn redacts_crlf_private_key() {
        let sample = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc123\r\n-----END OPENSSH PRIVATE KEY-----";
        let report = redact_text(sample, true);

        assert_eq!(report.redacted_text, "[REDACTED_PRIVATE_KEY]");
        assert_eq!(report.categories_matched, vec!["private_key".to_string()]);
    }
}
