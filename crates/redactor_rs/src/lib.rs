use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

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
                    r#"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"#,
                )
                .expect("valid private_key regex"),
            },
            CompiledRule {
                category: "aws_key",
                replacement: "[REDACTED_AWS_KEY]",
                regex: Regex::new(r#"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"#)
                    .expect("valid aws_key regex"),
            },
            CompiledRule {
                category: "bearer_token",
                replacement: "Bearer [REDACTED_TOKEN]",
                regex: Regex::new(r#"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"#)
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
                regex: Regex::new(r#"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#)
                    .expect("valid email regex"),
            },
            CompiledRule {
                category: "ipv4",
                replacement: "[REDACTED_IP]",
                regex: Regex::new(
                    r#"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"#,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_pii_while_preserving_ipv4_when_disabled() {
        let sample = "user=admin@corp.local api_key=sk_live_9999999999999999 host=10.10.0.5";
        let report = redact_text(sample, false);

        assert!(!report.redacted_text.contains("admin@corp.local"));
        assert!(!report.redacted_text.contains("sk_live_9999999999999999"));
        assert!(report.redacted_text.contains("10.10.0.5"));
        assert!(report.categories_matched.contains(&"email".to_string()));
        assert!(report.categories_matched.contains(&"credential_kv".to_string()));
    }

    #[test]
    fn redacts_ipv4_when_enabled() {
        let sample = "AKIAIOSFODNN7EXAMPLE en 192.168.1.38";
        let report = redact_text(sample, true);

        assert!(report.redacted_text.contains("[REDACTED_AWS_KEY]"));
        assert!(report.redacted_text.contains("[REDACTED_IP]"));
        assert_eq!(report.findings_count, 2);
    }
}
