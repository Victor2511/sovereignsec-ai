use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub artifact_id: String,
    pub sha256_hex: String,
    pub expected_bytes: Option<u64>,
    pub allow_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    pub allowed: bool,
    pub reason: String,
    pub computed_sha256: Option<String>,
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let data = fs::read(path).map_err(|e| format!("failed to read artifact: {e}"))?;
    let len = data.len() as u64;
    Ok((sha256_bytes(&data), len))
}

pub fn verify_manifest_gate(manifest: &ArtifactManifest, artifact_path: &Path) -> GateDecision {
    let expected = manifest.sha256_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return GateDecision {
            allowed: false,
            reason: "invalid_manifest_sha256".to_string(),
            computed_sha256: None,
        };
    }

    let (computed, actual_bytes) = match sha256_file(artifact_path) {
        Ok(pair) => pair,
        Err(err) => {
            return GateDecision {
                allowed: false,
                reason: format!("artifact_io_error:{err}"),
                computed_sha256: None,
            };
        }
    };

    if let Some(expected_len) = manifest.expected_bytes {
        if actual_bytes != expected_len {
            return GateDecision {
                allowed: false,
                reason: "size_mismatch".to_string(),
                computed_sha256: Some(computed),
            };
        }
    }

    if computed != expected {
        return GateDecision {
            allowed: false,
            reason: "sha256_mismatch".to_string(),
            computed_sha256: Some(computed),
        };
    }

    GateDecision {
        allowed: true,
        reason: "verified".to_string(),
        computed_sha256: Some(computed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_artifact_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("sovereignsec_{tag}_{nanos}.bin"))
    }

    #[test]
    fn verifies_matching_artifact_manifest() {
        let path = temp_artifact_path("ok");
        let payload = b"onnx-weights-placeholder";
        fs::write(&path, payload).expect("write temp file");

        let manifest = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: sha256_bytes(payload),
            expected_bytes: Some(payload.len() as u64),
            allow_fallback: false,
        };

        let decision = verify_manifest_gate(&manifest, &path);
        let _ = fs::remove_file(&path);

        assert!(decision.allowed);
        assert_eq!(decision.reason, "verified");
    }

    #[test]
    fn fails_closed_on_hash_mismatch() {
        let path = temp_artifact_path("bad");
        fs::write(&path, b"tampered").expect("write temp file");

        let manifest = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: "0".repeat(64),
            expected_bytes: None,
            allow_fallback: false,
        };

        let decision = verify_manifest_gate(&manifest, &path);
        let _ = fs::remove_file(&path);

        assert!(!decision.allowed);
        assert_eq!(decision.reason, "sha256_mismatch");
    }

    #[test]
    fn fails_closed_on_missing_file() {
        let path = temp_artifact_path("missing");
        let manifest = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: "a".repeat(64),
            expected_bytes: None,
            allow_fallback: false,
        };

        let decision = verify_manifest_gate(&manifest, &path);
        assert!(!decision.allowed);
        assert!(decision.reason.starts_with("artifact_io_error:"));
    }
}
