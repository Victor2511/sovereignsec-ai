use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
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
    let file = File::open(path).map_err(|e| format!("failed to open artifact: {e}"))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;

    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read artifact: {e}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total_bytes = total_bytes.saturating_add(read as u64);
    }

    Ok((hex::encode(hasher.finalize()), total_bytes))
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

    if artifact_path.as_os_str().is_empty() {
        return GateDecision {
            allowed: false,
            reason: "artifact_io_error:empty_path".to_string(),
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

pub fn write_artifact_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = path.with_extension("tmp");
    fs::write(&tmp_path, data)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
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
            sha256_hex: sha256_bytes(payload).to_ascii_uppercase(),
            expected_bytes: Some(payload.len() as u64),
            allow_fallback: false,
        };

        let decision = verify_manifest_gate(&manifest, &path);
        let _ = fs::remove_file(&path);

        assert!(decision.allowed);
        assert_eq!(decision.reason, "verified");
        assert_eq!(decision.computed_sha256.as_deref(), Some(sha256_bytes(payload).as_str()));
    }

    #[test]
    fn fails_closed_on_hash_mismatch() {
        let path = temp_artifact_path("bad");
        fs::write(&path, b"tampered").expect("write temp file");

        let manifest = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: "0".repeat(64),
            expected_bytes: None,
            allow_fallback: true,
        };

        let decision = verify_manifest_gate(&manifest, &path);
        let _ = fs::remove_file(&path);

        assert!(!decision.allowed);
        assert_eq!(decision.reason, "sha256_mismatch");
    }

    #[test]
    fn fails_closed_on_size_mismatch_and_invalid_hash() {
        let path = temp_artifact_path("size");
        fs::write(&path, b"short").expect("write temp file");
        let digest = sha256_bytes(b"short");

        let bad_size = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: digest,
            expected_bytes: Some(999),
            allow_fallback: false,
        };
        let d_size = verify_manifest_gate(&bad_size, &path);
        let _ = fs::remove_file(&path);

        assert!(!d_size.allowed);
        assert_eq!(d_size.reason, "size_mismatch");

        let bad_hex = ArtifactManifest {
            artifact_id: "safety_onnx_v1".to_string(),
            sha256_hex: "not-a-sha256".to_string(),
            expected_bytes: None,
            allow_fallback: false,
        };
        let d_hex = verify_manifest_gate(&bad_hex, &path);
        assert!(!d_hex.allowed);
        assert_eq!(d_hex.reason, "invalid_manifest_sha256");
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
