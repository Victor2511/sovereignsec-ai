use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ParsedArtifact {
    pub source_type: String,
    pub record_count: usize,
}

pub fn parse_summary(source_type: &str, record_count: usize) -> ParsedArtifact {
    ParsedArtifact {
        source_type: source_type.to_string(),
        record_count,
    }
}
