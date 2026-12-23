pub fn redact_basic(input: &str) -> String {
    input.replace("Bearer ", "[REDACTED_BEARER] ")
}
