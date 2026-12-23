pub fn check_abstention(confidence: f32, threshold: f32) -> bool {
    confidence < threshold
}
