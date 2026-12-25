use super::*;
use crate::engine::DetectionEvidence;

#[test]
fn detect_is_documented_no_match() {
    let adapter = SolfasysAdapter;

    let input = DetectionEvidence::new(Architecture::X86, vec!["solfasys.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
}
